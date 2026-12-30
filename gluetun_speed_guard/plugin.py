"""Gluetun Speed Guard: a Dispatcharr plugin.

Watches for buffering, measures the VPN tunnel (and, if configured, the line without the
VPN), and moves Gluetun to another server only when the tunnel is the bottleneck.

The leader-service layout and Redis viewer/traffic counters follow Packet Slapper
(MIT, write-erase). The stop/start handling follows Gluetun Rotate (MIT, Filippo Scatigna).
"""
import fnmatch
import ipaddress
import hashlib
import io
import json
import logging
import os
import platform
import subprocess
import tarfile
import textwrap
import threading
import time
import uuid
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import requests

TICK_SECONDS = 5
STARTUP_DELAY = 15
WARMUP_SECONDS = 1.5        # TCP slow start, left out of the measurement
FAST_ENOUGH = 3.0           # stop a test early at this multiple of what is needed
SIMILAR_SHARE = 0.7         # a tunnel at 70% of the direct line is not the bottleneck
ADDRESS_TIMEOUT = 75        # seconds for Gluetun to come back with a public address
SETTLE_SECONDS = 3
BAD_EXIT_SECONDS = 6 * 3600
MARKER_GRACE = 60           # leave a stop/start that is still in progress alone for this long
EVENT_WINDOW = 600
HISTORY_KEEP = 50
LOCK_KEY = "gluetun_speed_guard:busy"
LOCK_TTL = 300
TRACE_URL = "https://1.1.1.1/cdn-cgi/trace"
# Independent hosts, because any of them may refuse a VPN address that many people share.
TEST_URLS = (
    "https://speed.cloudflare.com/__down?bytes=25000000",
    "https://cachefly.cachefly.net/100mb.test",
    "https://proof.ovh.net/files/100Mb.dat",
    "https://fra-de-ping.vultr.com/vultr.com.100MB.bin",
    "https://lon.download.datapacket.com/100mb.bin",
    "https://fsn1-speed.hetzner.com/100MB.bin",
    "https://scaleway.testdebit.info/100M.iso",
)
USER_AGENT = "gluetun-speed-guard"
RECORDING_LEAD = 180
RECORDING_DONE = {"completed", "interrupted", "cancelled", "stopped", "failed"}
IDLE_STATES = {"", "stopped", "stopping", "error"}
OOKLA_URL = "https://install.speedtest.net/app/cli/ookla-speedtest-1.2.0-linux-{}.tgz"
OOKLA_SHA256 = {"x86_64": "5690596c54ff9bed63fa3732f818a05dbc2db19ad36ed68f21ca5f64d5cfeeb7",
                "aarch64": "3953d231da3783e2bf8904b6dd72767c5c6e533e163d3742fd0437affa431bd3"}
OOKLA_TIMEOUT = 60
QUEUE_SECONDS = 300         # how long to wait for a queued check before queueing another
NOTICE_KEY = "gluetun_speed_guard:notice"
NOTICE_TTL = 1800
NOTICE_MAX_SECONDS = 600    # a card never plays longer than this, whatever goes wrong
NOTICE_TEXT = "Switching to a faster server\nYour channel will be back in a moment"
SWITCH_TIMEOUT = 8

_process_lock = threading.Lock()


def _s(value):
    return value.decode("utf-8", "replace") if isinstance(value, bytes) else value


def _number(settings, key, default, low, high):
    try:
        value = float(settings.get(key))
    except (TypeError, ValueError):
        value = default
    if value != value:  # NaN
        value = default
    return min(high, max(low, value))


def _flag(settings, key, default):
    value = settings.get(key, default)
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "on"}
    return default if value is None else bool(value)


def _text(settings, key, default=""):
    return str(settings.get(key) or "").strip() or default


def _proxies(url):
    return {"http": url, "https": url} if url else None


# --------------------------------------------------------------------------- Gluetun


class GluetunError(RuntimeError):
    def __init__(self, message, rejected=False):
        super().__init__(message)
        self.rejected = rejected  # Gluetun answered and refused, so nothing changed


class Gluetun:
    """The parts of Gluetun's control server this plugin uses."""

    def __init__(self, url, api_key, marker, logger, poll=1.0):
        self.url, self.api_key = url.rstrip("/"), api_key
        self.marker, self.logger, self.poll = marker, logger, poll

    def _call(self, method, path, body=None, timeout=10):
        try:
            # An environment proxy must never carry the control server's key.
            with requests.Session() as session:
                session.trust_env = False
                response = session.request(method, self.url + path, json=body, timeout=timeout,
                                           headers={"X-API-Key": self.api_key} if self.api_key else {},
                                           allow_redirects=False)
        except requests.RequestException as exc:
            raise GluetunError(f"Gluetun's control server did not answer ({type(exc).__name__})") from None
        if response.status_code in (401, 403):
            raise GluetunError(f"Gluetun refused {method} {path}: check the API key and the role's routes", rejected=True)
        if response.status_code != 200:
            raise GluetunError(f"Gluetun answered HTTP {response.status_code} to {method} {path}", rejected=True)
        try:
            data = response.json()
        except ValueError:
            raise GluetunError(f"Gluetun sent an unreadable answer to {method} {path}") from None
        return data if isinstance(data, dict) else {}

    def status(self):
        return str(self._call("GET", "/v1/vpn/status").get("status") or "")

    def public_ip(self):
        """(address, 'City, Country'). The address is empty while the tunnel is down."""
        data = self._call("GET", "/v1/publicip/ip")
        place = ", ".join(str(data[k]) for k in ("city", "country") if data.get(k))
        return str(data.get("public_ip") or ""), place

    def set_status(self, status):
        return self._call("PUT", "/v1/vpn/status", {"status": status}, timeout=30)

    def start(self, tries=5):
        """Start the tunnel and drop the marker once Gluetun reports it is no longer stopped."""
        error = None
        for attempt in range(tries):
            if attempt:
                time.sleep(self.poll)
            try:
                self.set_status("running")
                if self.status() not in ("stopped", "stopping"):
                    self._unmark()
                    return
                error = GluetunError("the tunnel is still stopped")
            except GluetunError as exc:
                error = exc
        raise GluetunError(f"COULD NOT RESTART THE TUNNEL, it may be stopped: {error}")

    def cycle(self):
        """Stop then start. Gluetun moves on to another server in its pool on each start.

        The marker is written first: if this process dies half way, recover() finds it and
        starts the tunnel. Gluetun will not do that itself after a requested stop.
        """
        with open(self.marker, "w", encoding="utf-8") as handle:
            handle.write(str(time.time()))
        try:
            self.set_status("stopped")
        except GluetunError as exc:
            if exc.rejected:
                self._unmark()
                raise
            # No answer: the stop may still have been carried out. Start it regardless.
        except BaseException:
            self.start()
            raise
        self.start()

    def recover(self, grace=MARKER_GRACE):
        """Start a tunnel this plugin stopped and never restarted. One stopped by hand has no marker."""
        try:
            age = time.time() - os.path.getmtime(self.marker)
        except OSError:
            return False
        if age < grace:
            return False
        if self.status() != "stopped":
            self._unmark()
            return False
        self.logger.warning("Gluetun Speed Guard: starting a tunnel left stopped by an interrupted reconnect")
        self.start()
        return True

    def _unmark(self):
        try:
            os.remove(self.marker)
        except FileNotFoundError:
            pass


# ------------------------------------------------------------------------- Speed test


def exit_ip(proxy=""):
    """The IPv4 address the internet sees on this path, or '' if it can't be reached."""
    try:
        response = requests.get(TRACE_URL, timeout=6, proxies=_proxies(proxy), headers={"User-Agent": USER_AGENT})
        response.raise_for_status()
    except requests.RequestException:
        return ""
    return next((line[3:].strip() for line in response.text.splitlines() if line.startswith("ip=")), "")


def _download(url, proxy, seconds, connections, enough):
    """Mbps for one URL. Raises RuntimeError if the server refused or nothing arrived."""
    counts, problems = [0] * connections, []
    done = threading.Event()

    def worker(index):
        with requests.Session() as session:
            while not done.is_set():
                try:
                    with session.get(url, stream=True, timeout=(5, 3), proxies=_proxies(proxy),
                                     headers={"User-Agent": USER_AGENT, "Accept-Encoding": "identity",
                                              "Cache-Control": "no-cache"}) as response:
                        if response.status_code != 200:
                            # A refusal says nothing about speed, so the test ends here.
                            problems.append(f"HTTP {response.status_code}")
                            done.set()
                            return
                        for chunk in response.iter_content(65536):
                            counts[index] += len(chunk)
                            if done.is_set():
                                return
                except requests.exceptions.ProxyError:
                    problems.append("refused by the proxy")
                    done.set()
                except requests.RequestException:
                    done.wait(0.3)  # a dropped or stalled connection is part of a bad tunnel: try again

    threads = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(connections)]
    begun = time.monotonic()
    for thread in threads:
        thread.start()
    done.wait(WARMUP_SECONDS)
    base, start, mbps, measured = sum(counts), time.monotonic(), 0.0, 0.0
    while not done.is_set():
        done.wait(0.25)
        if done.is_set():
            break  # refused part way: keep the reading from before that
        now = time.monotonic()
        measured = now - start
        mbps = (sum(counts) - base) * 8 / 1e6 / max(measured, 0.001)
        if now - begun >= seconds or (now - start >= 2 and mbps >= enough):
            break
    done.set()
    for thread in threads:
        thread.join(4)
    if problems and measured < 2:
        raise RuntimeError(problems[0])
    if not sum(counts):
        raise RuntimeError("no data")
    return round(mbps, 1)


def speedtest(urls, proxy="", seconds=8, connections=4, enough=1e9):
    """(Mbps, '') from the first URL that serves the test, or (None, why).

    URLs that were tried are removed from the list, so a second call uses another host.
    """
    errors, silent = [], 0
    while urls and silent < 2:  # two hosts sending nothing is a dead path, not bad luck
        url = urls.pop(0)
        host = url.split("/")[2] if url.count("/") >= 2 else "?"
        try:
            return _download(url, proxy, seconds, connections, enough), ""
        except RuntimeError as exc:
            errors.append(f"{host.rsplit('@', 1)[-1]}: {exc}")
            silent += str(exc) == "no data"
    return None, "; ".join(errors) or "no HTTPS test URL is set"


def _install_ookla(folder):
    """Path of Ookla's CLI, downloaded once and checked against a pinned hash."""
    binary = os.path.join(folder, "bin", "speedtest")
    if os.access(binary, os.X_OK):
        return binary
    machine = platform.machine().lower()
    arch = {"amd64": "x86_64", "arm64": "aarch64"}.get(machine, machine)
    if arch not in OOKLA_SHA256:
        raise RuntimeError(f"no Ookla CLI for {machine}")
    response = requests.get(OOKLA_URL.format(arch), timeout=30, headers={"User-Agent": USER_AGENT})
    if response.status_code != 200:
        raise RuntimeError(f"downloading the Ookla CLI: HTTP {response.status_code}")
    if hashlib.sha256(response.content).hexdigest() != OOKLA_SHA256[arch]:
        raise RuntimeError("the downloaded Ookla CLI is not the expected file")
    with tarfile.open(fileobj=io.BytesIO(response.content)) as archive:
        program = archive.extractfile("speedtest").read()  # only this member, and never to its own path
    os.makedirs(os.path.dirname(binary), exist_ok=True)
    staged = f"{binary}.{uuid.uuid4().hex}"
    with open(staged, "wb") as handle:
        handle.write(program)
    os.chmod(staged, 0o700)
    os.replace(staged, binary)
    return binary


def ookla_speedtest(folder):
    """(Mbps, '') measured by Ookla's CLI on this container's own route, or (None, why)."""
    try:
        # Nothing of Dispatcharr's environment (database password, secret key) goes to the CLI.
        done = subprocess.run([_install_ookla(folder), "--accept-license", "--accept-gdpr", "--format=json"],
                              capture_output=True, text=True, timeout=OOKLA_TIMEOUT,
                              env={"HOME": folder, "PATH": os.environ.get("PATH", "/usr/bin:/bin")})
        for line in reversed(done.stdout.splitlines()):
            if line.startswith("{"):
                row = json.loads(line)
                if row.get("type") == "result":
                    return round(row["download"]["bandwidth"] * 8 / 1e6, 1), ""
        return None, "Ookla: no result"
    except subprocess.TimeoutExpired:
        return None, "Ookla: timed out"
    except (OSError, KeyError, TypeError, ValueError, tarfile.TarError, requests.RequestException) as exc:
        return None, f"Ookla: {type(exc).__name__}"
    except RuntimeError as exc:
        return None, f"Ookla: {exc}"


# ------------------------------------------------------------------------- Dispatcharr


def _redis():
    try:
        from core.utils import RedisClient  # type: ignore
        return RedisClient.get_client()
    except Exception:
        return None


def _close_db():
    try:
        from django.db import close_old_connections  # type: ignore
        close_old_connections()
    except Exception:
        pass


def buffered_video(channel_id, since=None):
    """MPEG-TS as a channel's viewers receive it: the newest few MB, or the first few from chunk `since`."""
    try:
        from core.utils import RedisClient  # type: ignore

        client = RedisClient.get_buffer()  # the client that doesn't decode bytes
        root = f"live:channel:{channel_id}:input:buffer"
        newest = int(client.get(f"{root}:index") or 0)
        first = max(1, newest - PROBE_CHUNKS + 1) if since is None else since
        keys = [f"{root}:chunk:{n}" for n in range(first, min(newest, first + PROBE_CHUNKS - 1) + 1)]
        return b"".join(chunk for chunk in client.mget(keys) if chunk) if keys else b""
    except Exception:  # not running inside Dispatcharr, or Redis is down
        return b""


def last_switch(channel_id):
    """Number of the first buffer chunk after the channel's latest change of source, or 0."""
    try:
        from core.utils import RedisClient  # type: ignore

        found = RedisClient.get_buffer().zrange(f"live:channel:{channel_id}:input:buffer:discontinuities", -1, -1)
        return int(found[0]) if found else 0
    except Exception:  # not running inside Dispatcharr, or Redis is down
        return 0


def probe_format(video):
    """Format fields, named as in Dispatcharr's metadata, that ffprobe finds in MPEG-TS bytes."""
    if not video:
        return {}
    try:
        done = subprocess.run(["ffprobe", "-v", "error", "-f", "mpegts", "-show_streams", "-show_programs",
                               "-show_packets", "-of", "json", "pipe:0"],
                              input=video, capture_output=True, timeout=15)
        info = json.loads(done.stdout or b"{}")
        streams = info.get("streams") or []
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return {}
    first = {}
    for stream in streams:
        first.setdefault(stream.get("codec_type"), stream)
    picture, sound = first.get("video", {}), first.get("audio", {})
    found = {"video_codec": picture.get("codec_name"), "pixel_format": picture.get("pix_fmt"),
             "audio_codec": sound.get("codec_name"), "sample_rate": sound.get("sample_rate"),
             "audio_channels": sound.get("channel_layout") or sound.get("channels")}
    if picture.get("width") and picture.get("height"):
        found["resolution"] = f"{picture['width']}x{picture['height']}"
    over, _, under = str(picture.get("avg_frame_rate") or "").partition("/")
    if over.isdigit() and under.isdigit() and int(over) and int(under):
        found["source_fps"] = int(over) / int(under)
    found = {key: str(value) for key, value in found.items() if value}
    if picture and sound:
        found["timeline"] = _timeline(info, picture, sound)
    return found


def _timeline(info, picture, sound):
    """What the card needs to look like more of the same stream: track IDs and the newest timestamp.

    A player that has read one set of IDs can ignore others, and one that is sent a far-off
    timestamp can wait for it, showing the last picture until then.
    """
    program = next((p for p in info.get("programs") or []
                    if any(s.get("index") == picture.get("index") for s in p.get("streams") or [])), {})
    ids = []
    for option, value, low, high in (("-streamid", picture.get("id"), 32, 8186), ("-streamid", sound.get("id"), 32, 8186),
                                     ("-mpegts_pmt_start_pid", program.get("pmt_pid"), 32, 8186),
                                     ("-mpegts_service_id", program.get("program_num"), 1, 65535)):
        try:
            number = int(str(value), 0)
        except ValueError:
            number = 0
        if not low <= number <= high:
            ids = []
            break
        ids += [option, f"{len(ids) // 2}:{number}" if option == "-streamid" else str(number)]
    stamps = [p["pts"] for p in info.get("packets") or []
              if p.get("stream_index") == picture.get("index") and isinstance(p.get("pts"), int)]
    return {"ids": ids, "newest": max(stamps[-50:]) % 2**33 / 90000 if stamps else None,
            "oldest": min(stamps[:10]) % 2**33 / 90000 if stamps else None}


def live_channels(client):
    """{metadata key: {"name", "state", "bytes"}} for channels that are running."""
    found = {}
    if client is None:
        return found
    for raw in client.scan_iter(match="live:channel:*:metadata", count=200):
        key = _s(raw)
        try:
            data = {_s(k): _s(v) for k, v in client.hgetall(key).items()}
            state = str(data.get("state") or "").lower()
            if state in IDLE_STATES:
                continue
            found[key] = {"name": data.get("channel_name") or key.split(":")[2], "state": state, "id": key.split(":")[2],
                          "url": data.get("url") or "", "stream_id": data.get("stream_id"),
                          "m3u_profile": data.get("m3u_profile"), "user_agent": data.get("user_agent"),
                          "recorded": {k: data[k] for k in FORMAT_FIELDS if data.get(k)}, "bytes": int(float(data.get("total_bytes") or 0))}
        except (AttributeError, IndexError, TypeError, ValueError):
            continue
    return found


def viewers(client):
    """Connected live, catch-up and VOD clients."""
    if client is None:
        return 0
    total = 0
    for pattern in ("live:channel:*:clients", "timeshift:channel:*:clients"):
        for raw in client.scan_iter(match=pattern, count=200):
            if fnmatch.fnmatchcase(_s(raw), pattern):
                total += int(client.scard(raw) or 0)
    for raw in client.scan_iter(match="vod_persistent_connection:*", count=200):
        try:
            total += int(_s(client.hget(raw, "active_streams")) or 0)
        except (TypeError, ValueError):
            pass
    return total


def recording_now(logger):
    """True while a DVR recording runs or is about to start."""
    try:
        from datetime import timedelta

        from apps.channels.models import Recording  # type: ignore
        from django.utils import timezone  # type: ignore
        now = timezone.now()
        rows = Recording.objects.filter(start_time__lte=now + timedelta(seconds=RECORDING_LEAD),
                                        end_time__gte=now).values_list("custom_properties", flat=True)
        return any(str((row or {}).get("status") or "").lower() not in RECORDING_DONE for row in rows)
    except ImportError:
        return False
    except Exception:
        logger.warning("Gluetun Speed Guard: could not read the DVR schedule; assuming a recording is running")
        return True
    finally:
        _close_db()


def buffering_events(since):
    """How many buffering events Dispatcharr has logged since an epoch time."""
    try:
        from datetime import datetime, timezone

        from core.models import SystemEvent  # type: ignore
        return SystemEvent.objects.filter(event_type="channel_buffering",
                                          timestamp__gte=datetime.fromtimestamp(since, timezone.utc)).count()
    except Exception:
        return 0
    finally:
        _close_db()


# ------------------------------------------------------------------------------ Notice


def draw_card(path, text, image=""):
    """A 1280x720 PNG: the user's picture if there is one, otherwise the text."""
    from PIL import Image, ImageDraw, ImageFont, ImageOps

    card = Image.new("RGB", (1280, 720), (18, 20, 28))
    if image:
        with Image.open(image) as picture:
            picture = ImageOps.contain(picture.convert("RGB"), card.size)
            card.paste(picture, ((1280 - picture.width) // 2, (720 - picture.height) // 2))
    else:
        first, _, rest = text.strip().partition("\n")
        lines = [(line, 60, (255, 255, 255)) for line in textwrap.wrap(first, 36)]
        lines += [(line, 34, (170, 178, 195)) for row in rest.splitlines() for line in textwrap.wrap(row, 64)]
        draw, y = ImageDraw.Draw(card), 360 - sum(size * 1.5 for _, size, _ in lines) / 2
        for line, size, colour in lines:
            draw.text((640, y + size * 0.75), line, font=ImageFont.load_default(size), fill=colour, anchor="mm")
            y += size * 1.5
    card.save(path, "PNG")


VIDEO_ENCODERS = {
    "h264": ["libx264", "-preset", "ultrafast", "-tune", "stillimage", "-x264-params", "nal-hrd=cbr:force-cfr=1",
             "-b:v", "3M", "-minrate", "3M", "-maxrate", "3M", "-bufsize", "3M"],
    "hevc": ["libx265", "-preset", "ultrafast", "-x265-params", "log-level=error", "-b:v", "3M"],
    "mpeg2video": ["mpeg2video", "-b:v", "3M", "-minrate", "3M", "-maxrate", "3M", "-bufsize", "3M"],
}
AUDIO_CODECS = {"aac": "128k", "ac3": "384k", "eac3": "384k", "mp2": "192k"}
FORMAT_FIELDS = ("video_codec", "resolution", "pixel_format", "source_fps", "audio_codec", "audio_channels",
                 "sample_rate")
OVERLAP_SECONDS = 7.0       # what a provider is assumed to resend on reconnect, until it has been measured
MAX_OVERLAP_SECONDS = 10.0  # a card further behind than this could run a player dry
PROBE_CHUNKS = 24  # about 6 MB of a channel's buffer
CHANNEL_LAYOUTS = {"mono": "mono", "1": "mono", "stereo": "stereo", "2": "stereo",
                   "5.1": "5.1", "5.1(side)": "5.1(side)", "6": "5.1"}


def card_format(data):
    """The channel's own codecs and picture size, or None if a card can't match them.

    Streams are usually passed through without re-encoding, and many TV players freeze when
    the codec or size changes part way. No card is better than one the player can't show.
    """
    video, audio = str(data.get("video_codec") or "").lower(), str(data.get("audio_codec") or "").lower()
    size = str(data.get("resolution") or "").lower().split("x")
    layout = CHANNEL_LAYOUTS.get(str(data.get("audio_channels") or "stereo").lower())
    if video not in VIDEO_ENCODERS or audio not in AUDIO_CODECS or not layout:
        return None
    if len(size) != 2 or not all(n.isdigit() and 64 <= int(n) <= 4096 and int(n) % 2 == 0 for n in size):
        return None
    try:
        fps = min(60.0, max(10.0, float(data.get("source_fps") or 25)))
        rate = int(float(data.get("sample_rate") or 48000))
    except ValueError:
        return None
    ten_bit = video == "hevc" and "10" in str(data.get("pixel_format") or "")
    return {"video": video, "audio": audio, "width": int(size[0]), "height": int(size[1]), "fps": fps,
            "rate": rate, "layout": layout, "pixels": "yuv420p10le" if ten_bit else "yuv420p",
            "ids": [], "newest": None, "read_at": 0.0, "burst": 6, "lag": 0.0, **(data.get("timeline") or {})}


def card_command(card, fmt, seconds):
    """ffmpeg command that writes the card as MPEG-TS to stdout, for paced() to slow down.

    The card carries on from where the channel's timestamps have got to by now.
    """
    timeline = list(fmt["ids"])
    if fmt["newest"] is not None:
        timeline += ["-output_ts_offset", f"{fmt['newest'] + time.monotonic() - fmt['read_at']:.3f}"]
    size = f"{fmt['width']}:{fmt['height']}"
    return ["ffmpeg", "-hide_banner", "-loglevel", "error", "-nostdin",
            "-loop", "1", "-framerate", f"{fmt['fps']:g}", "-i", card,
            "-f", "lavfi", "-i", f"anullsrc=r={fmt['rate']}:cl={fmt['layout']}",
            "-t", str(seconds),
            "-vf", f"scale={size}:force_original_aspect_ratio=decrease,pad={size}:(ow-iw)/2:(oh-ih)/2,setsar=1",
            "-c:v", *VIDEO_ENCODERS[fmt["video"]], "-pix_fmt", fmt["pixels"], "-g", f"{fmt['fps']:.0f}", "-bf", "0",
            "-c:a", fmt["audio"], "-b:a", AUDIO_CODECS[fmt["audio"]], *timeline, "-f", "mpegts",
            "-muxdelay", "0", "-muxpreload", "0", "pipe:1"]


def _clock(packets):
    """Seconds on the last MPEG-TS clock reference (PCR) in these packets, or None."""
    for start in range(len(packets) - len(packets) % 188 - 188, -1, -188):
        packet = packets[start:start + 188]
        if packet[0] == 0x47 and packet[3] & 0x20 and packet[4] >= 7 and packet[5] & 0x10:
            return (int.from_bytes(packet[6:10], "big") << 1 | packet[10] >> 7) / 90000
    return None


def paced(source, burst, lag):
    """Yield MPEG-TS from `source` in real time.

    With `lag`, run at half speed until that many seconds behind. When the provider comes back it
    first resends its last few seconds. A card that is behind by as much leaves room for them;
    otherwise time would step back, and many players lose the sound when it does.
    """
    begun, first = time.monotonic(), None
    while data := source.read(188 * 32):
        clock = _clock(data)
        if clock is not None:
            first = clock if first is None else first
            played = (clock - first) % (2**33 / 90000)
            due = begun + (min(played * 2, played + lag) if lag else played - burst)
            if (wait := due - time.monotonic()) > 0:
                time.sleep(wait)
        yield data


class Notice:
    """Shows viewers a card while Gluetun reconnects.

    Each playing channel is switched to a card served from this process, using the same
    Redis event as Dispatcharr's own stream switch, and switched back afterwards. If this
    process dies, the card stops and Dispatcharr's failover takes over; the watcher then
    also restores whatever Redis still lists under NOTICE_KEY.
    """

    def __init__(self, settings, data_dir, client, logger):
        self.settings, self.client, self.logger = settings, client, logger
        self.card = os.path.join(data_dir, "notice.png")
        self.overlap_file = os.path.join(data_dir, "overlap.json")
        self.server, self.token = None, uuid.uuid4().hex
        self.processes, self.formats = set(), {}
        self.reasons = []  # why a channel, or every channel, got no card

    def _prepare(self):
        draw_card(self.card, _text(self.settings, "notice_text", NOTICE_TEXT), _text(self.settings, "notice_image"))

    def _problem(self, fmt):
        """'' if ffmpeg can make this card, otherwise its last error line."""
        trial = subprocess.run(card_command(self.card, fmt, 0.2), stdout=subprocess.DEVNULL,
                               stderr=subprocess.PIPE, timeout=15)
        if trial.returncode == 0:
            return ""
        lines = trial.stderr.decode("utf-8", "replace").strip().splitlines()
        return next((x for x in lines if "encoder" in x.lower()), lines[-1] if lines else "no error text")[:200]

    def _serve(self):
        notice = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                fmt = notice.formats.get(self.path)
                if fmt is None:
                    return self.send_error(404)
                self.send_response(200)
                self.send_header("Content-Type", "video/mp2t")
                self.end_headers()
                lag, late = fmt["lag"], fmt.get("started", False)
                if late:  # Dispatcharr reconnected to the card: it is already behind
                    fmt = {**fmt, "read_at": fmt["read_at"] + lag}
                notice.formats[self.path]["started"] = True
                process = subprocess.Popen(card_command(notice.card, fmt, NOTICE_MAX_SECONDS),
                                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
                notice.processes.add(process)
                try:
                    for data in paced(process.stdout, fmt["burst"], 0 if late else lag):
                        self.wfile.write(data)
                except OSError:
                    pass  # the channel moved on
                finally:
                    notice.processes.discard(process)
                    process.kill()
                    process.stdout.close()
                    process.wait()

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    def show(self):
        """Put the card on every playing channel. Never raises: a reconnect matters more."""
        if self.server:
            return
        self.reasons = []
        if not _flag(self.settings, "notice_enabled", False):
            self.reasons.append("the card is turned off in the settings")
            return
        if self.client is None:
            self.reasons.append("Redis is unavailable")
            return
        try:
            running = list(live_channels(self.client).values())
            channels = [row for row in running
                        if row["state"] in ("active", "buffering") and row["url"].startswith(("http://", "https://"))
                        and "//127.0.0.1" not in row["url"]]
            if not channels:
                states = ", ".join(f"{row['name']} is {row['state']}" for row in running)
                self.reasons.append(f"no live channel can be switched ({states or 'none is running'})")
                return
            self._prepare()
            matched = []
            for row in channels:
                # Dispatcharr records the format only when ffmpeg runs the channel, so look at the video itself.
                read_at = time.monotonic()
                known = {**row["recorded"], **probe_format(buffered_video(row["id"]))}
                row["format"] = card_format(known)
                if row["format"]:
                    row["format"]["read_at"] = read_at
                    if row["format"]["newest"] is not None and not row["recorded"].get("video_codec"):
                        # No ffmpeg in between, so viewers get the card's own timestamps.
                        row["format"].update(burst=0, lag=self._overlaps().get(row["id"], OVERLAP_SECONDS))
                if not row["format"]:
                    shown = ", ".join(f"{k} {known.get(k, 'unknown')}" for k in FORMAT_FIELDS)
                    self.reasons.append(f"{row['name']}: can't match its format ({shown})")
                elif problem := self._problem(row["format"]):
                    self.reasons.append(f"{row['name']}: ffmpeg can't make the card ({problem})")
                else:
                    matched.append(row)
            for reason in self.reasons:
                self.logger.warning("Gluetun Speed Guard: no card for %s", reason)
            if not matched:
                return
            root, saved = self._serve(), []
            for row in matched:
                path = f"/{self.token}/{row['id']}.ts"
                self.formats[path] = row["format"]
                saved.append({**{k: row[k] for k in ("id", "url", "stream_id", "m3u_profile", "user_agent")},
                              "card": root + path})
                self.logger.info("Gluetun Speed Guard: showing the card on %s as %s", row["name"], row["format"])
            # In Redis and not on disk: provider URLs carry the account's login.
            self.client.set(NOTICE_KEY, json.dumps(saved), ex=NOTICE_TTL)
            for row in saved:
                self._switch(row["id"], row["card"])
            self._confirm(saved, "switched to the notice")
        except Exception as exc:
            self.reasons.append(f"it failed with {type(exc).__name__}, see the log")
            self.logger.warning("Gluetun Speed Guard: could not show the on-screen notice (%s)", type(exc).__name__,
                                exc_info=True)

    def _overlaps(self):
        """{channel id: seconds its provider resends on reconnect}, as measured on earlier returns."""
        try:
            with open(self.overlap_file, encoding="utf-8") as handle:
                return {str(k): float(v) for k, v in json.load(handle).items()}
        except (AttributeError, OSError, TypeError, ValueError):
            return {}

    def _measure_overlap(self, channel, fmt, left_at, previous):
        """Learn how much the provider resent, so that the next card leaves the right room."""
        deadline = time.monotonic() + 8
        while (since := last_switch(channel)) <= previous:
            if time.monotonic() > deadline:
                return
            time.sleep(0.25)
        while (oldest := (probe_format(buffered_video(channel, since)).get("timeline") or {}).get("oldest")) is None:
            if time.monotonic() > deadline:
                return
            time.sleep(0.5)
        overlap = fmt["newest"] + left_at - fmt["read_at"] - oldest
        if not -1 <= overlap <= 60:  # the provider restarted its timestamps, so they can't be lined up
            self.logger.warning("Gluetun Speed Guard: the provider's timestamps moved by %.0f s", -overlap)
            return
        self.logger.info("Gluetun Speed Guard: the provider resent %.1f s, the card had left %.1f s", overlap, fmt["lag"])
        known = {**self._overlaps(), channel: round(min(MAX_OVERLAP_SECONDS, max(0.0, overlap + 0.3)), 1)}
        with open(self.overlap_file, "w", encoding="utf-8") as handle:
            json.dump(known, handle)

    def restore(self):
        """Put every channel still on the card back on its own stream."""
        returned = []
        try:
            raw = self.client.get(NOTICE_KEY) if self.client is not None else None
            if raw:
                now = {row["id"]: row["url"] for row in live_channels(self.client).values()}
                # A channel no longer on the card was changed by the viewer or by failover.
                back = [row for row in json.loads(_s(raw)) if now.get(row["id"]) == row["card"]]
                for row in back:
                    fmt = self.formats.get(f"/{self.token}/{row['id']}.ts")
                    if fmt and fmt["lag"]:
                        returned.append((row["id"], fmt, time.monotonic(), last_switch(row["id"])))
                    self._switch(row["id"], row["url"], row)
                self._confirm(back, "restored")
                self.client.delete(NOTICE_KEY)
        except Exception as exc:
            self.logger.warning("Gluetun Speed Guard: could not restore the channels (%s); "
                                "Dispatcharr's failover will", type(exc).__name__, exc_info=True)
        finally:
            self.close()
        for item in returned:
            try:
                self._measure_overlap(*item)
            except Exception as exc:
                self.logger.warning("Gluetun Speed Guard: could not measure the overlap (%s)", type(exc).__name__)

    def close(self):
        for process in list(self.processes):
            process.kill()
        if self.server:
            self.server.shutdown()
            self.server.server_close()
            self.server = None

    def _switch(self, channel, url, row=None):
        # Same fields as ChannelService._publish_stream_switch_event. The stream id is left out
        # for the card, so the provider's connection count stays with the real stream.
        row = row or {}
        self.client.delete(f"live:channel:{channel}:switch_status")
        self.client.publish(f"live:events:{channel}", json.dumps({
            "event": "stream_switch", "channel_id": channel, "url": url, "user_agent": row.get("user_agent"),
            "stream_id": int(row["stream_id"]) if str(row.get("stream_id") or "").isdigit() else None,
            "m3u_profile_id": int(row["m3u_profile"]) if str(row.get("m3u_profile") or "").isdigit() else None,
            "stream_name": None, "requester": "gluetun_speed_guard", "timestamp": time.time()}))

    def _confirm(self, rows, what):
        waiting, deadline = {row["id"] for row in rows}, time.monotonic() + SWITCH_TIMEOUT
        while waiting and time.monotonic() < deadline:
            time.sleep(0.1)
            waiting = {c for c in waiting
                       if _s(self.client.get(f"live:channel:{c}:switch_status")) not in ("switched", "failed")}
        if waiting:
            self.logger.warning("Gluetun Speed Guard: %d channel(s) not confirmed as %s", len(waiting), what)


# ------------------------------------------------------------------------------- Guard

VERDICTS = {
    "ok": "The tunnel is fast enough.",
    "source": "The tunnel is fast enough, so the buffering comes from elsewhere: the IPTV provider, that stream, or transcoding load.",
    "vpn": "The VPN server is slow: your line is much faster without it.",
    "vpn_unconfirmed": "The tunnel is slow. There is no direct proxy to compare it with your own line.",
    "line": "Your internet line is slow with and without the VPN. Another server would not help.",
    "tunnel_down": "Nothing gets through the tunnel, and there is no direct proxy to compare with. Left to Gluetun's own health check.",
    "offline": "Neither the tunnel nor the direct line works. Your internet connection looks down.",
    "not_running": "Gluetun's VPN is not running.",
    "misrouted": "Dispatcharr's traffic does not leave through this Gluetun, so reconnecting it would not help.",
    "inconclusive": "The speed test could not run: no test host accepted the request.",
}
VPN_SLOW = {"vpn", "vpn_unconfirmed"}


def _same_exit(a, b):
    """Whether two addresses look like one exit. Addresses of different IP versions can't be compared."""
    try:
        first, second = ipaddress.ip_address(a), ipaddress.ip_address(b)
    except ValueError:
        return True
    if first.version != second.version:
        return True
    if first.version == 6:
        return first == second
    return second in ipaddress.ip_network(f"{first}/24", strict=False)


class Guard:
    def __init__(self, settings, data_dir, logger, stop=None, progress=None):
        self.settings, self.data_dir, self.logger = settings or {}, data_dir, logger
        self.stop = stop or threading.Event()
        self.progress = progress or (lambda percent, message=None: None)
        self.client = _redis()
        self.token = uuid.uuid4().hex
        os.makedirs(data_dir, exist_ok=True)
        self.gluetun = Gluetun(_text(self.settings, "gluetun_url", "http://127.0.0.1:8000"),
                               _text(self.settings, "gluetun_api_key"),
                               os.path.join(data_dir, "restart_pending"), logger)
        self.vpn_proxy = _text(self.settings, "vpn_proxy_url")
        self.direct_proxy = _text(self.settings, "direct_proxy_url")
        self.notice = Notice(self.settings, data_dir, self.client, logger)
        self.cooldown = _number(self.settings, "cooldown_minutes", 10, 1, 1440) * 60

    # --- state and locking

    @property
    def _state_path(self):
        return os.path.join(self.data_dir, "state.json")

    def load(self):
        try:
            with open(self._state_path, encoding="utf-8") as handle:
                state = json.load(handle)
        except (OSError, ValueError):
            state = {}
        state = state if isinstance(state, dict) else {}
        for key, empty in (("history", []), ("reconnects", []), ("bad_exits", {})):
            if not isinstance(state.get(key), type(empty)):
                state[key] = empty
        return state

    def save(self, state):
        now = time.time()
        state["history"] = state["history"][-HISTORY_KEEP:]
        state["reconnects"] = [t for t in state["reconnects"] if now - t < 3600]
        state["bad_exits"] = {ip: t for ip, t in state["bad_exits"].items() if now - t < BAD_EXIT_SECONDS}
        temporary = f"{self._state_path}.{self.token}"
        with open(temporary, "w", encoding="utf-8") as handle:
            json.dump(state, handle)
        os.replace(temporary, self._state_path)

    def _acquire(self):
        if not _process_lock.acquire(blocking=False):
            return False
        try:
            if self.client is None or self.client.set(LOCK_KEY, self.token, nx=True, ex=LOCK_TTL):
                return True
        except Exception:
            self.logger.warning("Gluetun Speed Guard: Redis is unavailable, so no test was started")
        _process_lock.release()
        return False

    def _renew(self):
        try:
            if self.client is not None and _s(self.client.get(LOCK_KEY)) == self.token:
                self.client.expire(LOCK_KEY, LOCK_TTL)
        except Exception:
            pass

    def _release(self):
        try:
            if self.client is not None and _s(self.client.get(LOCK_KEY)) == self.token:
                self.client.delete(LOCK_KEY)
        except Exception:
            pass
        _process_lock.release()

    # --- measuring

    def needed(self, channels):
        return max(_number(self.settings, "min_mbps", 25, 1, 10000),
                   len(channels) * _number(self.settings, "stream_mbps", 10, 0, 1000))

    def measure(self, proxy, need):
        """(Mbps including what the streams were using, error).

        A slow reading may be the test host's doing, so it is repeated against another host
        and the better one counts.
        """
        urls = [u.strip() for u in _text(self.settings, "test_urls").splitlines()
                if u.strip().lower().startswith("https://")]
        urls += [u for u in TEST_URLS if u not in urls]
        mbps, error = None, ""
        if not proxy and _text(self.settings, "speedtest", "ookla") == "ookla":  # the CLI can't use a proxy
            mbps, error = self._measure_once(None, proxy, need)
        if mbps is None:
            mbps, problem = self._measure_once(urls, proxy, need)
            error = "; ".join(filter(None, (error, problem)))
        if mbps is not None and mbps < need:
            mbps = max(mbps, self._measure_once(urls, proxy, need)[0] or 0)
        return mbps, error

    def _measure_once(self, urls, proxy, need):
        self._renew()
        before, begun = live_channels(self.client), time.monotonic()
        mbps, error = ookla_speedtest(self.data_dir) if urls is None else speedtest(
            urls, proxy, _number(self.settings, "test_seconds", 8, 4, 30),
                                int(_number(self.settings, "connections", 4, 1, 16)), need * FAST_ENOUGH)
        if mbps is None:
            return None, error
        seconds, after = max(time.monotonic() - begun, 0.001), live_channels(self.client)
        moved = sum(max(0, after[key]["bytes"] - row["bytes"]) for key, row in before.items()
                    if key in after and "//127.0.0.1" not in row["url"])
        return round(mbps + moved * 8 / 1e6 / seconds, 1), ""

    def diagnose(self, buffering):
        """Test the path(s) and return a result dict with a verdict. Changes nothing."""
        need = self.needed(live_channels(self.client))
        result = {"need": need, "tunnel": None, "direct": None, "exit": "", "place": "", "detail": ""}

        def verdict(name, detail=""):
            result.update(verdict=name, detail=detail)
            return result

        if self.gluetun.status() != "running":
            return verdict("not_running")
        result["exit"], result["place"] = self.gluetun.public_ip()
        seen = exit_ip(self.vpn_proxy)
        if seen and result["exit"] and not _same_exit(seen, result["exit"]):
            return verdict("misrouted")

        self.progress(20, "Testing the tunnel")
        tunnel, error = self.measure(self.vpn_proxy, need)
        result["tunnel"] = tunnel
        if tunnel is not None and tunnel >= need:
            return verdict("source" if buffering else "ok")
        if tunnel is None and seen:
            return verdict("inconclusive", error)  # the tunnel works; the test servers don't

        direct, note = None, ""
        if self.direct_proxy:
            self.progress(60, "Testing the line without the VPN")
            direct_exit = exit_ip(self.direct_proxy)
            if direct_exit and direct_exit == (seen or result["exit"]):
                note = "The direct proxy also goes through the VPN, so it was ignored."
            else:
                direct, error = self.measure(self.direct_proxy, need)
                if direct is None:
                    if tunnel is None and not direct_exit:
                        return verdict("offline")
                    note = f"The direct test failed ({error})."
        result["direct"] = direct
        if tunnel is None:
            return verdict("vpn") if direct is not None else verdict("tunnel_down", note)
        if direct is None:
            return verdict("vpn_unconfirmed", note)
        if direct < need or tunnel >= direct * SIMILAR_SHARE:
            return verdict("line")
        return verdict("vpn")

    # --- reconnecting

    def held_back(self, state, trigger):
        """Why an automatic reconnect must not happen now, or ''."""
        if _flag(self.settings, "protect_recordings", True) and recording_now(self.logger):
            return "a recording is running or about to start"
        if trigger == "schedule" and viewers(self.client):
            return "someone started watching"
        recent = [t for t in state["reconnects"] if time.time() - t < 3600]
        if len(recent) >= int(_number(self.settings, "max_per_hour", 6, 1, 60)):
            return "the hourly reconnect limit is reached"
        return ""

    def move(self, state):
        """One reconnect. Returns (old address, new address, place)."""
        self._renew()
        before = self.gluetun.public_ip()[0]
        self.notice.show()
        state["reconnects"].append(time.time())
        self.save(state)  # counted even if it fails, so a broken setup can't loop
        self.gluetun.cycle()
        deadline = time.monotonic() + ADDRESS_TIMEOUT
        address = place = ""
        while time.monotonic() < deadline and not self.stop.is_set():
            try:
                address, place = self.gluetun.public_ip()
                if address:
                    break
            except GluetunError:
                pass
            self.stop.wait(self.gluetun.poll)
        self.stop.wait(SETTLE_SECONDS)
        return before, address, place

    def repair(self, state, result, trigger):
        """Try servers until one is fast enough. Adds 'moves', 'fixed' and 'held' to result."""
        result.update(moves=[], fixed=False, held="")
        if result["exit"]:
            state["bad_exits"][result["exit"]] = time.time()
        for attempt in range(int(_number(self.settings, "max_attempts", 3, 1, 10))):
            result["held"] = "" if trigger == "manual" else self.held_back(state, trigger)
            if result["held"] or self.stop.is_set():
                break
            self.progress(min(95, 65 + attempt * 10), f"Reconnecting Gluetun (attempt {attempt + 1})")
            before, address, place = self.move(state)
            step = {"from": before, "to": address, "place": place, "mbps": None}
            result["moves"].append(step)
            if self.stop.is_set():
                break
            if address and (address == before or address in state["bad_exits"]):
                step["note"] = "same exit" if address == before else "known slow"
                continue
            step["mbps"], step["note"] = self.measure(self.vpn_proxy, result["need"])
            if step["mbps"] is not None and step["mbps"] >= result["need"]:
                result["fixed"] = True
                break
            if address and step["mbps"] is not None:
                state["bad_exits"][address] = time.time()

    # --- entry points

    def check(self, trigger, act):
        """Diagnose, and with act=True reconnect if the VPN server is slow."""
        if not self._acquire():
            return {"status": "partial", "message": "Another test or reconnect is already running."}
        try:
            state = self.load()
            buffering = trigger == "buffering" or any(
                row["state"] == "buffering" for row in live_channels(self.client).values())
            result = {}
            try:
                result = self.diagnose(buffering)
                if act and result["verdict"] in VPN_SLOW:
                    self.repair(state, result, trigger)
            except GluetunError as exc:
                result["error"] = str(exc)
            finally:
                self.notice.restore()
            return self._finish(state, result, trigger)
        finally:
            self._release()

    def reconnect(self):
        if not self._acquire():
            return {"status": "partial", "message": "Another test or reconnect is already running."}
        try:
            state, result = self.load(), {"verdict": "manual", "fixed": True}
            result["need"] = self.needed(live_channels(self.client))
            try:
                self.progress(20, "Reconnecting Gluetun")
                before, address, place = self.move(state)
                self.progress(70, "Testing the new server")
                mbps, note = self.measure(self.vpn_proxy, result["need"])
                result["moves"] = [{"from": before, "to": address, "place": place, "mbps": mbps, "note": note}]
                result["fixed"] = bool(address) and address != before and mbps is not None and mbps >= result["need"]
            except GluetunError as exc:
                result["error"] = str(exc)
            finally:
                self.notice.restore()
            return self._finish(state, result, "manual")
        finally:
            self._release()

    def test_notice(self, seconds=15):
        if not self._acquire():
            return {"status": "partial", "message": "Another test or reconnect is already running."}
        try:
            self.notice.show()
            shown = self.notice.server is not None
            if shown:
                self.stop.wait(seconds)
        finally:
            self.notice.restore()
            self._release()
        return {"status": "ok" if shown else "partial",
                "message": " ".join(["The card was shown." if shown else "Nothing shown.",
                                     *(f"{reason[0].upper()}{reason[1:]}." for reason in self.notice.reasons)])}

    def _finish(self, state, result, trigger):
        now = time.time()
        result.update(at=now, trigger=trigger)
        name = result.get("verdict")
        factor = 3 if name in ("line", "offline") or result.get("error") else 1
        if result.get("moves") and not result.get("fixed"):
            factor = 6
        state["next_check"] = now + self.cooldown * factor
        if trigger == "schedule":
            state["last_schedule"] = now
        state["history"].append(result)
        self.save(state)
        message = describe(result)
        bad = result.get("error") or name in VPN_SLOW | {"manual"} and not result.get("fixed")
        self.logger.log(logging.WARNING if bad else logging.INFO, "Gluetun Speed Guard (%s): %s", trigger, message)
        self.progress(100, "Done")
        status = "error" if result.get("error") else "partial" if bad else "ok"
        return {"status": status, "message": message, "result": result}


def _mbps(value):
    return "failed" if value is None else f"{value:g} Mbps"


def describe(result):
    if result.get("error"):
        head = "" if not result.get("moves") else f"{len(result['moves'])} reconnect(s) done, then: "
        return f"{head}{result['error']}."
    parts = []
    name = result.get("verdict")
    if name in VERDICTS:
        parts.append(VERDICTS[name])
    if result.get("tunnel") is not None:
        numbers = f"Tunnel {_mbps(result['tunnel'])}"
        if result.get("direct") is not None:
            numbers += f", direct {_mbps(result['direct'])}"
        parts.append(f"{numbers}, needed {result['need']:g}.")
    if result.get("detail"):
        parts.append(result["detail"])
    moves = result.get("moves") or []
    if moves:
        last = moves[-1]
        where = f"{last['to'] or 'an unknown address'}{' (' + last['place'] + ')' if last.get('place') else ''}"
        parts.append(f"Moved {len(moves)} time(s), now on {where}: "
                     + (last.get("note") if last["mbps"] is None and last.get("note") else _mbps(last["mbps"])) + ".")
        if all(m["to"] and m["to"] == m["from"] for m in moves):
            parts.append("The address never changed: Gluetun's server filters may allow only one server.")
        elif not result.get("fixed") and name == "vpn_unconfirmed" and sum(m["mbps"] is not None for m in moves) > 1:
            parts.append("Several servers were slow, so it may be your own line.")
    if result.get("held"):
        parts.append(f"Not reconnecting: {result['held']}.")
    return " ".join(parts)


def check_setup(guard):
    lines, good = [], True
    try:
        status = guard.gluetun.status()
        address, place = guard.gluetun.public_ip()
        lines.append(f"Gluetun: {status}, exit {address or 'unknown'}{' (' + place + ')' if place else ''}.")
        if status == "running":
            guard.gluetun.set_status("running")  # does nothing when running; proves the role allows PUT
            lines.append("Reconnecting is allowed.")
        else:
            good = False
    except GluetunError as exc:
        return {"status": "error", "message": f"{exc}."}
    seen = exit_ip(guard.vpn_proxy)
    if not seen:
        good = False
        lines.append("Dispatcharr can't reach the internet.")
    elif address and not _same_exit(seen, address):
        good = False
        lines.append(f"Dispatcharr leaves from {seen}, NOT through this Gluetun.")
    else:
        lines.append("Dispatcharr goes through this Gluetun.")
    if guard.direct_proxy:
        direct = exit_ip(guard.direct_proxy)
        if not direct:
            good = False
            lines.append("The direct proxy does not work.")
        elif direct == seen:
            good = False
            lines.append("The direct proxy also goes through the VPN.")
        else:
            lines.append("The direct proxy bypasses the VPN.")
    else:
        lines.append("No direct proxy is set.")
    if guard.client is None:
        good = False
        lines.append("Redis is unavailable, so buffering can't be seen.")
    return {"status": "ok" if good else "partial", "message": " ".join(lines)}


def show_status(guard):
    state, lines = guard.load(), []
    try:
        address, place = guard.gluetun.public_ip()
        lines.append(f"VPN {guard.gluetun.status()}, exit {address or 'unknown'}{' (' + place + ')' if place else ''}.")
    except GluetunError as exc:
        lines.append(f"{exc}.")
    names = sorted(row["name"] for row in live_channels(guard.client).values() if row["state"] == "buffering")
    lines.append(f"Buffering now: {', '.join(names)}." if names else "Nothing is buffering.")
    recent = sum(time.time() - t < 3600 for t in state["reconnects"])
    lines.append(f"{recent} reconnect(s) in the last hour.")
    wait = state.get("next_check", 0) - time.time()
    if wait > 0:
        lines.append(f"Automatic tests resume in {int(wait // 60) + 1} min.")
    for row in reversed(state["history"][-3:]):
        lines.append(f"[{int((time.time() - row['at']) // 60)} min ago, {row['trigger']}] {describe(row)}")
    return {"status": "ok", "message": "\n".join(lines), "history": state["history"]}


# ----------------------------------------------------------------------------- Service


def _automatic(settings):
    return _text(settings, "mode", "auto") == "auto"


class Watcher:
    """Runs in the one process Dispatcharr elects."""

    def __init__(self, get_settings, data_dir, logger, dispatch=None):
        self.dispatch, self.queued_at = dispatch, 0
        self.get_settings, self.data_dir, self.logger = get_settings, data_dir, logger
        self.samples = deque()  # (time, channels buffering then)
        self.started = time.time()

    def triggered(self, guard, state, now):
        if not _flag(guard.settings, "watch_buffering", True):
            self.samples.clear()
            return False
        names = {key for key, row in live_channels(guard.client).items() if row["state"] == "buffering"}
        self.samples.append((now, names))
        while self.samples and now - self.samples[0][0] > 60:
            self.samples.popleft()
        if now < state.get("next_check", 0):
            return False
        # Summed over a minute, not consecutive: Dispatcharr's own failover to another
        # stream clears the state for a moment without curing a slow tunnel.
        totals = {}
        for _, channels in self.samples:
            for key in channels:
                totals[key] = totals.get(key, 0) + TICK_SECONDS
        if totals and max(totals.values()) >= _number(guard.settings, "confirm_seconds", 10, 5, 60):
            return True
        last = state["history"][-1]["at"] if state["history"] else 0
        since = max(now - EVENT_WINDOW, last, self.started)
        return bool(live_channels(guard.client)) and \
            buffering_events(since) >= _number(guard.settings, "event_count", 3, 1, 100)

    def restore_channels(self, guard):
        """Undo a notice whose process died. While one is in use the lock is held."""
        if guard.client is not None and guard.client.get(NOTICE_KEY) and not guard.client.get(LOCK_KEY):
            guard.notice.restore()

    def scheduled(self, guard, state, now):
        minutes = _number(guard.settings, "schedule_minutes", 0, 0, 10080)
        if not minutes or now < state.get("next_check", 0):
            return False
        if now - max(state.get("last_schedule", 0), self.started if not state["history"] else 0) < minutes * 60:
            return False
        return not viewers(guard.client) and not recording_now(self.logger)

    def tick(self, stop):
        guard = Guard(self.get_settings(), self.data_dir, self.logger, stop)
        guard.gluetun.recover()
        self.restore_channels(guard)
        state, now = guard.load(), time.time()
        if self.triggered(guard, state, now):
            self.samples.clear()
            self.start(guard, "buffering")
        elif self.scheduled(guard, state, now):
            self.start(guard, "schedule")

    def start(self, guard, trigger):
        """Queue the check for a Celery worker. This service may live in a gevent web worker,
        where a thread like this one can't reliably start ffmpeg or the speed test."""
        if time.time() - self.queued_at < QUEUE_SECONDS:
            return
        if self.dispatch is None:
            guard.check(trigger, _automatic(guard.settings))
            return
        self.queued_at = time.time()
        self.dispatch("fix", {"trigger": trigger})

    def serve(self, stop):
        self.logger.info("Gluetun Speed Guard: watching")
        stop.wait(STARTUP_DELAY)
        reported = ""
        while not stop.is_set():
            try:
                self.tick(stop)
                reported = ""
            except Exception as exc:
                problem = f"{type(exc).__name__}: {exc}"
                if problem != reported:  # once, not every five seconds
                    self.logger.exception("Gluetun Speed Guard: %s", problem)
                reported = problem
            finally:
                _close_db()
            stop.wait(TICK_SECONDS)


def _manifest():
    try:
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "plugin.json"), encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return {}


_MANIFEST = _manifest()


class Plugin:
    name = _MANIFEST.get("name", "Gluetun Speed Guard")
    version = _MANIFEST.get("version", "0.0.0")
    description = _MANIFEST.get("description", "")
    author = _MANIFEST.get("author", "")
    fields = _MANIFEST.get("fields", [])
    actions = _MANIFEST.get("actions", [])

    def on_leader_acquired(self, context):
        logger = context.get("logger") or logging.getLogger(__name__)
        get_settings = context.get("get_settings") or (lambda: dict(context.get("settings") or {}))
        watcher = Watcher(get_settings, context["data_dir"], logger, context.get("dispatch_scheduled_task"))
        context["start_service"](watcher.serve, name="watcher")

    def on_leader_lost(self, context):
        pass  # Dispatcharr stops the service thread itself

    def stop(self, context):
        """On disable, delete or reload: never leave behind a tunnel this plugin stopped."""
        if not context.get("data_dir"):
            return
        guard = Guard(context.get("settings"), context["data_dir"], context.get("logger") or logging.getLogger(__name__))
        try:
            guard.gluetun.recover(grace=0)
        except GluetunError as exc:
            guard.logger.error("Gluetun Speed Guard: %s", exc)

    def run(self, action, params, context):
        if not context.get("data_dir"):
            return {"status": "error", "message": "Gluetun Speed Guard needs Dispatcharr 0.34.0 or newer."}
        guard = Guard(context.get("settings"), context["data_dir"],
                      context.get("logger") or logging.getLogger(__name__), progress=context.get("report_progress"))
        if action == "check_setup":
            return check_setup(guard)
        if action == "diagnose":
            return guard.check("manual", act=False)
        if action == "fix":
            trigger = (params or {}).get("trigger")
            if trigger in ("buffering", "schedule"):  # queued by the watcher
                return guard.check(trigger, _automatic(guard.settings))
            return guard.check("manual", act=True)
        if action == "reconnect":
            return guard.reconnect()
        if action == "test_notice":
            return guard.test_notice()
        if action == "status":
            return show_status(guard)
        return {"status": "error", "message": f"Unknown action: {action}"}
