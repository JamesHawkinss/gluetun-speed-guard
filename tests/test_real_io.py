"""Real sockets and, where it is installed, real ffmpeg."""
import json
import re
import shutil
import subprocess
import types
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import requests
from conftest import ROOT

needs_ffmpeg = pytest.mark.skipif(not shutil.which("ffmpeg"), reason="ffmpeg is not installed")


def serve(rate_mbps=0, code=200):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(code)
            self.end_headers()
            block, start, sent = b"x" * 16384, time.monotonic(), 0
            try:
                while code == 200 and time.monotonic() - start < 20:
                    self.wfile.write(block)
                    sent += len(block)
                    ahead = sent * 8 / 1e6 / rate_mbps - (time.monotonic() - start)
                    if ahead > 0:
                        time.sleep(ahead)
            except OSError:
                pass

        def log_message(self, *a):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{server.server_address[1]}/"


def test_measures_a_throttled_link(env):
    mbps, _ = env.real_speedtest([serve(5)], seconds=5, connections=4)   # 4 x 5 Mbps
    assert 16 <= mbps <= 24


def test_a_refusal_moves_on_to_the_next_url(env):
    mbps, _ = env.real_speedtest([serve(code=429), serve(10)], seconds=4, connections=1)
    assert 8 <= mbps <= 12
    assert env.real_speedtest([serve(code=429)], seconds=4)[0] is None


def test_direct_probe_only_reaches_allowed_hosts():
    process = subprocess.Popen([sys.executable, str(ROOT / "direct-probe" / "direct_probe.py")],
                               env={"PORT": "18899", "ALLOWED_HOSTS": "nowhere.invalid"})
    try:
        time.sleep(1)
        with pytest.raises(requests.exceptions.ProxyError, match="403"):
            requests.get("https://example.com/", proxies={"https": "http://127.0.0.1:18899"}, timeout=5)
    finally:
        process.kill()


@needs_ffmpeg
def test_viewers_see_the_card_and_get_their_channel_back(env):
    env.settings["notice_enabled"] = True
    env.redis.play("abc", "buffering")
    env.redis.play("local")
    env.redis.d["live:channel:local:metadata"]["url"] = "http://127.0.0.1:1/x"
    env.speeds = {env.gluetun.ip: 5}
    seen = {}

    def watch():
        while not env.redis.switches:
            time.sleep(0.02)
        url = env.redis.switches[0]["url"]
        start = time.monotonic()
        with requests.get(url, stream=True, timeout=5) as response:
            seen["data"] = b"".join(response.iter_content(65536))   # ends when the card is taken down
        seen["seconds"] = time.monotonic() - start

    env.p.SETTLE_SECONDS = 4
    thread = threading.Thread(target=watch)
    thread.start()
    assert env.guard().check("buffering", True)["result"]["fixed"]
    thread.join(10)
    card, back = env.redis.switches
    assert card["stream_id"] is None and "127.0.0.1" in card["url"]
    assert (back["url"], back["stream_id"], back["m3u_profile_id"]) == ("http://provider/abc.ts", 7, 3)
    assert seen["data"][0] == 0x47 and len(seen["data"]) * 8 / 1e6 / seen["seconds"] > 2   # filler keeps it flowing
    assert env.p.NOTICE_KEY not in env.redis.d


@needs_ffmpeg
@pytest.mark.parametrize("video,size,pixels,audio,channels", [
    ("h264", "1920x1080", "yuv420p", "ac3", "5.1(side)"), ("hevc", "1920x1080", "yuv420p10le", "eac3", "stereo"),
    ("h264", "1280x720", "yuv420p", "aac", "stereo"), ("mpeg2video", "720x576", "yuv420p", "mp2", "stereo")])
def test_card_matches_the_channel(env, tmp_path, video, size, pixels, audio, channels):
    card = tmp_path / "card.png"
    env.p.draw_card(str(card), env.p.NOTICE_TEXT)
    fmt = env.p.card_format({"video_codec": video, "resolution": size, "pixel_format": pixels, "source_fps": "50.0",
                             "audio_codec": audio, "audio_channels": channels, "sample_rate": "48000"})
    begun = time.monotonic()
    out = subprocess.run(env.p.card_command(str(card), fmt, 3), capture_output=True, timeout=30)
    assert time.monotonic() - begun < 6, out.stderr
    text = subprocess.run(["ffmpeg", "-i", "pipe:0", "-c", "copy", "-f", "null", "-"], input=out.stdout,
                          capture_output=True).stderr.decode()
    assert re.search(rf"Video: {video}.*{pixels}.*{size}.*50 fps", text), text
    assert re.search(rf"Audio: {audio}.*{re.escape(channels)}", text), text


def test_a_notice_left_by_a_dead_process_is_undone(env):
    env.redis.play("abc")
    env.redis.play("moved")
    env.redis.d["live:channel:abc:metadata"]["url"] = "card"
    env.redis.d[env.p.NOTICE_KEY] = env.p.json.dumps(
        [{"id": c, "url": f"http://provider/{c}.ts", "stream_id": "7", "m3u_profile": "3", "user_agent": "UA",
          "card": "card"} for c in ("abc", "moved")])
    env.watcher().tick(threading.Event())
    assert [s["channel_id"] for s in env.redis.switches] == ["abc"]


def test_a_reading_survives_a_late_refusal(env, monkeypatch):
    good, bad, calls = serve(5), serve(code=429), []
    real = requests.Session.get

    def get(self, url, **kw):
        calls.append(url)
        if len(calls) == 2:
            time.sleep(4)
            return real(self, bad, **kw)
        return real(self, good, **kw)

    monkeypatch.setattr(requests.Session, "get", get)
    assert 4 <= env.real_speedtest([good], seconds=8, connections=2)[0] <= 6


@needs_ffmpeg
def test_the_reason_for_no_card_is_given(env, monkeypatch):
    def message():
        return env.guard().test_notice(seconds=0)["message"]

    assert "turned off" in message()
    env.settings["notice_enabled"] = True
    assert "none is running" in message()
    env.redis.play("abc")
    channel = env.redis.d["live:channel:abc:metadata"]
    channel["state"] = "waiting_for_clients"
    assert "Channel abc is waiting_for_clients" in message()
    channel.update(state="active", video_codec="")
    assert "video_codec unknown, resolution 1280x720" in message()
    channel["video_codec"] = "h264"
    monkeypatch.setitem(env.p.VIDEO_ENCODERS, "h264", ["libmissing"])
    assert "libmissing" in message()
    monkeypatch.undo()


@pytest.mark.skipif(not shutil.which("ffprobe"), reason="ffprobe is not installed")
def test_the_format_is_read_from_the_buffer(env, monkeypatch):
    """A Proxy-profile channel: Dispatcharr records no format, so it comes from the video."""
    video = subprocess.run(
        ["ffmpeg", "-v", "error", "-f", "lavfi", "-i", "testsrc=s=1920x1080:r=50", "-f", "lavfi", "-i",
         "anullsrc=r=48000:cl=5.1", "-t", "3", "-c:v", "libx264", "-preset", "ultrafast", "-g", "25", "-pix_fmt",
         "yuv420p", "-c:a", "ac3", "-f", "mpegts", "pipe:1"], capture_output=True, timeout=60).stdout
    root, size = "live:channel:abc:input:buffer", 188 * 1394
    parts = [video[i:i + size] for i in range(0, len(video), size)]
    store = {f"{root}:chunk:{n}": part for n, part in enumerate(parts, 1)}
    store[f"{root}:index"] = str(len(parts)).encode()
    client = types.SimpleNamespace(get=store.get, mget=lambda keys: [store.get(k) for k in keys])
    core = types.ModuleType("core.utils")
    core.RedisClient = types.SimpleNamespace(get_buffer=lambda: client)
    monkeypatch.setitem(sys.modules, "core", types.ModuleType("core"))
    monkeypatch.setitem(sys.modules, "core.utils", core)

    fmt = env.p.card_format(env.p.probe_format(env.p.buffered_video("abc")))
    assert (fmt["video"], fmt["width"], fmt["height"], fmt["fps"]) == ("h264", 1920, 1080, 50)
    assert fmt["ids"] and fmt["newest"] is not None
    assert (fmt["audio"], fmt["rate"]) == ("ac3", 48000) and fmt["layout"].startswith("5.1")

    env.redis.play("abc")
    for field in ("video_codec", "resolution", "source_fps", "audio_codec"):
        del env.redis.d["live:channel:abc:metadata"][field]
    env.settings["notice_enabled"] = True
    assert "was shown" in env.guard().test_notice(seconds=0)["message"]
    assert len(env.redis.switches) == 2


def test_junk_in_the_buffer_gives_no_format(env):
    assert env.p.probe_format(b"") == {} and env.p.card_format(env.p.probe_format(b"x" * 5000)) is None


@pytest.mark.skipif(not shutil.which("ffprobe"), reason="ffprobe is not installed")
def test_channel_card_channel_is_one_timeline(env, tmp_path):
    """Provider stream, card, provider stream again: same IDs and no large timestamp jump."""
    def provider(start, seconds):
        return subprocess.run(
            ["ffmpeg", "-v", "error", "-f", "lavfi", "-i", "testsrc=s=1280x720:r=25", "-f", "lavfi", "-i",
             "anullsrc=r=48000:cl=stereo", "-t", str(seconds), "-c:v", "libx264", "-preset", "ultrafast", "-g", "25",
             "-pix_fmt", "yuv420p", "-c:a", "aac", "-streamid", "0:481", "-streamid", "1:482", "-mpegts_pmt_start_pid",
             "480", "-mpegts_service_id", "7", "-output_ts_offset", str(start), "-muxdelay", "0", "-muxpreload", "0",
             "-f", "mpegts", "pipe:1"], capture_output=True, timeout=60).stdout

    def look(data):
        out = subprocess.run(["ffprobe", "-v", "error", "-f", "mpegts", "-show_programs", "-show_packets", "-of", "json",
                              "pipe:0"], input=data, capture_output=True, timeout=30).stdout
        info = json.loads(out)
        program = info["programs"][0]
        ids = (program["program_num"], program["pmt_pid"], [s["id"] for s in program["streams"]])
        return ids, [float(p["pts_time"]) for p in info["packets"] if p["codec_type"] == "video"]

    before = provider(50000, 4)
    known = env.p.probe_format(before)
    fmt = {**env.p.card_format(known), "read_at": time.monotonic()}
    card = tmp_path / "card.png"
    env.p.draw_card(str(card), env.p.NOTICE_TEXT)
    shown = subprocess.run(env.p.card_command(str(card), fmt, 3), capture_output=True, timeout=30)
    assert shown.returncode == 0, shown.stderr
    (ids, first), (card_ids, second) = look(before), look(shown.stdout)
    assert card_ids == ids == (7, 480, ["0x1e1", "0x1e2"])
    assert abs(second[0] - first[-1]) < 0.5
    assert abs(second[-1] - 50007) < 1


def fake_buffer(monkeypatch, store, switches):
    client = types.SimpleNamespace(get=store.get, mget=lambda keys: [store.get(k) for k in keys],
                                   zrange=lambda key, a, b: switches[-1:])
    core = types.ModuleType("core.utils")
    core.RedisClient = types.SimpleNamespace(get_buffer=lambda: client)
    monkeypatch.setitem(sys.modules, "core", types.ModuleType("core"))
    monkeypatch.setitem(sys.modules, "core.utils", core)


def sample(start, seconds=3):
    return subprocess.run(
        ["ffmpeg", "-v", "error", "-f", "lavfi", "-i", "testsrc=s=640x360:r=25", "-f", "lavfi", "-i",
         "anullsrc=r=48000:cl=stereo", "-t", str(seconds), "-c:v", "libx264", "-preset", "ultrafast", "-g", "25",
         "-pix_fmt", "yuv420p", "-c:a", "aac", "-output_ts_offset", str(start), "-muxdelay", "0", "-muxpreload", "0",
         "-f", "mpegts", "pipe:1"], capture_output=True, timeout=60).stdout


@pytest.mark.skipif(not shutil.which("ffprobe"), reason="ffprobe is not installed")
def test_the_card_leaves_room_for_what_the_provider_resends(env, monkeypatch):
    """Card for 6 s with 2 s of room, then a provider that resends 2 s: no step back in time."""
    root = "live:channel:abc:input:buffer"
    store, switches = {f"{root}:chunk:1": sample(40000), f"{root}:index": b"1"}, [b"1"]
    fake_buffer(monkeypatch, store, switches)
    env.redis.play("abc")
    for field in ("video_codec", "resolution", "source_fps", "audio_codec"):
        del env.redis.d["live:channel:abc:metadata"][field]
    env.settings["notice_enabled"] = True
    notice = env.guard().notice
    with open(notice.overlap_file, "w") as handle:
        json.dump({"abc": 2.0}, handle)
    notice.show()
    fmt = next(iter(notice.formats.values()))
    assert (fmt["lag"], fmt["burst"]) == (2.0, 0)

    got, begun = b"", time.monotonic()
    with requests.get(env.redis.switches[0]["url"], stream=True, timeout=5) as card:
        for part in card.iter_content(188 * 32):
            got += part
            if time.monotonic() - begun > 6:
                break
    live = fmt["newest"] + time.monotonic() - fmt["read_at"]
    shown = env.p.probe_format(got)["timeline"]
    assert abs(live - shown["newest"] - 2) < 0.7

    provider = sample(live - 2)
    publish = env.redis.publish

    def returning(topic, raw):
        publish(topic, raw)
        store.update({f"{root}:chunk:2": provider, f"{root}:index": b"2"})
        switches.append(b"2")
    monkeypatch.setattr(env.redis, "publish", returning)
    notice.restore()
    assert env.redis.switches[-1]["url"] == "http://provider/abc.ts"
    assert abs(env.p.probe_format(provider)["timeline"]["oldest"] - shown["newest"]) < 0.7
    assert abs(notice._overlaps()["abc"] - 2.3) < 0.5


def test_pacing_starts_at_half_speed(env, monkeypatch):
    now = [0.0]
    monkeypatch.setattr(env.p, "time", types.SimpleNamespace(
        monotonic=lambda: now[0], sleep=lambda s: now.__setitem__(0, now[0] + s)))

    def packet(seconds):
        base = int(seconds * 90000)
        return bytes([0x47, 1, 0, 0x20, 183, 0x10]) + (base >> 1).to_bytes(4, "big") + bytes([(base & 1) << 7, 0]) + b"\xff" * 176

    def sent_at(burst, lag):
        now[0], times = 0.0, []
        blocks = iter([packet(s) * 32 for s in range(11)] + [b""])
        for _ in env.p.paced(types.SimpleNamespace(read=lambda n: next(blocks)), burst, lag):
            times.append(round(now[0]))
        return times

    assert sent_at(0, 3) == [0, 2, 4, 6, 7, 8, 9, 10, 11, 12, 13]
    assert sent_at(6, 0) == [0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4]
