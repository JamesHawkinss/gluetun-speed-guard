import fnmatch
import importlib.util
import json
import logging
import pathlib
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent


class FakeRedis:
    """Enough of redis-py, plus a channel owner that carries out stream_switch events."""

    def __init__(self):
        self.d, self.switches = {}, []

    def set(self, k, v, nx=False, ex=None):
        if nx and k in self.d:
            return None
        self.d[k] = v
        return True

    def get(self, k):
        return self.d.get(k)

    def delete(self, k):
        self.d.pop(k, None)

    def expire(self, k, ttl):
        return k in self.d

    def scan_iter(self, match="*", count=None):
        return [k for k in list(self.d) if fnmatch.fnmatchcase(k, match)]

    def hgetall(self, k):
        return dict(self.d[k])

    def hget(self, k, f):
        return self.d[k].get(f)

    def scard(self, k):
        return len(self.d.get(k, ()))

    def publish(self, topic, raw):
        event = json.loads(raw)
        self.switches.append(event)
        self.d[f"live:channel:{event['channel_id']}:metadata"]["url"] = event["url"]
        self.d[f"live:channel:{event['channel_id']}:switch_status"] = "switched"

    def play(self, cid="abc", state="active", watching=1):
        self.d[f"live:channel:{cid}:metadata"] = {
            "state": state, "channel_name": f"Channel {cid}", "url": f"http://provider/{cid}.ts",
            "stream_id": "7", "m3u_profile": "3", "user_agent": "UA", "total_bytes": "1000",
            "video_codec": "h264", "resolution": "1280x720", "source_fps": "25", "audio_codec": "aac"}
        self.d[f"live:channel:{cid}:clients"] = set(range(watching))


class FakeGluetun:
    """Gluetun's control server: PUT status semantics and pool cycling as in its source."""

    def __init__(self, pool=("198.51.100.1", "203.0.113.2", "192.0.2.3"), key="k"):
        self.pool, self.key = list(pool), key
        self.index, self.state, self.calls = 0, "running", []
        self.fail_starts = 0
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def reply(self, code, body):
                data = json.dumps(body).encode()
                self.send_response(code)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                if self.headers.get("X-API-Key") != outer.key:
                    return self.reply(401, {})
                if self.path == "/v1/vpn/status":
                    return self.reply(200, {"status": outer.state})
                ip = outer.ip if outer.state == "running" else ""
                self.reply(200, {"public_ip": ip, "city": "Zurich", "country": "Switzerland"})

            def do_PUT(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if self.headers.get("X-API-Key") != outer.key:
                    return self.reply(401, {})
                wanted = body["status"]
                outer.calls.append(wanted)
                if wanted == "running" and outer.state == "stopped":
                    if outer.fail_starts:
                        outer.fail_starts -= 1
                        return self.reply(500, {})
                    outer.index = (outer.index + 1) % len(outer.pool)
                outer.state = wanted
                self.reply(200, {"outcome": wanted})

            def log_message(self, *a):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    @property
    def ip(self):
        return self.pool[self.index]


class Env:
    def __init__(self, tmp_path, monkeypatch):
        spec = importlib.util.spec_from_file_location("guard_plugin", ROOT / "gluetun_speed_guard" / "plugin.py")
        self.p = p = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(p)
        self.redis, self.gluetun = FakeRedis(), FakeGluetun()
        self.speeds = {}          # exit address -> Mbps, or None when the test fails
        self.direct = None        # Mbps through the direct proxy
        self.tests = []
        self.recording = False
        self.data = tmp_path
        self.settings = {"gluetun_url": self.gluetun.url, "gluetun_api_key": "k", "speedtest": "http"}
        p.SETTLE_SECONDS = p.STARTUP_DELAY = 0
        p.ADDRESS_TIMEOUT = 2
        monkeypatch.setattr(p, "_redis", lambda: self.redis)
        monkeypatch.setattr(p, "recording_now", lambda logger: self.recording)

        def exit_ip(proxy=""):
            if proxy:
                return "9.9.9.9" if self.direct is not None else ""
            return self.gluetun.ip if self.speeds.get(self.gluetun.ip, 100) != "dead" else ""

        def speedtest(urls, proxy="", seconds=8, connections=4, enough=1e9):
            self.tests.append(proxy or "tunnel")
            speed = self.direct if proxy else self.speeds.get(self.gluetun.ip, 100)
            return (None, "HTTP 403") if speed in (None, "dead") else (speed, "")

        self.real_speedtest = p.speedtest
        monkeypatch.setattr(p, "exit_ip", exit_ip)
        monkeypatch.setattr(p, "speedtest", speedtest)

    def guard(self):
        guard = self.p.Guard(self.settings, str(self.data), logging.getLogger("test"))
        guard.gluetun.poll = 0.02
        return guard

    def watcher(self):
        return self.p.Watcher(lambda: self.settings, str(self.data), logging.getLogger("test"))


@pytest.fixture
def env(tmp_path, monkeypatch):
    e = Env(tmp_path, monkeypatch)
    yield e
    e.gluetun.server.shutdown()
