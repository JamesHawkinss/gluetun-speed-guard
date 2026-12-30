import os
import threading
import time

import pytest
from conftest import ROOT

A, B, C = "198.51.100.1", "203.0.113.2", "192.0.2.3"


def check(env, trigger="buffering", act=True):
    return env.guard().check(trigger, act)["result"]


# --- what it decides

def test_fast_tunnel_points_elsewhere_and_does_not_reconnect(env):
    env.speeds = {A: 80}
    assert check(env)["verdict"] == "source"
    assert env.gluetun.calls == []


def test_slow_tunnel_fast_line_reconnects(env):
    env.settings["direct_proxy_url"], env.direct = "http://direct", 200
    env.speeds = {A: 5, B: 90}
    result = check(env)
    assert result["verdict"] == "vpn" and result["fixed"]
    assert env.gluetun.calls == ["stopped", "running"] and env.gluetun.ip == B


def test_slow_line_does_not_reconnect(env):
    env.settings["direct_proxy_url"], env.direct = "http://direct", 8
    env.speeds = {A: 7}
    assert check(env)["verdict"] == "line"
    assert env.gluetun.calls == []


def test_without_a_direct_proxy_it_still_reconnects(env):
    env.speeds = {A: 5, B: 90}
    result = check(env)
    assert result["verdict"] == "vpn_unconfirmed" and result["fixed"]


def test_refused_speedtest_does_nothing(env):
    env.speeds = {A: None}
    assert check(env)["verdict"] == "inconclusive"
    assert env.gluetun.calls == []


def test_dead_tunnel(env):
    env.speeds = {A: "dead"}
    assert check(env)["verdict"] == "tunnel_down"
    env.settings["direct_proxy_url"], env.direct = "http://direct", 200
    assert check(env)["verdict"] == "vpn" and env.gluetun.ip == B


def test_traffic_outside_this_gluetun_never_reconnects(env, monkeypatch):
    monkeypatch.setattr(env.p, "exit_ip", lambda proxy="": "8.8.4.4")
    env.speeds = {A: 1}
    assert check(env)["verdict"] == "misrouted" and env.gluetun.calls == []


def test_more_channels_need_more_speed(env):
    for cid in "abcd":
        env.redis.play(cid)
    env.speeds = {A: 30, B: 90}
    assert check(env)["need"] == 40


def test_report_mode_changes_nothing(env):
    env.speeds = {A: 5}
    check(env, act=False)
    assert env.gluetun.calls == []


# --- reconnecting

def test_tries_servers_until_one_is_fast_and_skips_known_slow(env):
    env.speeds = {A: 5, B: 6, C: 90}
    result = check(env)
    assert [m["to"] for m in result["moves"]] == [B, C] and result["fixed"]
    env.speeds = {A: 90, B: 90, C: 4}
    result = check(env)          # A and B were slow within the last six hours
    assert [m["note"] for m in result["moves"][:2]] == ["known slow", "known slow"]


def test_all_slow_backs_off_and_points_at_the_line(env):
    env.speeds = {A: 5, B: 5, C: 5}
    out = env.guard().check("buffering", True)
    assert not out["result"]["fixed"] and "your own line" in out["message"]
    assert env.guard().load()["next_check"] - time.time() > 50 * 60


def test_single_server_pool_is_explained(env):
    env.gluetun.pool, env.speeds = [A], {A: 5}
    assert "may allow only one server" in env.guard().check("buffering", True)["message"]


def test_held_back_by_recording_and_hourly_limit(env):
    env.speeds, env.recording = {A: 5}, True
    assert "recording" in check(env)["held"]
    env.recording = False
    guard = env.guard()
    state = guard.load()
    state["reconnects"] = [time.time()] * 6
    guard.save(state)
    assert "hourly" in check(env)["held"]
    assert env.gluetun.calls == []


def test_start_is_retried(env):
    env.gluetun.fail_starts = 2
    env.guard().gluetun.cycle()
    assert env.gluetun.state == "running" and not os.path.exists(env.data / "restart_pending")


def test_interrupted_reconnect_is_recovered_but_a_manual_stop_is_left_alone(env):
    env.gluetun.state, env.gluetun.fail_starts = "running", 99
    with pytest.raises(env.p.GluetunError, match="COULD NOT RESTART"):
        env.guard().gluetun.cycle()
    assert env.gluetun.state == "stopped"
    env.gluetun.fail_starts = 0
    assert not env.guard().gluetun.recover()        # may still be in progress elsewhere
    assert env.guard().gluetun.recover(grace=0) and env.gluetun.state == "running"
    env.gluetun.state = "stopped"                    # by hand: no marker
    assert not env.guard().gluetun.recover(grace=0) and env.gluetun.state == "stopped"


def test_wrong_key_stops_nothing(env):
    env.settings["gluetun_api_key"] = "wrong"
    out = env.guard().check("buffering", True)
    assert out["status"] == "error" and "API key" in out["message"]
    assert env.gluetun.calls == [] and not os.path.exists(env.data / "restart_pending")


def test_one_run_at_a_time(env):
    env.redis.d[env.p.LOCK_KEY] = "someone else"
    assert env.guard().check("manual", True)["status"] == "partial"
    assert env.redis.d[env.p.LOCK_KEY] == "someone else"


# --- the watcher

def test_brief_buffering_is_ignored_and_failover_gaps_are_bridged(env):
    env.redis.play(state="buffering")
    watcher, guard, state, now = env.watcher(), env.guard(), env.guard().load(), time.time()
    assert not watcher.triggered(guard, state, now)
    env.redis.play(state="active")                    # Dispatcharr failed over to another stream
    assert not watcher.triggered(guard, state, now + 5)
    env.redis.play(state="buffering")
    assert watcher.triggered(guard, state, now + 10)
    assert not watcher.triggered(guard, {**state, "next_check": now + 999}, now + 15)


def test_tick_fixes_a_buffering_tunnel(env):
    env.redis.play(state="buffering")
    env.speeds = {A: 5, B: 90}
    watcher, stop = env.watcher(), threading.Event()
    watcher.tick(stop)
    watcher.tick(stop)
    assert env.gluetun.ip == B


def test_schedule_waits_until_idle(env):
    env.settings["schedule_minutes"] = "30"
    watcher, state = env.watcher(), {"history": [1], "last_schedule": 0}
    env.redis.play()
    assert not watcher.scheduled(env.guard(), state, time.time())
    env.redis.d.clear()
    assert watcher.scheduled(env.guard(), state, time.time())


def test_actions_and_manifest_agree(env):
    plugin = env.p.Plugin()
    context = {"settings": env.settings, "data_dir": str(env.data)}
    for action in plugin.actions:
        assert "Unknown action" not in plugin.run(action["id"], {}, context)["message"]
    sections = {f["id"] for f in plugin.fields if f["type"] == "section"}
    assert {f["section"] for f in plugin.fields if "section" in f} == sections


def test_one_slow_host_is_not_a_slow_tunnel(env, monkeypatch):
    readings = [(4, ""), (80, "")]
    monkeypatch.setattr(env.p, "speedtest", lambda *a: readings.pop(0))
    assert check(env)["verdict"] == "source" and env.gluetun.calls == []


def test_probe_allows_every_built_in_host(env):
    source = (ROOT / "direct-probe" / "direct_probe.py").read_text()
    assert all(url.split("/")[2] in source for url in env.p.TEST_URLS) and "1.1.1.1" in source


def test_unknown_formats_get_no_card(env):
    good = {"video_codec": "h264", "resolution": "1280x720", "audio_codec": "aac"}
    assert env.p.card_format(good)
    for change in ({"video_codec": "av1"}, {"resolution": None}, {"audio_codec": "opus"}, {"audio_channels": "7.1"}):
        assert env.p.card_format({**good, **change}) is None


def test_the_card_is_off_unless_asked_for(env):
    env.redis.play(state="buffering")
    env.speeds = {A: 5, B: 90}
    assert check(env)["fixed"] and env.redis.switches == []


def test_ookla_comes_first_and_downloads_are_the_fallback(env, monkeypatch):
    env.settings["speedtest"] = "ookla"
    monkeypatch.setattr(env.p, "ookla_speedtest", lambda folder: (88, ""))
    assert check(env)["tunnel"] == 88 and env.tests == []
    monkeypatch.setattr(env.p, "ookla_speedtest", lambda folder: (None, "Ookla: no result"))
    assert check(env)["tunnel"] == 100 and env.tests == ["tunnel"]


def test_the_watcher_queues_checks_once(env):
    env.redis.play(state="buffering")
    queued, watcher = [], env.watcher()
    watcher.dispatch = lambda action, params: queued.append((action, params))
    for _ in range(6):
        watcher.tick(threading.Event())
    assert queued == [("fix", {"trigger": "buffering"})] and env.gluetun.calls == []


def test_queued_checks_obey_report_mode(env):
    env.speeds, env.settings["mode"] = {A: 5}, "report"
    context = {"settings": env.settings, "data_dir": str(env.data)}
    env.p.Plugin().run("fix", {"trigger": "buffering"}, context)
    assert env.gluetun.calls == []
