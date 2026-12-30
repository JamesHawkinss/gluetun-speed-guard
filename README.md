# Gluetun Speed Guard

A Dispatcharr plugin that notices buffering, works out whether the Gluetun VPN tunnel is the
bottleneck, and moves Gluetun to another server when it is. Viewers can be shown a card while that happens.

Needs Dispatcharr 0.34.0 or newer, with Dispatcharr's traffic going through Gluetun
(`network_mode: service:gluetun`, or Gluetun's HTTP proxy). Any Gluetun provider works,
including Proton, as long as your server filters allow more than one server.

## Install

1. Give the plugin a role in Gluetun's control server config, `/gluetun/auth/config.toml`:

   ```toml
   [[roles]]
   name = "dispatcharr"
   routes = ["GET /v1/vpn/status", "PUT /v1/vpn/status", "GET /v1/publicip/ip"]
   auth = "apikey"
   apikey = "generate one with: docker run --rm qmcgaw/gluetun genkey"
   ```

2. Restart Gluetun, then Dispatcharr.
3. In Dispatcharr, open Plugins, import `gluetun_speed_guard.zip` and enable it. Get it from this
   repository's Releases page, or build it with `./build.sh`.
4. Restart Dispatcharr once more. It requires that after you approve a plugin that listens on a
   port, which this one does (on 127.0.0.1 only) to serve the card.
5. Enter the API key, save, and press **Check setup**.

## Direct probe (recommended)

Everything Dispatcharr sends goes through the VPN, so on its own the plugin cannot tell a slow
VPN server from a slow home line. `direct-probe/` is a small proxy that runs outside the VPN and
gives it that comparison. It only reaches the speed test hosts. Do not publish its port.

```yaml
services:
  gluetun:
    # ...your existing settings...
    networks: [media]

  direct-probe:
    image: python:3.13-alpine
    command: python -u /direct_probe.py
    volumes: ["./direct-probe/direct_probe.py:/direct_probe.py:ro"]
    restart: unless-stopped
    networks:
      media:
        ipv4_address: 172.30.0.50

networks:
  media:
    ipam:
      config: [{ subnet: 172.30.0.0/24 }]
```

Then set **Direct (non-VPN) proxy URL** to `http://172.30.0.50:8899`. If you add test URLs,
list their hosts in the probe's `ALLOWED_HOSTS` too, and keep `1.1.1.1` there.

## How it decides

A check starts when a channel has buffered for 10 seconds of the last minute, or Dispatcharr has
logged 3 buffering events in 10 minutes. You can also run checks on a schedule while nobody watches.

| Tunnel | Direct line | Result | Reconnects |
|---|---|---|---|
| Fast enough | not tested | Provider, that stream, or transcoding load | No |
| Slow twice | Much faster | VPN server slow | Yes |
| Slow twice | Also slow | Your own line slow | No |
| Slow twice | No probe | Tunnel slow | Yes; if several servers are slow it says it may be your line |
| Dead | Works | VPN server down | Yes |
| Dead | No probe | Unknown, left to Gluetun's health check | No |
| Every test host refused | any | Test could not run | No |

"Fast enough" is the larger of **Minimum tunnel speed** and **Mbps per stream** times the channels
playing. What the streams use during the test counts towards the tunnel's result.

The tunnel is tested with Ookla's Speedtest CLI, which the plugin downloads on first use. Using it
accepts [Ookla's licence](https://www.speedtest.net/about/eula) and privacy terms. If Ookla fails,
plain downloads from seven built-in hosts take over; they also test the direct line, because the CLI
can't use a proxy. "Slow twice" means against two different hosts.

A reconnect stops and starts the VPN through Gluetun's API, checks the new server's speed, and tries
up to 3 servers. It is held back during DVR recordings, limited to 6 an hour, and followed by a
cooldown. Slow servers are remembered for 6 hours. If the plugin is interrupted between stop and
start, it starts the tunnel again on its next run. It leaves a VPN you stopped yourself alone.

## The on-screen notice (experimental, off by default)

When it is on, before the VPN stops, each playing live channel switches to a card, using the same mechanism as
Dispatcharr's own stream switch, then switches back. Set your own text or picture in the settings and
try it with **Test notice**.

- The card copies the channel's codecs, picture size and frame rate. It reads them
  from the channel's buffered video. A channel it can't match gets no card, and **Test notice** says why.
- On channels that use the Proxy stream profile, the card also continues the channel's timestamps and
  track IDs. It runs a few seconds behind, because providers resend their last few seconds on
  reconnect and a step back in time can cost a player its sound. The plugin measures that on each
  return and uses it the next time. With other profiles, Dispatcharr's ffmpeg restarts the timestamps at each switch, as in
  any failover. Some TV players freeze on a switch and need the channel reopened.
- Viewers see the card only after their player has played what it had already buffered. Try **Test notice** on your own player before relying on it.
- Catch-up and VOD viewers do not see the card.
- With Dispatcharr's web and Celery containers split, the card needs them to share a network
  namespace (both on `network_mode: service:gluetun`).
- Dispatcharr may briefly record the card's resolution and bitrate as that stream's statistics.

## Limits

- Buffering is only seen where Dispatcharr sees it: FFmpeg stream profiles, or any profile with
  **Advanced stream analysis** on in Dispatcharr's proxy settings.
- Every check uses data. An Ookla test runs for about 25 seconds at full speed, down and up.
- Gluetun chooses the next server. The plugin cannot ask for a particular one.

## Development

```bash
pip install pytest requests pillow ruff && pytest tests
```

The tests that play the card also need `ffmpeg`. `./build.sh` makes the zip in `dist/`.

GitHub Actions tests and builds every push. To publish a release, set the version in `plugin.json`,
then push a matching tag such as `v0.2.5`.

## Credits

Built on ideas from [Packet Slapper](https://github.com/write-erase/packet-slapper) and
[Gluetun Rotate](https://github.com/PilaScat/gluetun-rotate), both MIT. This plugin is MIT too.
