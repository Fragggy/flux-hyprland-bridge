# flux-hyprland-bridge

Makes the **app-specific profiles of the Flux Keyboard** work under **Hyprland** (Wayland).

Polymath, the Flux Keyboard companion app, detects the foreground application on Linux with `xprop` (X11) or with
its bundled GNOME/KDE helpers. Under Hyprland neither works, so profiles attached to an application never switch.
This small user service listens to Hyprland's event socket and feeds Polymath's documented **Linux detection
overrides** over its local API:

| Hyprland | Polymath API |
|---|---|
| focused window (`activewindow`) | `POST /v1/config/updateActiveProcess {"process": "<window class>"}` |
| windows opened/closed | `POST /v1/config/updateProcesses {"processes": ["<class>", …]}` |
| keyboard layout (`activelayout`) | `POST /v1/config/updateInputLanguage {"layout": "de"}` (xkb code, e.g. `us+dvorak`) |

Polymath forgets these values 20 s after the last authenticated request, so the bridge calls
`GET /v1/authentication/check` every 5 s and re-sends its full state after a reconnect, a Polymath restart or a
suspend/resume.

Python ≥ 3.12, **standard library only** (no dependencies). Hyprland is reached through its own sockets – no
`hyprctl` process, no shell.

## Install

```sh
# 1. code (any location works; the unit expects this one)
install -d -m 0700 ~/.local/lib/flux-hyprland-bridge
cp -r src/flux_hyprland_bridge ~/.local/lib/flux-hyprland-bridge/
#    optional: a command on PATH
#    pipx install .        (or: python3 -m pip install --user .)

# 2. register once with Polymath – open the Polymath window first (ideally fullscreen; a tiled Polymath window can
#    misbehave under Hyprland), then run this and click "Allow" in Polymath when the request appears
PYTHONPATH=~/.local/lib/flux-hyprland-bridge python3 -m flux_hyprland_bridge register

# 3. check
PYTHONPATH=~/.local/lib/flux-hyprland-bridge python3 -m flux_hyprland_bridge doctor

# 4. service
install -D -m 0644 systemd/flux-hyprland-bridge.service ~/.config/systemd/user/flux-hyprland-bridge.service
systemctl --user daemon-reload
systemctl --user enable --now flux-hyprland-bridge.service
journalctl --user -u flux-hyprland-bridge.service -f
```

Requirements: the Flux API enabled in Polymath's settings, `secret-tool` (libsecret) with an unlocked keyring for the
API key, optionally `notify-send` for the "registration missing" notification. If the keyring is still locked when
the service starts (typical right after boot), it waits up to 15 min, then exits with code 1 and systemd restarts it.
Exit codes 2 (invalid config/mapping) and 3 (403) are not restarted.

Registration: Polymath identifies apps by their `User-Agent`; this service registers as `flux-hyprland-bridge` and
stores the key in libsecret (`secret-tool lookup service flux-hyprland-bridge user api-key`). The **service never
registers by itself** – only `register` (you at the keyboard) opens Polymath's dialog. A denied request (403) is never
retried automatically, because repeated denials can get an app banned in Polymath.

## Make a profile follow an application

1. Start the application so its window exists, with the bridge running (the bridge sends the window classes as
   Polymath's process list).
2. In Polymath, open the profile and add the application under **"Associated Applications"** – pick the entry from
   the list (it is the Hyprland window class, e.g. `kitty`, `org.example.App`, or `brave-<domain>__-Default` for web apps).
3. If the profile should show a shortcut set, link them ("Link Profile & Shortcut Set").
4. **Save the configuration to the keyboard** in Polymath. Without this step the keyboard may keep showing an old
   copy of the profile (for example a generic "Profile 1").
5. Focus the window – the keyboard switches; focusing another app switches back.

`flux-hyprland-bridge doctor` shows the current layout and whether the focused window's class is plausible/mapped –
it never prints class names or titles.

## Configuration (optional)

`~/.config/flux-hyprland-bridge/config.toml` (mode 0600, see `config.example.toml`):

- `debounce_ms` – quiet time before a focus/layout change is sent (default 150 ms).
- `send_processes`, `send_layout` – switch the process list / input language off.
- `send_unmapped` – see Privacy.
- `[bridge.mapping]` – exact window class → name sent to Polymath. Usually not needed: Polymath matches the class
  the bridge sends. Defaults ship in `src/flux_hyprland_bridge/bridge/mapping.toml` (empty).
- `[keyboard] usb_devices` – `"VID:PID"` list of the keyboard's USB devices (default: the Flux keyboard
  `3761:4015` and the second Flux device `3761:0104`); when one of them re-appears in `/sys/bus/usb/devices` (replug)
  the bridge re-sends its full state once the devices have been stable for `reconnect_settle` seconds (default 8).
  `[]` turns this off.

## Privacy

- **Window titles are never read, sent or logged.** Only the text before the first comma of Hyprland's
  `activewindow>>CLASS,TITLE` event is decoded; the title part is discarded unread.
- Window **class names are sent to Polymath on localhost** (that is how it matches applications). Web-app classes
  contain the site's domain (`brave-<domain>__-Default`). Polymath is closed source and may store or forward them
  (e.g. to the keyboard). With `send_unmapped = false` the mapping becomes an allowlist: only mapped classes are sent,
  every other app is reported as `flux-hyprland-bridge-other` and left out of the process list (but then you cannot
  pick unmapped apps in Polymath's "Associated Applications" list).
- Logs contain state changes, counts and "mapped yes/no" only – no class names, no titles, no keys.
- TLS to Polymath is always verified against Polymath's own certificate (pinned, no system CAs).

## Polymath API behaviour relevant to the bridge

Observed with Polymath 1.5 on Linux; the official docs may differ:

- **Detection overrides expire** 20 s after the app's last authenticated request; values sent before a gap are not
  restored – the bridge re-sends them.
- **Matching** of the active process against a profile's associated applications is case-insensitive on the exact
  string (`org.example.App` = `org.example.app`, but not `org.example.App.Helper`).
- **Built-in presets** (the bundled shortcut sets for popular apps) carry only Windows executable names and macOS
  bundle IDs, so they never match on Linux – associate the app yourself as described above.
- **TLS:** Polymath's self-signed certificate lists `localhost`/`127.0.0.1` as DNS names but has no IP SAN. The client
  connects to `127.0.0.1` and verifies the certificate for the name `localhost`. The certificate path comes from
  `keys.json` (`publicKeyLocation`) and is re-read for every request (Polymath regenerates it on expiry).
- **Registration** (`POST /v1/authentication/register`) blocks until you answer the dialog in the Polymath window.
- **Profile feedback:** `WSS /v1/configChange` answers `{"route": "currentProfile"}` with
  `{"type": "Profile", "profile": "<name>", "code": 200}` and also pushes profile changes (within ~0.2 s of
  `updateActiveProcess`). No API call lists the profiles' associated applications.
- Polymath **ignores SIGTERM/SIGINT**; the bridge never signals it. A Polymath restart is detected through the
  keep-alive and the Polymath process start time in `/proc`, and the full state is re-sent.
- **Keyboard replug:** Polymath offers no connection signal and keeps answering 2xx while the keyboard is replugged;
  the bridge watches sysfs for the keyboard's USB devices instead (see `[keyboard]`).

## Development

```sh
python3 -m venv .venv && .venv/bin/pip install -e '.[test]'
.venv/bin/python -m pytest -q
```

Tests use a mock Polymath (HTTPS on a random local port with a throw-away certificate) and a fake Hyprland (Unix
sockets); all data is synthetic. Creating the test certificate needs the `openssl` CLI (or the `cryptography` package).

## License

See `LICENSE`.

