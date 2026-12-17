# Security

## Design

- **Local only.** The bridge talks to Polymath on `127.0.0.1` and to Hyprland through Unix sockets in
  `$XDG_RUNTIME_DIR`. It opens no listening sockets and makes no other network connections.
- **TLS is always verified** against Polymath's own certificate (read from the `publicKeyLocation` in Polymath's
  `keys.json`; the certificate must be a regular file inside `$HOME`, owned by you, in directories that are not
  group/world-writable). No system CAs, no option to disable verification.
- **Least data.** Window titles are never read, stored, sent or logged. Window classes go to Polymath only (see the
  Privacy section of the README and `send_unmapped`). `keys.json` is read for `apiActive`, `openPort`,
  `publicKeyLocation` and the permission flags only; nothing from it is printed or logged.
- **Secrets.** The API key lives in libsecret (`secret-tool`), is passed on stdin, never in argv, config files or
  logs. Errors carry an error type and HTTP status only – never response bodies, headers or keys.
- **Registration** happens only from the CLI with the user at the keyboard; the service never opens Polymath's
  dialog and never retries a denied (403) request automatically.
- **Input validation.** Window classes and layouts from Hyprland are length- and charset-checked before use; event
  lines are size-limited; Hyprland's socket directory must belong to you and not be group/world-writable.
- **Sandboxing.** The systemd unit runs with `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome=read-only`,
  `PrivateTmp`, `PrivateDevices`, `MemoryDenyWriteExecute`, a system-call filter and restricted address families.
- **No dependencies** outside the Python standard library.

## Known limitations

- Any process of your user can read the libsecret entry while the keyring is unlocked, and can send requests with the
  bridge's app name – Polymath's app identity is the `User-Agent` header. Only click "Allow" in Polymath for a
  registration you started yourself.
- Polymath's permission flags are global for all registered apps. The bridge needs none of the optional flags; keep
  "network access" to the API off.
- `IPAddressAllow`/`IPAddressDeny` are not enforced for systemd user units, so the unit does not use them.

## Reporting a vulnerability

Please report vulnerabilities privately via GitHub private vulnerability reporting instead of opening a public issue. Issues in Polymath itself should be reported to the Flux Keyboard team.
