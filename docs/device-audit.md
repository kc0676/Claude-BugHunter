# Device audit — who is my device talking to?

Defensive checklist for devices **you own**. Auditing other people's devices
without consent is illegal and out of scope.

## Desktop (Linux / macOS / Windows)

```bash
python3 scripts/device_audit.py          # human-readable
python3 scripts/device_audit.py --json   # machine-readable, exit 1 on HIGH findings
```

Read-only. Lists sockets with owning process, flags SSH/Telnet/RDP/VNC/AnyDesk/
TeamViewer/RustDesk/nc/ngrok-style listeners and outbound sessions, and shows
persistence locations (`authorized_keys`, cron, systemd user units, LaunchAgents,
Startup folder, scheduled tasks). Run with `sudo`/Administrator for full process
attribution. Review every HIGH finding; many are legitimate (your own SSH session).

Manual follow-ups: `last -a` / `who` (logins), `~/.ssh/known_hosts`,
`~/.ssh/authorized_keys` (unknown keys), `systemctl --user list-units`.

## Mobile — cannot be audited by a script on the device

iOS/Android sandbox apps, so use these instead:

- **Android**: Settings → Security → Device admin apps, Accessibility services,
  "Install unknown apps"; Play Protect scan; remove unknown remote-control apps
  (AnyDesk, TeamViewer QuickSupport, AirDroid). Optional: `adb shell dumpsys
  connectivity` / NetGuard (no-root firewall) to see per-app connections.
- **iOS**: Settings → General → VPN & Device Management (unknown profiles),
  Privacy & Security → App Privacy Report (per-app network domains), Lockdown
  Mode for high risk.
- **Whole network (best for phones)**: log DNS/connections on your router, Pi-hole
  or AdGuard Home, and review unknown destinations per device. For
  deeper stalkerware/spyware checks use MVT (Mobile Verification Toolkit) or
  Amnesty's tools.

## Home network view

`nmap -sn 192.168.0.0/24` (only your own network) to list devices; check the
router's connected-device list and port forwards (remote access you did not set up).

## History (3–6 months) and "only inside my two LANs"

```bash
python3 scripts/device_audit.py --lan 192.168.1.0/24,192.168.2.0/24 --history
```

`--lan` flags private peers outside your two subnets (replace with your UDM networks);
`--history` adds logins, Bluetooth devices, known Wi-Fi networks and SSH hosts.

**Limit:** a device only keeps what the OS logs. Login history (`last`, journald)
can reach back months; macOS unified logs usually only days; `known_hosts` has no
dates; nothing records past per-connection traffic. Real 3–6 month history must
come from the network side:

- **UniFi (UDM)**: Network app → Insights/Client history, Traffic & Flows (Traffic
  Identification/DPI), and Settings → System → Integrations / Logging → send
  Syslog (and flow export) to a server you own (Graylog, Loki, Splunk, Elastic) with
  ≥6 month retention. Alert on clients talking to RFC1918 ranges other than your
  two LANs, new MACs, and Wi-Fi client roaming to unknown APs.
- **Per Mac, going forward**: LuLu or Little Snitch (log of every outbound
  connection per app), plus a weekly cron/launchd run of `device_audit.py --json`
  appended to a log file to build your own history.

## Network side: UniFi (UDM) audit

`scripts/unifi_audit.py` reads clients, port forwards and firewall rules through the
local UniFi API (read-only API key, UniFi Network 9+) and flags clients outside your
subnets, new unnamed devices, duplicate hostnames, port forwards and broad allow
rules. `--scan` additionally runs nmap against your subnets for exposed SSH/RDP/VNC/SMB.

```bash
export UNIFI_HOST=192.168.1.1
export UNIFI_API_KEY=...   # keep local, never commit or paste
python3 scripts/unifi_audit.py --lan 192.168.1.0/24,192.168.2.0/24 --scan
```

Run it from a machine inside the LAN, only on networks you own or are authorised to
audit. In an office, inform staff and involve the works council / data protection
officer first; the script reads metadata only, no content.
