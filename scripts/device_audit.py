#!/usr/bin/env python3
"""
device_audit.py — read-only audit of YOUR OWN desktop for remote-access activity.

Reports: established/listening connections with owning process, remote-access
ports and tools (ssh, VNC, RDP, AnyDesk, nc, ...), and persistence spots
(authorized_keys, cron, launch agents, scheduled tasks, startup items).
Nothing is modified or sent anywhere. Stdlib only; Linux, macOS, Windows.

Usage:
    python3 scripts/device_audit.py [--json] [--lan 192.168.1.0/24,192.168.2.0/24] [--history]

--lan      your own subnets; private peers outside them are flagged
--history  login history, known Wi-Fi networks, Bluetooth devices, SSH hosts
           (only what the OS still keeps — often weeks, not months)

Run it on each desktop you own. For phones/tablets see docs/device-audit.md.
"""
import ipaddress
import json
import os
import platform
import re
import shutil
import subprocess
import sys

REMOTE_PORTS = {
    22: "SSH", 23: "Telnet", 3389: "RDP", 5900: "VNC", 5938: "TeamViewer",
    7070: "AnyDesk", 21115: "RustDesk", 4444: "Metasploit default",
    1337: "common backdoor", 31337: "common backdoor", 5985: "WinRM", 5986: "WinRM",
}
REMOTE_TOOLS = (
    "ssh", "sshd", "telnet", "nc", "ncat", "netcat", "socat", "teamviewer",
    "anydesk", "rustdesk", "vnc", "x11vnc", "tigervnc", "screenconnect",
    "connectwise", "ngrok", "frpc", "chisel", "cloudflared", "tailscaled",
    "zerotier", "meterpreter", "mstsc", "rdpclip", "winrm", "psexec",
    "radmin", "splashtop", "logmein",
)
SELF_PIDS = {str(os.getpid())}


def run(cmd):
    if not shutil.which(cmd[0]):
        return ""
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=60).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def is_private(ip):
    ip = ip.lower().replace("::ffff:", "")
    return bool(re.match(
        r"^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|::1|fe80|\[::1\])", ip))


def split_addr(addr):
    host, _, port = addr.rpartition(":")
    return host.strip("[]"), int(port) if port.isdigit() else 0


def connections():
    """Yield dicts: state, local, remote, process."""
    system = platform.system()
    rows = []
    if system == "Linux":
        for line in run(["ss", "-tunap"]).splitlines()[1:]:
            f = line.split()
            if len(f) < 6:
                continue
            m = re.search(r'\("([^"]+)",pid=(\d+)', line)
            rows.append({"state": f[1], "local": f[4], "remote": f[5],
                         "process": f"{m.group(1)}[{m.group(2)}]" if m else "?"})
    elif system == "Darwin":
        for line in run(["lsof", "-i", "-nP"]).splitlines()[1:]:
            f = line.split()
            if len(f) < 9:
                continue
            name = " ".join(f[8:])
            state = (re.search(r"\((\w+)\)", name) or [None, "?"])[1]
            local, _, remote = name.split(" ")[0].partition("->")
            rows.append({"state": state, "local": local, "remote": remote or "*",
                         "process": f"{f[0]}[{f[1]}]"})
    elif system == "Windows":
        names = {}
        for line in run(["tasklist", "/fo", "csv", "/nh"]).splitlines():
            p = [x.strip('"') for x in line.split('","')]
            if len(p) > 1:
                names[p[1]] = p[0]
        for line in run(["netstat", "-ano"]).splitlines():
            f = line.split()
            if len(f) >= 5 and f[0] == "TCP":
                rows.append({"state": f[3], "local": f[1], "remote": f[2],
                             "process": f"{names.get(f[4], '?')}[{f[4]}]"})
    return rows


def analyse_connections(rows):
    findings = []
    for r in rows:
        proc = r["process"].lower()
        lhost, lport = split_addr(r["local"])
        rhost, rport = split_addr(r["remote"]) if r["remote"] not in ("*", "") else ("", 0)
        state = r["state"].upper()
        tool = next((t for t in REMOTE_TOOLS if proc.startswith(t)), None)
        if state in ("LISTEN", "LISTENING") and lport in REMOTE_PORTS and lhost not in ("127.0.0.1", "::1"):
            findings.append(("HIGH", f"Listening for {REMOTE_PORTS[lport]} on {r['local']} ({r['process']})"))
        if state in ("ESTAB", "ESTABLISHED") and rhost and not is_private(rhost):
            if tool or rport in REMOTE_PORTS or lport in REMOTE_PORTS:
                findings.append(("HIGH", f"Remote-access style connection {r['local']} -> {r['remote']} ({r['process']})"))
        elif state in ("ESTAB", "ESTABLISHED") and tool:
            findings.append(("MEDIUM", f"Remote tool on LAN connection {r['local']} -> {r['remote']} ({r['process']})"))
    return findings


def persistence():
    home = os.path.expanduser("~")
    system = platform.system()
    paths = [os.path.join(home, ".ssh", "authorized_keys"), "/etc/ssh/sshd_config"]
    if system == "Linux":
        paths += ["/etc/crontab", "/etc/cron.d", os.path.join(home, ".config", "autostart"),
                  os.path.join(home, ".config", "systemd", "user"), "/etc/rc.local"]
    elif system == "Darwin":
        paths += [os.path.join(home, "Library", "LaunchAgents"),
                  "/Library/LaunchAgents", "/Library/LaunchDaemons"]
    elif system == "Windows":
        appdata = os.environ.get("APPDATA", "")
        paths += [os.path.join(appdata, "Microsoft", "Windows", "Start Menu", "Programs", "Startup")]
    out = []
    for p in paths:
        if os.path.isfile(p):
            out.append(("INFO", f"{p} (modified {int(os.path.getmtime(p))}, "
                                f"{sum(1 for _ in open(p, errors='ignore'))} lines)"))
        elif os.path.isdir(p) and os.listdir(p):
            out.append(("INFO", f"{p}: {', '.join(sorted(os.listdir(p))[:15])}"))
    if system == "Windows":
        tasks = run(["schtasks", "/query", "/fo", "csv", "/nh"])
        out.append(("INFO", f"{len(tasks.splitlines())} scheduled tasks (review: schtasks /query /v)"))
    else:
        cron = run(["crontab", "-l"]).strip()
        if cron:
            out.append(("INFO", "user crontab: " + cron.replace("\n", " | ")[:300]))
    return out


def in_lan(ip, nets):
    try:
        a = ipaddress.ip_address(ip.lower().replace("::ffff:", ""))
    except ValueError:
        return False
    return any(a in n for n in nets)


def lan_findings(rows, nets):
    out = []
    for r in rows:
        if r["remote"] in ("*", "") or r["state"].upper() not in ("ESTAB", "ESTABLISHED"):
            continue
        host, _ = split_addr(r["remote"])
        if is_private(host) and not in_lan(host, nets) and not host.lower().replace("::ffff:", "").startswith(("127.", "::1")):
            out.append(("MEDIUM", f"Private peer outside your LANs: {r['remote']} ({r['process']})"))
    return out


def history():
    """Best-effort history from what the OS retains."""
    system = platform.system()
    home = os.path.expanduser("~")
    out = []
    if system in ("Linux", "Darwin"):
        out.append(("HIST", "Logins (last -F -n 200):\n" + run(["last", "-F", "-n", "200"])))
        kh = os.path.join(home, ".ssh", "known_hosts")
        if os.path.isfile(kh):
            hosts = [l.split()[0] for l in open(kh, errors="ignore") if l.strip() and not l.startswith("#")]
            out.append(("HIST", f"known_hosts: {len(hosts)} entries (hashed entries start with |1|; "
                                f"no dates are stored): {', '.join(hosts[:30])}"))
    if system == "Linux":
        out.append(("HIST", "sshd logins since 6 months (journalctl):\n" +
                    run(["journalctl", "_COMM=sshd", "--since", "-6months", "--no-pager", "-g", "Accepted"])[-4000:]))
        out.append(("HIST", "Bluetooth devices:\n" + run(["bluetoothctl", "devices"])))
    elif system == "Darwin":
        out.append(("HIST", "Bluetooth:\n" + run(["system_profiler", "SPBluetoothDataType"])[:4000]))
        out.append(("HIST", "Preferred Wi-Fi networks (needs sudo for join dates):\n" +
                    run(["networksetup", "-listpreferredwirelessnetworks", "en0"])))
        out.append(("HIST", "Recent inbound/outbound SSH in unified log (last 7d):\n" +
                    run(["log", "show", "--last", "7d", "--predicate",
                         'process == "sshd" OR process == "screensharingd"', "--style", "compact"])[-4000:]))
    elif system == "Windows":
        out.append(("HIST", "RDP logons (Event 4624 type 10), last 200:\n" + run([
            "powershell", "-NoProfile", "-Command",
            "Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624} -MaxEvents 2000 | "
            "Where-Object { $_.Properties[8].Value -eq 10 } | Select -First 200 TimeCreated,"
            "@{n='IP';e={$_.Properties[18].Value}} | Format-Table -Auto | Out-String"])))
        out.append(("HIST", "Known Wi-Fi profiles:\n" + run(["netsh", "wlan", "show", "profiles"])))
    return out


def main():
    rows = connections()
    findings = analyse_connections(rows) + persistence()
    if "--lan" in sys.argv:
        nets = [ipaddress.ip_network(n.strip(), strict=False)
                for n in sys.argv[sys.argv.index("--lan") + 1].split(",")]
        findings += lan_findings(rows, nets)
    if "--history" in sys.argv:
        findings += history()
    if "--json" in sys.argv:
        print(json.dumps({"host": platform.node(), "os": platform.platform(),
                          "connections": rows, "findings": findings}, indent=2))
        return 1 if any(s == "HIGH" for s, _ in findings) else 0
    print(f"== {platform.node()} ({platform.platform()}) — {len(rows)} sockets ==")
    if not rows:
        print("No socket data (missing ss/lsof/netstat or insufficient rights; try sudo).")
    for sev, msg in sorted(findings, key=lambda x: ("HIGH", "MEDIUM", "INFO", "HIST").index(x[0])):
        print(f"[{sev}] {msg}")
    print("\nExternal established connections:")
    for r in rows:
        rh, _ = split_addr(r["remote"]) if r["remote"] not in ("*", "") else ("", 0)
        if r["state"].upper() in ("ESTAB", "ESTABLISHED") and rh and not is_private(rh):
            print(f"  {r['process']:<28} {r['remote']}")
    return 1 if any(s == "HIGH" for s, _ in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
