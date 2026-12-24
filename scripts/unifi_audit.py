#!/usr/bin/env python3
"""
unifi_audit.py — read-only audit of your own UniFi network (UDM / UDM Pro / UDM SE).

Reads clients, port forwards and firewall rules through the local UniFi Network
API and flags: devices outside your subnets, new devices, duplicate hostnames,
enabled port forwards, any/any allow rules. Optionally scans your subnets with
nmap for remote-access services. Nothing is changed; only metadata is read.

Setup (UniFi Network 9+): Settings -> Control Plane -> Integrations -> create a
read-only API key. Keep it local:

    export UNIFI_HOST=192.168.1.1
    export UNIFI_API_KEY=...            # never paste into chat / commit
    python3 scripts/unifi_audit.py --lan 192.168.1.0/24,192.168.2.0/24 [--scan] [--json]

Run it from a machine inside your LAN (Mac, Raspberry Pi), not on the UDM.
Only use it on networks you own or are authorised to audit.
"""
import ipaddress
import json
import os
import shutil
import ssl
import subprocess
import sys
import time
import urllib.request

REMOTE_PORTS = "22,23,3389,5900,5938,7070,5985,5986,445,21115"


def get(host, key, path, verify):
    ctx = ssl.create_default_context()
    if not verify:  # UDMs ship with a self-signed certificate
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(f"https://{host}/proxy/network/api/s/default/{path}",
                                 headers={"X-API-KEY": key, "Accept": "application/json"})
    with urllib.request.urlopen(req, context=ctx, timeout=20) as r:
        return json.load(r).get("data", [])


def in_nets(ip, nets):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in nets)


def analyse(clients, known, forwards, rules, nets, new_days):
    out = []
    now = time.time()
    names = {}
    for c in clients:
        label = c.get("name") or c.get("hostname") or c.get("mac")
        ip = c.get("ip", "")
        if ip and not in_nets(ip, nets):
            out.append(("HIGH", f"Active client outside your LANs: {label} {ip} ({c.get('mac')})"))
        names.setdefault((c.get("hostname") or "").lower(), []).append(c.get("mac"))
        if c.get("is_guest"):
            out.append(("INFO", f"Guest client: {label} {ip}"))
    for host, macs in names.items():
        if host and len(macs) > 1:
            out.append(("MEDIUM", f"Duplicate hostname '{host}' on {len(macs)} MACs: {', '.join(macs)}"))
    for c in known:
        first = c.get("first_seen")
        if first and now - first < new_days * 86400 and not c.get("name"):
            out.append(("MEDIUM", f"New unnamed device (first seen "
                                  f"{time.strftime('%Y-%m-%d', time.localtime(first))}): "
                                  f"{c.get('hostname') or '?'} {c.get('mac')} {c.get('oui', '')}"))
    for f in forwards:
        if f.get("enabled", True):
            out.append(("HIGH", f"Port forward '{f.get('name')}': WAN {f.get('dst_port')} -> "
                                f"{f.get('fwd')}:{f.get('fwd_port')} ({f.get('proto')})"))
    for r in rules:
        if r.get("enabled") and r.get("action") == "accept" and \
                r.get("src_address", "") in ("", "0.0.0.0/0") and r.get("dst_address", "") in ("", "0.0.0.0/0") \
                and r.get("protocol", "all") == "all":
            out.append(("MEDIUM", f"Broad allow rule: {r.get('name')} ({r.get('ruleset')})"))
    return out


def scan(nets):
    if not shutil.which("nmap"):
        return [("INFO", "nmap not installed — skipped service scan")]
    out = []
    for n in nets:
        res = subprocess.run(["nmap", "-sT", "-Pn", "-p", REMOTE_PORTS, "--open", "-oG", "-", str(n)],
                             capture_output=True, text=True, timeout=1800).stdout
        for line in res.splitlines():
            if line.startswith("Host:") and "Ports:" in line:
                host = line.split()[1]
                ports = [p.strip().split("/")[0] + "/" + p.strip().split("/")[4]
                         for p in line.split("Ports:")[1].split("\t")[0].split(",")]
                out.append(("MEDIUM", f"{host} exposes {', '.join(ports)}"))
    return out


def main():
    argv = sys.argv[1:]
    host, key = os.environ.get("UNIFI_HOST"), os.environ.get("UNIFI_API_KEY")
    if not host or not key or "--lan" not in argv:
        print(__doc__)
        return 2
    nets = [ipaddress.ip_network(n.strip(), strict=False)
            for n in argv[argv.index("--lan") + 1].split(",")]
    verify = "--verify-tls" in argv
    try:
        clients = get(host, key, "stat/sta", verify)
        known = get(host, key, "rest/user", verify)
        forwards = get(host, key, "rest/portforward", verify)
        rules = get(host, key, "rest/firewallrule", verify)
    except Exception as e:
        print(f"UniFi API error: {e}")
        return 2
    findings = analyse(clients, known, forwards, rules, nets, 30)
    if "--scan" in argv:
        findings += scan(nets)
    order = ("HIGH", "MEDIUM", "INFO")
    findings.sort(key=lambda x: order.index(x[0]))
    if "--json" in argv:
        print(json.dumps({"clients": len(clients), "findings": findings}, indent=2))
    else:
        print(f"== {len(clients)} active clients, {len(known)} known devices ==")
        for sev, msg in findings:
            print(f"[{sev}] {msg}")
    return 1 if any(s == "HIGH" for s, _ in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
