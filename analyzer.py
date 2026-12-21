#!/usr/bin/env python3
"""SSH log analyzer: finds brute-force attackers and writes a self-contained HTML report.
Usage: python3 analyzer.py --demo | python3 analyzer.py /var/log/auth.log [--threshold 10]"""
import argparse, html, random, re
from collections import Counter
from datetime import datetime, timedelta

FAIL = re.compile(r"^\w{3}\s+\d+ (\d\d):\d\d:\d\d .*Failed password for (?:invalid user )?(\S+) from (\d{1,3}(?:\.\d{1,3}){3})")

def demo_log(n=600):
    random.seed(42)
    attackers, users, t, lines = ["203.0.113.50", "198.51.100.23", "192.0.2.77"], ["root", "admin", "ubuntu", "test", "oracle"], datetime(2026, 12, 1), []
    for _ in range(n):
        t += timedelta(seconds=random.randint(5, 400))
        stamp, pid, port = t.strftime("%b %e %H:%M:%S"), random.randint(1000, 9999), random.randint(30000, 60000)
        if random.random() < 0.8:
            ip = random.choice(attackers) if random.random() < 0.85 else f"10.0.{random.randint(0, 5)}.{random.randint(2, 250)}"
            lines.append(f"{stamp} web01 sshd[{pid}]: Failed password for invalid user {random.choice(users)} from {ip} port {port} ssh2")
        else:
            lines.append(f"{stamp} web01 sshd[{pid}]: Accepted publickey for deploy from 10.0.1.5 port {port} ssh2")
    return lines

def bars(items, color):
    top = max((v for _, v in items), default=1)
    rows = "".join(f'<text x="0" y="{i*28+16}" font-size="13" fill="currentColor">{html.escape(str(k))}</text>'
                   f'<rect x="130" y="{i*28+2}" width="{v/top*380:.0f}" height="18" fill="{color}"/>'
                   f'<text x="{136+v/top*380:.0f}" y="{i*28+16}" font-size="13" fill="currentColor">{v}</text>' for i, (k, v) in enumerate(items))
    return f'<svg viewBox="0 0 600 {len(items)*28}" width="100%">{rows}</svg>'

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("log", nargs="?"); ap.add_argument("--demo", action="store_true")
    ap.add_argument("--threshold", type=int, default=10); ap.add_argument("--out", default="report.html")
    a = ap.parse_args()
    if not (a.log or a.demo): ap.error("give a log file or --demo")
    lines = demo_log() if a.demo else open(a.log, errors="replace").read().splitlines()
    ips, users, hours = Counter(), Counter(), Counter()
    for ln in lines:
        m = FAIL.match(ln)
        if m: hours[f"{m[1]}:00"] += 1; users[m[2]] += 1; ips[m[3]] += 1
    flagged = [ip for ip, c in ips.items() if c >= a.threshold]
    print(f"{sum(ips.values())} failed logins from {len(ips)} IPs. Flagged ({a.threshold}+ attempts): {', '.join(flagged) or 'none'}")
    block = "\n".join(f"sudo ufw deny from {ip}" for ip in flagged) or "# nothing to block"
    page = f"""<!DOCTYPE html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SSH report</title><style>body{{font:16px/1.6 system-ui;max-width:720px;margin:40px auto;padding:0 16px;color:#14202e}}
h2{{margin-top:32px}}pre{{background:#0e1626;color:#d6e2ff;padding:14px;overflow:auto}}.k{{font-size:2rem;font-weight:700;color:#b3261e}}</style>
<h1>SSH brute-force report</h1><p><span class="k">{sum(ips.values())}</span> failed logins from {len(ips)} IPs. <b>{len(flagged)}</b> flagged.</p>
<h2>Top source IPs</h2>{bars(ips.most_common(8), "#b3261e")}<h2>Usernames tried</h2>{bars(users.most_common(8), "#0b7a75")}
<h2>Attempts by hour</h2>{bars(sorted(hours.items()), "#2457ff")}<h2>Suggested firewall rules</h2><pre>{html.escape(block)}</pre></html>"""
    open(a.out, "w").write(page); print(f"Wrote {a.out}")

main()
