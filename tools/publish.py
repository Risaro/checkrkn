#!/usr/bin/env python3
"""Replace a single source snapshot after validating all records."""
import argparse
import base64
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import subprocess
import time

REPO = "Risaro/checkrkn"


def snapshot(source, exclude, now):
    networks = [ipaddress.ip_network(line.split("#")[0].strip())
                for line in exclude.read_text().splitlines() if line.split("#")[0].strip()]
    if not networks:
        raise ValueError("supply the owned and allowed networks")
    rows = {}
    for number, line in enumerate(source.read_text().splitlines(), 1):
        raw, value = line.split("\t")
        ip = ipaddress.IPv4Address(raw)
        expiry = int(value)
        if expiry > now + 86500 or not ip.is_global or ip.is_multicast:
            raise ValueError(f"invalid address or time at line {number}")
        if expiry > now and not any(ip in net for net in networks):
            rows[ip] = max(rows.get(ip, 0), expiry)
    if len(rows) > 20000:
        raise ValueError("unexpected source size")
    return "".join(f"{ip}\t{rows[ip]}\n" for ip in sorted(rows)).encode()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("name")
    parser.add_argument("source", type=Path)
    parser.add_argument("--exclude", type=Path, required=True)
    parser.add_argument("--publish", action="store_true")
    parser.add_argument("--allow-empty", action="store_true")
    args = parser.parse_args()
    if not re.fullmatch("[a-z][a-z0-9-]{1,39}", args.name):
        parser.error("invalid source name")
    body = snapshot(args.source, args.exclude, int(time.time()))
    if not body and not args.allow_empty:
        parser.error("no active addresses")
    path = f"sources/{args.name}.tsv"
    print(path, "active", body.count(b"\n"))
    if not args.publish:
        return
    base = f"repos/{REPO}/contents/"
    files = json.loads(subprocess.check_output(["gh", "api", base + "sources?ref=main"]))
    old = next((f["sha"] for f in files if f["path"] == path), None)
    if old == hashlib.sha1(f"blob {len(body)}\0".encode() + body).hexdigest():
        print("unchanged")
        return
    update = dict(branch="main", message=f"Refresh {args.name} bans",
                  content=base64.b64encode(body).decode())
    if old:
        update["sha"] = old
    result = subprocess.check_output(["gh", "api", "-X", "PUT", base + path, "--input", "-"],
                                     input=json.dumps(update).encode())
    print(json.loads(result)["commit"]["sha"])


if __name__ == "__main__":
    main()
