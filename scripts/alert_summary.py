#!/usr/bin/env python3
"""
Summarize the engine's JSONL alerts: counts per rule / ATT&CK technique / source IP,
plus the most recent incidents.

Usage:
    python3 scripts/alert_summary.py                       # alerts/alerts.jsonl
    python3 scripts/alert_summary.py path/to/alerts.jsonl --last 20
"""
import argparse
import json
import sys
from collections import Counter
from pathlib import Path

DEFAULT = Path(__file__).resolve().parent.parent / "alerts" / "alerts.jsonl"


def load(path):
    alerts, bad = [], 0
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                alerts.append(json.loads(line))
            except json.JSONDecodeError:
                bad += 1
    if bad:
        print(f"[!] Skipped {bad} malformed line(s)", file=sys.stderr)
    return alerts


def table(title, counter):
    print(f"\n{title}")
    for key, n in counter.most_common():
        print(f"  {n:>5}  {key}")


def main():
    ap = argparse.ArgumentParser(description="Summarize Mini-SOC alerts")
    ap.add_argument("file", nargs="?", default=DEFAULT)
    ap.add_argument("--last", type=int, default=10, help="how many recent incidents to list")
    args = ap.parse_args()

    try:
        alerts = load(args.file)
    except FileNotFoundError:
        sys.exit(f"No alerts file at {args.file} (the engine creates it on the first incident)")
    if not alerts:
        sys.exit("Alerts file is empty")

    print(f"{len(alerts)} incident(s) from {alerts[0]['@timestamp']} to {alerts[-1]['@timestamp']}")
    table("By severity:", Counter(a["rule"]["severity"] for a in alerts))
    table("By rule / ATT&CK technique:", Counter(
        f"{a['rule']['id']:<15} {a['threat']['technique']['id']:<10} {a['threat']['technique']['name']}"
        for a in alerts))
    table("By source IP:", Counter(a["source"]["ip"] for a in alerts))
    table("By response result:", Counter(a["action"]["result"] for a in alerts))

    print(f"\nLast {min(args.last, len(alerts))} incident(s):")
    for a in alerts[-args.last:]:
        print(f"  {a['@timestamp']}  {a['rule']['severity']:<8} {a['rule']['id']:<15} "
              f"{a['source']['ip']:<15} -> {a['action']['result']}")


if __name__ == "__main__":
    main()
