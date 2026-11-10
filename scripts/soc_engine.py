#!/usr/bin/env python3
"""
SOC Engine - SSH brute force + web attack (LFI / SQLi) detection
with automated response (SOAR) via iptables on the victim node.

Usage:
    python3 scripts/soc_engine.py --config configs/config.json
    python3 scripts/soc_engine.py --dry-run      # detect, but never block
"""
import argparse
import ipaddress
import json
import os
import re
import subprocess
import sys
import time
import urllib.parse
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_CONFIG = os.environ.get("SOC_CONFIG", "configs/config.json")
REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ALERTS_FILE = REPO_ROOT / "alerts" / "alerts.jsonl"
ALLOWED_PORTS = {22, 80}

IP_RE = r"\d{1,3}(?:\.\d{1,3}){3}"
# rsyslog line prefix: "<ISO timestamp> <hostname> ..."
SYSLOG_PREFIX_REGEX = re.compile(r"^(\d{4}-\d{2}-\d{2}T\S+)\s+(\S+)\s")
SSH_FAIL_REGEX = re.compile(
    rf"sshd\[\d+\]: Failed password for (?:invalid user )?(\S+) from ({IP_RE})"
)
SSH_ACCEPT_REGEX = re.compile(
    rf"sshd\[\d+\]: Accepted (password|keyboard-interactive/pam|publickey) for (\S+) from ({IP_RE})"
)
NGINX_REGEX = re.compile(
    rf"nginx_access:\s+({IP_RE})\s+-\s+\S+\s+\[.*?\]\s+\"(\w+)\s+(.*?)\s+HTTP/[^\"]*\"\s+(\d{{3}})"
)

LFI_PATTERNS = [r"\.\./", r"\.\.\\", r"/etc/passwd", r"/etc/shadow", r"/proc/self"]
SQLI_PATTERNS = [
    r"union\s+select",
    r"'\s*or\s*'?1'?\s*=\s*'?1",
    r"--(?:\s|$)",          # SQL comment at the end / followed by whitespace (fewer FPs than a bare "--")
    r"/\*.*?\*/",
    r";\s*drop\s+table",
    r";\s*select",
]
LFI_REGEX = re.compile("|".join(LFI_PATTERNS), re.IGNORECASE)
SQLI_REGEX = re.compile("|".join(SQLI_PATTERNS), re.IGNORECASE)

# Detection rules and their MITRE ATT&CK mapping (https://attack.mitre.org).
RULES = {
    "ssh_bruteforce": {
        "name": "SSH brute force",
        "technique": "T1110.001",
        "technique_name": "Brute Force: Password Guessing",
        "tactic": "TA0006",
        "tactic_name": "Credential Access",
        "severity": "high",
    },
    "ssh_compromise": {
        "name": "SSH login after failed attempts (likely compromised account)",
        "technique": "T1078.003",
        "technique_name": "Valid Accounts: Local Accounts",
        "tactic": "TA0001",
        "tactic_name": "Initial Access",
        "severity": "critical",
    },
    "web_lfi": {
        "name": "Local File Inclusion / Traversal",
        "technique": "T1190",
        "technique_name": "Exploit Public-Facing Application",
        "tactic": "TA0001",
        "tactic_name": "Initial Access",
        "severity": "high",
    },
    "web_sqli": {
        "name": "SQL Injection",
        "technique": "T1190",
        "technique_name": "Exploit Public-Facing Application",
        "tactic": "TA0001",
        "tactic_name": "Initial Access",
        "severity": "high",
    },
}


def attack_line(rule_id):
    r = RULES[rule_id]
    return (f"[*] MITRE ATT&CK: {r['technique']} {r['technique_name']} "
            f"(tactic: {r['tactic_name']}, {r['tactic']}) | severity: {r['severity']}")


def print_rules():
    print(f"{'RULE':<16} {'TECHNIQUE':<10} {'TACTIC':<26} SEVERITY")
    for rule_id, r in RULES.items():
        tactic = f"{r['tactic_name']} ({r['tactic']})"
        print(f"{rule_id:<16} {r['technique']:<10} {tactic:<26} {r['severity']}")
        print(f"{'':<16} {r['technique_name']}")
    print("\nCorrelation: ssh_compromise fires when an IP with recent T1110.001 activity "
          "logs in successfully.")


# ---------------------------------------------------------------- config

def load_config(path):
    try:
        with open(path) as f:
            cfg = json.load(f)
    except FileNotFoundError:
        sys.exit(f"[FATAL] Config not found: {path} (copy configs/config.example.json)")
    except json.JSONDecodeError as e:
        sys.exit(f"[FATAL] Invalid JSON in {path}: {e}")

    for key in ("log_file", "target", "whitelist", "ssh_bruteforce", "response"):
        if key not in cfg:
            sys.exit(f"[FATAL] Missing key '{key}' in {path}")
    return cfg


def parse_ip(value):
    """Return a valid IP object or None. Nothing unvalidated ever reaches a command."""
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


# ---------------------------------------------------------------- engine

class SocEngine:
    def __init__(self, cfg, force_dry_run=False):
        target = cfg["target"]
        self.target_host = target["host"]
        self.target_user = target["user"]
        self.ssh_key = os.path.expanduser(target.get("ssh_key", "~/.ssh/id_ed25519"))

        try:
            self.whitelist = [ipaddress.ip_network(n, strict=False) for n in cfg["whitelist"]]
        except ValueError as e:
            sys.exit(f"[FATAL] Invalid whitelist: {e}")

        # Self-protection: the SOAR must never firewall the lab's own infrastructure,
        # whatever the whitelist says. Otherwise traffic from the victim itself (or a
        # forged log line naming it) would make the engine block the victim's own IP.
        target_ip = parse_ip(self.target_host)
        if target_ip is None:
            sys.exit(f"[FATAL] target.host must be an IP address: {self.target_host!r}")
        self.protected = [ipaddress.ip_network(f"{target_ip}/32"),
                          ipaddress.ip_network("127.0.0.0/8")]

        bf = cfg["ssh_bruteforce"]
        self.threshold = int(bf["threshold"])
        self.window = float(bf["window_seconds"])
        # Longer memory of failures, used to spot a successful login that follows them.
        # It also catches "low-and-slow" guessing that stays under threshold/window.
        self.compromise_lookback = float(bf.get("compromise_lookback_seconds", 600))
        self.compromise_min_failures = int(bf.get("compromise_min_failures", 3))

        resp = cfg["response"]
        self.response_enabled = bool(resp.get("enabled", True))
        self.dry_run = force_dry_run or bool(resp.get("dry_run", False))

        self.log_file = cfg["log_file"]
        alerts_file = cfg.get("alerts", {}).get("file")
        self.alerts_file = Path(os.path.expanduser(alerts_file)) if alerts_file else DEFAULT_ALERTS_FILE
        if not self.alerts_file.is_absolute():
            self.alerts_file = REPO_ROOT / self.alerts_file
        self.alerts_file.parent.mkdir(parents=True, exist_ok=True)
        self.current_line = ""  # raw log line being processed, attached to alerts
        self.failed_attempts = defaultdict(list)   # short window, for the brute-force rule
        self.failure_history = defaultdict(list)   # [(timestamp, user)], for ssh_compromise
        self.blocked = set()  # {(ip, port)} blocked during this run

    # ---------- helpers

    def emit_alert(self, rule_id, src_ip, details, action):
        """Append one incident to the alerts file as a JSON line (JSONL).
        Field names loosely follow the Elastic Common Schema (ECS), so the file can be
        shipped to Elasticsearch / Splunk / Wazuh later without reshaping."""
        rule = RULES[rule_id]
        m = SYSLOG_PREFIX_REGEX.match(self.current_line)
        alert = {
            "@timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "event": {
                "original_time": m.group(1) if m else None,
                "host": m.group(2) if m else None,
            },
            "rule": {"id": rule_id, "name": rule["name"], "severity": rule["severity"]},
            "threat": {
                "framework": "MITRE ATT&CK",
                "technique": {"id": rule["technique"], "name": rule["technique_name"]},
                "tactic": {"id": rule["tactic"], "name": rule["tactic_name"]},
            },
            "source": {"ip": src_ip},
            "details": details,
            "action": action,
            "log": {"original": self.current_line},
        }
        try:
            with open(self.alerts_file, "a") as f:
                f.write(json.dumps(alert, ensure_ascii=False) + "\n")
        except OSError as e:
            print(f"[ALERT LOG ERROR] Could not write {self.alerts_file}: {e}")

    def is_whitelisted(self, ip):
        return any(ip in net for net in self.whitelist)

    def block_ip(self, ip_str, port, force=False):
        """force=True skips the local 'already blocked' cache and re-checks on the victim
        (used when a login succeeded, i.e. an earlier block may have failed or been removed)."""
        ip = parse_ip(ip_str)
        if ip is None:
            print(f"[ACTION SKIP] Invalid IP, nothing executed: {ip_str!r}")
            return "skipped_invalid_ip"
        if port not in ALLOWED_PORTS:
            print(f"[ACTION SKIP] Port not allowed: {port}")
            return "skipped_port_not_allowed"
        if any(ip in net for net in self.protected):
            print(f"[ACTION SKIP] {ip} is protected lab infrastructure (victim/loopback), "
                  f"refusing to block - investigate manually")
            return "skipped_protected"
        if self.is_whitelisted(ip):
            print(f"[ACTION SKIP] {ip} is whitelisted, refusing to block")
            return "skipped_whitelisted"
        if (str(ip), port) in self.blocked and not force:
            print(f"[ACTION SKIP] {ip} already blocked on port {port}")
            return "skipped_already_blocked"
        if not self.response_enabled:
            print(f"[DETECT ONLY] Automated response disabled ({ip}:{port})")
            return "detect_only"
        if self.dry_run:
            print(f"[DRY-RUN] Would block {ip} on port {port} (victim: {self.target_host})")
            self.blocked.add((str(ip), port))
            return "dry_run"

        # -C checks whether the rule already exists; -I INPUT 1 places it above the
        # ESTABLISHED,RELATED rule, so the attacker's already-open connections are cut too.
        spec = f"-s {ip} -p tcp --dport {port} -j DROP"
        remote_cmd = f"sudo iptables -C INPUT {spec} 2>/dev/null || sudo iptables -I INPUT 1 {spec}"
        cmd = [
            "ssh",
            "-i", self.ssh_key,
            "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=accept-new",
            "-o", "ConnectTimeout=5",
            f"{self.target_user}@{self.target_host}",
            remote_cmd,
        ]
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        except subprocess.TimeoutExpired:
            print(f"[ACTION ERROR] SSH timeout to {self.target_host}")
            return "error_timeout"

        if res.returncode == 0:
            self.blocked.add((str(ip), port))
            print(f"[ACTION SUCCESS] {ip} blocked on port {port} (victim: {self.target_host})")
            return "blocked"
        print(f"[ACTION ERROR] {res.stderr.strip()}")
        return "error"

    # ---------- SSH detection

    def handle_ssh_fail(self, user, src_ip):
        ip = parse_ip(src_ip)
        if ip is None:
            return
        if self.is_whitelisted(ip):
            print(f"[-] [FALSE POSITIVE] SSH failure ignored from whitelisted IP: {ip}")
            return

        now = time.time()
        attempts = [t for t in self.failed_attempts[src_ip] if now - t <= self.window]
        attempts.append(now)
        self.failed_attempts[src_ip] = attempts

        history = [(t, u) for t, u in self.failure_history[src_ip]
                   if now - t <= self.compromise_lookback]
        history.append((now, user))
        self.failure_history[src_ip] = history

        print(f"[!] [ALERT - SSH] Failure #{len(attempts)} for '{user}' from {src_ip}")
        if len(attempts) >= self.threshold:
            print(f"\n[CRITICAL INCIDENT] SSH brute force from {src_ip} - blocking")
            print(attack_line("ssh_bruteforce"))
            result = self.block_ip(src_ip, 22)
            self.emit_alert("ssh_bruteforce", src_ip, {
                "user": user,
                "failures_in_window": len(attempts),
                "window_seconds": self.window,
            }, action={"type": "block", "port": 22, "result": result})
            self.failed_attempts[src_ip].clear()

    def handle_ssh_accept(self, method, user, src_ip):
        ip = parse_ip(src_ip)
        if ip is None or self.is_whitelisted(ip):
            return

        now = time.time()
        history = [(t, u) for t, u in self.failure_history[src_ip]
                   if now - t <= self.compromise_lookback]
        self.failure_history[src_ip] = history

        if method == "publickey":
            # A key can't be guessed by password brute force, so this is not the
            # compromise pattern - but it's still worth seeing in the console.
            print(f"[i] [SSH LOGIN] '{user}' from {src_ip} (publickey)")
            return

        if len(history) < self.compromise_min_failures:
            print(f"[i] [SSH LOGIN] '{user}' from {src_ip} ({method}, "
                  f"{len(history)} recent failure(s))")
            return

        first = now - history[0][0]
        tried = sorted({u for _, u in history})
        print("\n" + "#" * 60)
        print(f"[CRITICAL INCIDENT] Successful SSH login after {len(history)} failures "
              f"- likely compromised account!")
        print(f"[*] Account: '{user}' | Source: {src_ip} | Method: {method}")
        print(f"[*] Failures in the last {first:.0f}s, usernames tried: {', '.join(tried)}")
        print(attack_line("ssh_compromise"))
        print("[*] Recommended IR steps: reset the password of "
              f"'{user}', review its session activity (last, auth.log, bash history), "
              "check ~/.ssh/authorized_keys and crontab for persistence")
        print("#" * 60 + "\n")
        # Blocking port 22 with -I INPUT 1 also cuts the attacker's open session.
        result = self.block_ip(src_ip, 22, force=True)
        self.emit_alert("ssh_compromise", src_ip, {
            "user": user,
            "auth_method": method,
            "prior_failures": len(history),
            "failure_span_seconds": round(first),
            "usernames_tried": tried,
        }, action={"type": "block", "port": 22, "result": result})
        self.failure_history[src_ip].clear()

    # ---------- Web detection

    def handle_web(self, src_ip, method, raw_uri, status_code):
        ip = parse_ip(src_ip)
        if ip is None:
            return
        uri = urllib.parse.unquote_plus(raw_uri)

        if self.is_whitelisted(ip):
            print(f"[-] [FALSE POSITIVE] Web traffic ignored from whitelisted IP: {ip}")
            return

        for rule_id, regex in (("web_lfi", LFI_REGEX), ("web_sqli", SQLI_REGEX)):
            if regex.search(uri):
                print("\n" + "!" * 50)
                print(f"[CRITICAL WEB INCIDENT] {RULES[rule_id]['name']} detected!")
                print(f"[*] Source: {src_ip} | Method: {method} | HTTP status: {status_code}")
                print(f"[*] URI: {uri}")
                print(attack_line(rule_id))
                print("!" * 50 + "\n")
                result = self.block_ip(src_ip, 80)
                self.emit_alert(rule_id, src_ip, {
                    "http_method": method,
                    "uri": uri,
                    "uri_raw": raw_uri,
                    "http_status": int(status_code),
                }, action={"type": "block", "port": 80, "result": result})
                return

        if status_code.startswith("4"):
            print(f"[*] [SUSPICIOUS_WEB] Client error ({status_code}) from {src_ip}: {method} {uri}")
        elif status_code.startswith("2"):
            print(f"[-] [BENIGN_WEB] Legitimate traffic ({status_code}) from {src_ip}: {method} {uri}")

    # ---------- dispatcher

    def process_line(self, line):
        self.current_line = line.rstrip("\n")
        m = SSH_FAIL_REGEX.search(line)
        if m:
            self.handle_ssh_fail(*m.groups())
            return
        m = SSH_ACCEPT_REGEX.search(line)
        if m:
            self.handle_ssh_accept(*m.groups())
            return
        m = NGINX_REGEX.search(line)
        if m:
            self.handle_web(*m.groups())


# ---------------------------------------------------------------- log tailing

def follow(path):
    """tail -F: follow the file and reopen it after logrotate / truncation."""
    f = open(path, "r", errors="replace")
    f.seek(0, os.SEEK_END)
    inode = os.fstat(f.fileno()).st_ino
    buf = ""

    while True:
        chunk = f.readline()
        if chunk:
            buf += chunk
            if buf.endswith("\n"):
                yield buf
                buf = ""
            continue

        time.sleep(0.5)
        try:
            st = os.stat(path)
        except FileNotFoundError:
            continue  # file is being rotated
        if st.st_ino != inode or st.st_size < f.tell():
            f.close()
            f = open(path, "r", errors="replace")
            inode = os.fstat(f.fileno()).st_ino
            buf = ""
            print("[i] Log file rotated/truncated - reopened")


# ---------------------------------------------------------------- main

def main():
    parser = argparse.ArgumentParser(description="Mini-SOC detection & response engine")
    parser.add_argument("-c", "--config", default=DEFAULT_CONFIG, help="path to config.json")
    parser.add_argument("--dry-run", action="store_true", help="detect without blocking")
    parser.add_argument("--list-rules", action="store_true",
                        help="print the detection rules and their MITRE ATT&CK mapping, then exit")
    args = parser.parse_args()

    if args.list_rules:
        print_rules()
        return

    sys.stdout.reconfigure(line_buffering=True)  # immediate output in journalctl

    engine = SocEngine(load_config(args.config), force_dry_run=args.dry_run)
    mode = "DRY-RUN" if engine.dry_run else ("LIVE" if engine.response_enabled else "DETECT ONLY")
    print(f"[+] SOC Engine v4 (SSH + Web IDS/IPS) | mode: {mode}")
    print(f"[+] Alerts (JSONL): {engine.alerts_file}")
    print(f"[+] Log: {engine.log_file} | Victim: {engine.target_host} | "
          f"SSH threshold: {engine.threshold}/{engine.window:g}s")

    try:
        for line in follow(engine.log_file):
            engine.process_line(line)
    except PermissionError:
        sys.exit(f"[FATAL] No read permission on {engine.log_file} (add the user to the adm group)")
    except KeyboardInterrupt:
        print("\n[+] Stopped.")


if __name__ == "__main__":
    main()
