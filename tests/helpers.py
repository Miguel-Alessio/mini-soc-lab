"""Shared helpers for the test suite: build an engine in a temp dir, craft log lines in the
exact format the lab produces, read alerts back. Addresses are documentation placeholders."""
import contextlib
import io
import json
import sys
import tempfile
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import soc_engine  # noqa: E402

VICTIM = "10.10.10.10"
GATEWAY = "10.10.10.1"          # lab-server on the lab segment (whitelisted)
ATTACKER = "192.0.2.104"
OTHER = "192.0.2.150"
TS = "2026-12-17T19:46:24+00:00"


def ssh_fail(ip, user="pi-vuln", invalid=False, pid=1376):
    who = f"invalid user {user}" if invalid else user
    return f"{TS} lab-vuln1 sshd[{pid}]: Failed password for {who} from {ip} port 60914 ssh2\n"


def ssh_accept(ip, user="pi-vuln", method="password", pid=1376):
    return f"{TS} lab-vuln1 sshd[{pid}]: Accepted {method} for {user} from {ip} port 60914 ssh2\n"


def nginx(ip, uri, status=200, size=615, agent="curl/8.5.0"):
    return (f'{TS} lab-vuln1 nginx_access: {ip} - - [17/Dec/2026:19:46:24 +0000] '
            f'"GET {uri} HTTP/1.1" {status} {size} "-" "{agent}"\n')


class Clock:
    """Controllable replacement for time.time()."""
    def __init__(self, start=1_000_000.0):
        self.now = start

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


@contextlib.contextmanager
def quiet():
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        yield


class EngineHarness:
    """A SocEngine wired to a temp directory, dry-run by default."""

    def __init__(self, dry_run=True, log_lines=(), **cfg_overrides):
        self.tmp = tempfile.TemporaryDirectory()
        d = Path(self.tmp.name)
        self.log = d / "remote-hosts.log"
        self.log.write_text("".join(log_lines))
        self.alerts = d / "alerts.jsonl"
        cfg = {
            "log_file": str(self.log),
            "target": {"host": VICTIM, "user": "soc-user", "ssh_key": str(d / "key")},
            "whitelist": ["192.0.2.1", "192.0.2.20", GATEWAY],
            "ssh_bruteforce": {"threshold": 3, "window_seconds": 60,
                               "compromise_lookback_seconds": 600, "compromise_min_failures": 3},
            "response": {"enabled": True, "dry_run": dry_run},
            "alerts": {"file": str(self.alerts)},
        }
        for key, value in cfg_overrides.items():
            cfg[key] = value
        with quiet():
            self.engine = soc_engine.SocEngine(cfg)
            if log_lines:
                self.engine.web_baseline.warm_up(str(self.log))

    def feed(self, *lines):
        with quiet():
            for line in lines:
                self.engine.process_line(line)

    def read_alerts(self):
        if not self.alerts.exists():
            return []
        return [json.loads(l) for l in self.alerts.read_text().splitlines() if l.strip()]

    def rules(self):
        return [a["rule"]["id"] for a in self.read_alerts()]

    def close(self):
        self.tmp.cleanup()
