"""Detection rules. Each takes the events of one IP address, sorted by time."""
import re
from collections import defaultdict
from dataclasses import dataclass
from datetime import timedelta

WINDOW = timedelta(minutes=5)
INJECTION = re.compile(r"union\s+select|'\s*or\s+'?1'?\s*=\s*'?1|<script|\.\./\.\./", re.I)
PROBES = ("/.env", "/.git", "/wp-login", "/wp-admin", "/phpmyadmin")


@dataclass
class Finding:
    severity: str
    rule: str
    ip: str
    detail: str
    first_seen: str


def _finding(severity, rule, events, detail):
    return Finding(severity, rule, events[0].ip, detail, events[0].time.isoformat())


def peak_in_window(events):
    """Largest number of events falling inside any single time window."""
    start = best = 0
    for end, event in enumerate(events):
        while event.time - events[start].time > WINDOW:
            start += 1
        best = max(best, end - start + 1)
    return best


def brute_force(events):
    fails = [e for e in events if e.kind == "ssh_fail"]
    peak = peak_in_window(fails)
    if peak >= 5:
        yield _finding("high", "SSH brute force", fails, f"{peak} failed logins within 5 minutes")


def success_after_failures(events):
    recent = []
    for e in events:
        if e.kind == "ssh_fail":
            recent.append(e)
        elif e.kind == "ssh_ok":
            recent = [f for f in recent if e.time - f.time <= WINDOW]
            if len(recent) >= 5:
                yield _finding("critical", "Possible compromised account", [e],
                               f"'{e.user}' logged in after {len(recent)} failures")
            recent = []


def user_enumeration(events):
    names = {e.user for e in events if e.invalid_user}
    if len(names) >= 4:
        yield _finding("medium", "Username guessing", events, f"{len(names)} unknown usernames tried")


def web_attacks(events):
    web = [e for e in events if e.kind == "web"]
    attacks = [e for e in web if INJECTION.search(e.path)]
    if attacks:
        yield _finding("high", "Injection or traversal attempt", attacks, f"{len(attacks)} suspicious requests")
    probes = [e for e in web if e.path.lower().startswith(PROBES)]
    if probes:
        yield _finding("medium", "Sensitive path probing", probes, f"{len(probes)} probes")
    missing = [e for e in web if e.status == 404]
    if peak_in_window(missing) >= 20:
        yield _finding("medium", "Directory scanning", missing, f"{len(missing)} pages not found")


RULES = (brute_force, success_after_failures, user_enumeration, web_attacks)
ORDER = {"critical": 0, "high": 1, "medium": 2}


def analyse(events):
    by_ip = defaultdict(list)
    for e in events:
        by_ip[e.ip].append(e)
    findings = []
    for group in by_ip.values():
        group.sort(key=lambda e: e.time)
        for rule in RULES:
            findings.extend(rule(group))
    return sorted(findings, key=lambda f: (ORDER[f.severity], f.ip))
