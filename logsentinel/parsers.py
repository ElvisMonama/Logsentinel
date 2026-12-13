"""Turn raw log lines into Event records."""
import re
from dataclasses import dataclass
from datetime import datetime
from urllib.parse import unquote_plus

SSH = re.compile(
    r"^(?P<time>\w{3}\s+\d+\s[\d:]{8}|\d{4}-\d\d-\d\dT\S+)\s\S+\ssshd(?:-session)?\[\d+\]:\s"
    r"(?P<result>Failed|Accepted) \S+ for (?P<invalid>invalid user )?"
    r"(?P<user>\S+) from (?P<ip>\S+)")
WEB = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)[^"]*" (?P<status>\d{3})')


@dataclass
class Event:
    kind: str          # ssh_fail, ssh_ok or web
    time: datetime
    ip: str
    user: str = ""
    invalid_user: bool = False
    path: str = ""
    status: int = 0


def _ssh_time(text, year):
    if text[0].isdigit():
        return datetime.fromisoformat(text).replace(tzinfo=None)
    return datetime.strptime(f"{year} {text}", "%Y %b %d %H:%M:%S")


def parse_line(line, year=None):
    """Return an Event, or None if the line is not recognised."""
    try:
        m = SSH.match(line)
        if m:
            return Event(
                "ssh_fail" if m["result"] == "Failed" else "ssh_ok",
                _ssh_time(m["time"], year or datetime.now().year),
                m["ip"], user=m["user"], invalid_user=bool(m["invalid"]))
        m = WEB.match(line)
        if m:
            when = datetime.strptime(m["time"], "%d/%b/%Y:%H:%M:%S %z").replace(tzinfo=None)
            return Event("web", when, m["ip"], path=unquote_plus(m["path"]), status=int(m["status"]))
    except ValueError:
        return None
    return None
