import tempfile
import unittest
from pathlib import Path

from logsentinel import report, rules, store
from logsentinel.parsers import parse_line

SAMPLES = Path(__file__).parent.parent / "samples"


def load(name):
    return [e for e in (parse_line(x, 2026) for x in (SAMPLES / name).read_text().splitlines()) if e]


def failures(count, gap_seconds):
    return [parse_line(
        f"Dec 10 {(i * gap_seconds) // 3600:02d}:{(i * gap_seconds) // 60 % 60:02d}:{i * gap_seconds % 60:02d} "
        "h sshd[1]: Failed password for root from 10.0.0.1 port 1 ssh2", 2026) for i in range(count)]


class Tests(unittest.TestCase):
    def test_ignores_unknown_lines(self):
        self.assertIsNone(parse_line("hello world"))

    def test_ssh_attack_detected(self):
        found = {f.rule for f in rules.analyse(load("auth.log"))}
        self.assertEqual(found, {"SSH brute force", "Possible compromised account", "Username guessing"})

    def test_web_attack_detected(self):
        found = {f.rule for f in rules.analyse(load("access.log"))}
        self.assertEqual(found, {"Injection or traversal attempt", "Sensitive path probing"})

    def test_brute_force_threshold(self):
        self.assertEqual(rules.analyse(failures(4, 1)), [])
        self.assertEqual(len(rules.analyse(failures(5, 1))), 1)

    def test_slow_failures_not_flagged(self):
        self.assertEqual(rules.analyse(failures(5, 600)), [])

    def test_history(self):
        with tempfile.TemporaryDirectory() as folder:
            db = store.connect(Path(folder) / "t.db")
            events = load("auth.log")
            for _ in range(2):
                store.save(db, "auth.log", len(events), rules.analyse(events))
            self.assertEqual(store.top_offenders(db), [("203.0.113.7", 6, 2)])
            db.close()

    def test_html_is_escaped(self):
        finding = rules.Finding("high", "x", "<script>", "d", "t")
        self.assertNotIn("<script>", report.as_html([finding]))


if __name__ == "__main__":
    unittest.main()
