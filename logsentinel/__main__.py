"""Command line interface: python -m logsentinel scan <file>"""
import argparse
from pathlib import Path

from . import report, rules, store
from .parsers import parse_line


def main(argv=None):
    ap = argparse.ArgumentParser(prog="logsentinel", description="Find attacks in SSH and web server logs.")
    ap.add_argument("--db", default="logsentinel.db", help="history database")
    sub = ap.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="analyse a log file")
    scan.add_argument("file")
    scan.add_argument("--html", help="also write an HTML report")
    scan.add_argument("--year", type=int, help="year for logs that omit it")
    sub.add_parser("history", help="show repeat offenders")
    args = ap.parse_args(argv)

    db = store.connect(args.db)
    try:
        if args.command == "history":
            for ip, total, scans in store.top_offenders(db):
                print(f"{report.clean(ip)}: {total} findings in {scans} scan(s)")
            return 0
        try:
            with open(args.file, encoding="utf-8", errors="replace") as handle:
                events = [e for e in (parse_line(line, args.year) for line in handle) if e]
        except OSError as err:
            ap.error(str(err))
        findings = rules.analyse(events)
        store.save(db, args.file, len(events), findings)
        print(f"{len(events)} events read, {len(findings)} findings")
        print(report.as_text(findings))
        if args.html:
            Path(args.html).write_text(report.as_html(findings), encoding="utf-8")
        return 0
    finally:
        db.close()


if __name__ == "__main__":
    raise SystemExit(main())
