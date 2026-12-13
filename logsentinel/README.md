# LogSentinel

A Python command line tool that finds attacks in SSH and web server logs and keeps a history in SQLite. No third-party packages.

Personal project, 2026.

## Detects
SSH brute force, a login that succeeds after repeated failures, username guessing, injection and path traversal attempts, sensitive path probing and directory scanning.

## Run
    python -m logsentinel scan samples/auth.log --year 2026 --html report.html
    python -m logsentinel scan samples/access.log
    python -m logsentinel history

## Test
    python -m unittest -v

## Limitations
Rules are fixed thresholds over one file at a time. Time zone offsets are ignored. Only analyse logs you are authorised to read.
The sample logs are made up and use documentation IP addresses.
