"""Text and HTML output. Log content is untrusted, so it is always escaped."""
import html


def clean(value):
    return "".join(c if c.isprintable() else "?" for c in value)


def as_text(findings):
    if not findings:
        return "No findings. This does not prove the system is safe."
    return "\n".join(f"[{f.severity.upper()}] {f.rule} | {clean(f.ip)} | {clean(f.detail)}" for f in findings)


def as_html(findings):
    rows = "".join(
        "<tr>" + "".join(f"<td>{html.escape(v)}</td>" for v in (f.severity, f.rule, f.ip, f.detail, f.first_seen)) + "</tr>"
        for f in findings)
    return ("<!DOCTYPE html><meta charset='utf-8'><meta name='viewport' content='width=device-width'>"
            "<title>LogSentinel report</title><style>body{font-family:sans-serif}td,th{border:1px solid #ccc;padding:6px}"
            "table{border-collapse:collapse}</style><h1>LogSentinel report</h1>"
            "<table><tr><th>Severity</th><th>Rule</th><th>IP</th><th>Detail</th><th>First seen</th></tr>"
            f"{rows}</table>")
