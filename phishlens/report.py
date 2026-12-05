import html
import json


def to_json(reports):
    return json.dumps([r.to_dict() for r in reports], indent=2)


def to_text(reports):
    lines = []
    for r in reports:
        lines.append(f"{r.file}: {r.verdict.upper()} (score {r.score}/100)")
        lines.append(f"  From: {r.sender}  Subject: {r.subject}")
        for f in r.findings:
            lines.append(f"  [{f.severity:6}] +{f.points:<3} {f.rule}: {f.detail} ({f.mitre})")
    return "\n".join(lines)


def to_html(reports):
    colors = {"likely phishing": "#c0392b", "suspicious": "#d68910", "likely safe": "#1e8449"}
    rows = []
    for r in reports:
        items = "".join(
            f"<li><b>{html.escape(f.rule)}</b> (+{f.points}, {f.severity}, {f.mitre}): {html.escape(f.detail)}</li>"
            for f in r.findings) or "<li>No indicators found</li>"
        rows.append(
            f"<section><h2 style='color:{colors[r.verdict]}'>{html.escape(r.verdict)} "
            f"({r.score}/100)</h2><p>{html.escape(r.file)}<br>From: {html.escape(r.sender)}<br>"
            f"Subject: {html.escape(r.subject)}</p><ul>{items}</ul></section>")
    return ("<!doctype html><meta charset='utf-8'><title>PhishLens report</title>"
            "<style>body{font-family:sans-serif;max-width:860px;margin:2em auto}"
            "section{border:1px solid #ccc;border-radius:8px;padding:1em;margin:1em 0}</style>"
            "<h1>PhishLens report</h1>" + "".join(rows))
