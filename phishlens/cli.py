import argparse
import pathlib
import sys

from . import __version__
from .analyzer import analyze_file
from .report import to_html, to_json, to_text


def main(argv=None):
    p = argparse.ArgumentParser(prog="phishlens", description="Offline phishing email triage")
    p.add_argument("paths", nargs="+", help=".eml files or folders")
    p.add_argument("--format", choices=["text", "json", "html"], default="text")
    p.add_argument("--output", help="write report to this file")
    p.add_argument("--fail-on", type=int, metavar="SCORE", help="exit 1 if any score >= SCORE")
    p.add_argument("--version", action="version", version=__version__)
    a = p.parse_args(argv)
    files = []
    for s in a.paths:
        path = pathlib.Path(s)
        files += sorted(path.glob("*.eml")) if path.is_dir() else [path]
    reports = [analyze_file(f) for f in files]
    out = {"text": to_text, "json": to_json, "html": to_html}[a.format](reports)
    if a.output:
        pathlib.Path(a.output).write_text(out, encoding="utf-8")
    else:
        print(out)
    if a.fail_on is not None and any(r.score >= a.fail_on for r in reports):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
