"""payload-screen scan FILE... | redact [FILE] | list"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .detectors import DETECTORS
from .screen import redact, screen

MAX_BYTES = 2_000_000


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="payload-screen")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="exit 1 if anything is found (pre-commit friendly)")
    s.add_argument("files", nargs="+")
    s.add_argument("--kinds", default="secret,pii,infra", help="comma list: secret,pii,infra")
    s.add_argument("--skip", default="", help="comma list of detector names to ignore")
    s.add_argument("--json", action="store_true")
    r = sub.add_parser("redact", help="write a redacted copy to stdout")
    r.add_argument("file", nargs="?")
    r.add_argument("--kinds", default="secret,pii,infra")
    sub.add_parser("list", help="show the detector catalogue")
    args = p.parse_args(argv)

    if args.cmd == "list":
        for d in DETECTORS:
            print(f"{d.name:<22} {d.kind}")
        return 0
    kinds = [k for k in args.kinds.split(",") if k]
    if args.cmd == "redact":
        text = Path(args.file).read_text(errors="replace") if args.file else sys.stdin.read()
        sys.stdout.write(redact(text, kinds))
        return 0

    skip = [k for k in args.skip.split(",") if k]
    total = 0
    report = []
    for name in args.files:
        path = Path(name)
        if not path.is_file() or path.stat().st_size > MAX_BYTES:
            continue
        try:
            text = path.read_text()
        except UnicodeDecodeError:
            continue  # binary file
        for f in screen(text, kinds, skip):
            total += 1
            report.append({"file": name, **f.as_dict()})
            if not args.json:
                print(f"{name}:{f.line}: {f.detector} ({f.kind}) {f.preview}")
    if args.json:
        print(json.dumps(report, indent=2))
    elif total:
        print(f"payload-screen: {total} finding(s). Add 'screen:allow' to a line only if it is a known fake.",
              file=sys.stderr)
    return 1 if total else 0


if __name__ == "__main__":
    sys.exit(main())
