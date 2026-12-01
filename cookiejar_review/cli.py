"""Command line front end.

    python -m cookiejar_review <document.json> [--json REPORT.json] [--check]

``--check`` exits non-zero when any request has blocked cookies, which makes the
tool usable as a regression gate over a set of review documents.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import review_file
from .errors import InputError
from .report import render


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cookiejar_review",
        description="浏览器 Cookie 作用域决策对照工具（纯离线，不运行浏览器）",
    )
    parser.add_argument("document", help="评审输入文档（JSON）")
    parser.add_argument(
        "--json",
        dest="json_out",
        metavar="PATH",
        help="把机器可读结果写入该文件（使用 - 输出到标准输出）",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="存在被阻止的 Cookie 时以非零状态退出",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    # Windows consoles default to a legacy code page.  Reconfiguring keeps the
    # Chinese rule text intact when the stream was already started with the
    # default codec; when it is not possible, UTF-8 writing still beats a crash.
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (ValueError, OSError):  # detached or closed stream
                pass

    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        report = review_file(args.document)
    except InputError as exc:
        print(exc, file=sys.stderr)
        return 2

    print(render(report), end="")

    if args.json_out:
        payload = json.dumps(report.to_dict(), ensure_ascii=False, indent=2)
        if args.json_out == "-":
            print(payload)
        else:
            Path(args.json_out).write_text(payload + "\n", encoding="utf-8")
            print(f"\n机器可读结果已写入 {args.json_out}")

    if args.check and any(r.blocked for r in report.requests):
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
