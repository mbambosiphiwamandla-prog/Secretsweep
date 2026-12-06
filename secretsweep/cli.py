import argparse
import sys

from . import __version__
from .report import to_json, to_sarif, to_text
from .scanner import scan_path


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="secretsweep",
                                description="Offline scanner for secrets left in files.")
    p.add_argument("path", help="file or directory to scan")
    p.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    p.add_argument("--min-score", type=int, default=0, help="only report files at or above this score")
    p.add_argument("--version", action="version", version=__version__)
    a = p.parse_args(argv)
    results = [r for r in scan_path(a.path) if r.score >= a.min_score]
    out = {"text": to_text, "json": to_json, "sarif": to_sarif}[a.format](results)
    sys.stdout.write(out if out.endswith("\n") else out + "\n")
    return 1 if results else 0


if __name__ == "__main__":
    sys.exit(main())
