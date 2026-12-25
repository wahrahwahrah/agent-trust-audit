"""Command line interface for agent-trust-audit."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .baseline import Baseline, BaselineError, auto_discover_baseline, build_baseline_dict, default_baseline_path, save_baseline_dict
from .engine import AuditEngine, DEFAULT_MAX_FILE_SIZE
from .models import all_rules_json
from .report import build_sarif, render_html, render_json, render_sarif, render_text
from .rules import CATEGORIES, SEVERITIES

EXIT_OK = 0
EXIT_POLICY_FAILED = 1
EXIT_ERROR = 2


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="agent-trust-audit",
        description="Static security audit for AI agent skills, MCP configs, prompts and tool schemas.",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="Scan a file or directory and report risky findings")
    s.add_argument("path", help="File or directory to scan")
    s.add_argument("--format", choices=["table", "json", "sarif", "html"], default="table")
    s.add_argument("-o", "--output", default=None, help="Write the report to a file (default: stdout; html defaults to ./trust-audit-report.html)")
    s.add_argument("--fail-on", choices=[x.lower() for x in SEVERITIES], default=None, help="Policy gate: fail (exit 1) when findings at or above this severity exist (new findings only when a baseline is active)")
    s.add_argument("--baseline", default=None, help="Baseline file (.trust-audit-baseline.json). Auto-detected in the scan root when present")
    s.add_argument("--no-baseline", action="store_true", help="Do not auto-detect a baseline file")
    s.add_argument("--update-baseline", action="store_true", help="(Re)write the baseline from the current findings and exit 0")
    s.add_argument("--reason", default=None, help="Reason recorded on baseline entries (with --update-baseline)")
    s.add_argument("--expires", default=None, metavar="YYYY-MM-DD", help="Expiry date recorded on baseline entries (with --update-baseline)")
    s.add_argument("--suggest-fix", action="store_true", help="Include suggested-fix unified diff for mechanically fixable findings")
    s.add_argument("--suggest-fix-out", default=None, metavar="FILE", help="Write the suggested-fix diff to FILE")
    s.add_argument("--include-all", action="store_true", help="Directory scan: include every text file, not only agent-config candidates")
    s.add_argument("--exclude", action="append", default=None, metavar="GLOB", help="Directory scan: skip files matching this glob (repeatable)")
    s.add_argument("--max-file-size", type=int, default=DEFAULT_MAX_FILE_SIZE, help=f"Skip files larger than this many bytes (default {DEFAULT_MAX_FILE_SIZE})")
    s.add_argument("--no-color", action="store_true", help="Disable ANSI colors in table output")

    s = sub.add_parser("rules", help="Show the detection rule catalog")
    s.add_argument("--category", choices=list(CATEGORIES.keys()), default=None)
    s.add_argument("--format", choices=["table", "json"], default="table")

    sub.add_parser("serve", help="Run the MCP stdio server (newline-delimited JSON-RPC 2.0)")
    sub.add_parser("version", help="Print version")
    return p


def _print_rules(category: str | None, fmt: str) -> int:
    rules = all_rules_json(category)
    if fmt == "json":
        print(json.dumps({"count": len(rules), "rules": rules}, ensure_ascii=False, indent=2))
        return EXIT_OK
    current = None
    for r in rules:
        if r["category"] != current:
            current = r["category"]
            print(f"\n== {r['category_label']} ({current}) ==")
        kind = "analyzer" if r["type"] == "analyzer" else "regex"
        print(f"  {r['id']}  [{r['severity']:8s}] {r['title']}  ({kind})")
        print(f"      {r['description']}")
        if r.get("fix_hint"):
            print(f"      fix: {r['fix_hint']}")
    print(f"\n{len(rules)} rule(s)")
    return EXIT_OK


def _cmd_scan(args: argparse.Namespace) -> int:
    target = Path(args.path).expanduser()
    if not target.exists():
        print(f"error: path not found: {args.path}", file=sys.stderr)
        return EXIT_ERROR
    engine = AuditEngine(max_file_size=args.max_file_size)

    if args.update_baseline:
        # Build (or refresh) a baseline that accepts every current finding.
        try:
            report = engine.audit_path(str(target), include_all=args.include_all, exclude=args.exclude)
        except (FileNotFoundError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_ERROR
        bpath = Path(args.baseline) if args.baseline else (target / ".trust-audit-baseline.json" if target.is_dir() else target.parent / ".trust-audit-baseline.json")
        existing = None
        if bpath.exists():
            try:
                existing = Baseline.load(bpath)
            except BaselineError:
                existing = None
        try:
            data = build_baseline_dict(report.findings, scan=str(target), reason=args.reason, expires=args.expires, existing=existing)
        except BaselineError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_ERROR
        save_baseline_dict(data, bpath)
        print(f"wrote baseline {bpath} — {len(data['entries'])} accepted finding(s) from {report.files_scanned} file(s)")
        if args.format == "table":
            print(render_text(report, color=False))
        elif args.format == "json":
            print(render_json(report))
        elif args.format == "sarif":
            print(render_sarif(report))
        elif args.format == "html":
            out = Path(args.output) if args.output else Path.cwd() / "trust-audit-report.html"
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(render_html(report), encoding="utf-8")
            print(f"wrote {out}")
        return EXIT_OK

    baseline = None
    baseline_path: Path | None = None
    if args.baseline:
        baseline_path = Path(args.baseline).expanduser()
        if not baseline_path.exists():
            print(f"error: baseline file not found: {args.baseline}", file=sys.stderr)
            return EXIT_ERROR
    elif not args.no_baseline:
        auto = auto_discover_baseline(target)
        if auto is not None:
            baseline_path = auto
    if baseline_path is not None:
        try:
            baseline = Baseline.load(baseline_path)
        except BaselineError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_ERROR

    try:
        report = engine.audit_path(
            str(target),
            include_all=args.include_all,
            exclude=args.exclude,
            baseline=baseline,
            fail_on=args.fail_on,
            suggest_fix=args.suggest_fix,
        )
    except (FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR

    # ---- output -----------------------------------------------------------
    fmt = args.format
    if fmt == "table":
        use_color = (not args.no_color) and args.output is None and hasattr(sys.stdout, "isatty") and sys.stdout.isatty()
        text_out = render_text(report, color=use_color)
        if args.output:
            Path(args.output).write_text(render_text(report, color=False) + "\n", encoding="utf-8")
            print(f"wrote {args.output}")
        else:
            print(text_out)
        if args.suggest_fix:
            if report.fix_diff:
                if args.suggest_fix_out:
                    Path(args.suggest_fix_out).write_text(report.fix_diff, encoding="utf-8")
                    print(f"\nsuggested fix diff written to {args.suggest_fix_out}")
                else:
                    print("\n--- suggested fix diff (review before applying) ---")
                    print(report.fix_diff)
            else:
                print("\nno mechanically applicable fix diff for these findings")
    elif fmt == "json":
        out_text = render_json(report)
        if args.output:
            Path(args.output).write_text(out_text + "\n", encoding="utf-8")
            print(f"wrote {args.output}")
        else:
            print(out_text)
        if args.suggest_fix and report.fix_diff and args.suggest_fix_out:
            Path(args.suggest_fix_out).write_text(report.fix_diff, encoding="utf-8")
    elif fmt == "sarif":
        out_text = render_sarif(report)
        if args.output:
            Path(args.output).write_text(out_text + "\n", encoding="utf-8")
            print(f"wrote {args.output}")
        else:
            print(out_text)
        if args.suggest_fix and report.fix_diff and args.suggest_fix_out:
            Path(args.suggest_fix_out).write_text(report.fix_diff, encoding="utf-8")
    elif fmt == "html":
        out_path = Path(args.output) if args.output else Path.cwd() / "trust-audit-report.html"
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(render_html(report), encoding="utf-8")
        print(f"wrote {out_path}")
        if args.suggest_fix and report.fix_diff and args.suggest_fix_out:
            Path(args.suggest_fix_out).write_text(report.fix_diff, encoding="utf-8")

    if report.policy is not None and not report.policy["passed"]:
        return EXIT_POLICY_FAILED
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "version":
        print(__version__)
        return EXIT_OK
    if args.command == "rules":
        return _print_rules(args.category, args.format)
    if args.command == "serve":
        from .server import build_audit_server

        return build_audit_server().serve_stdio()
    if args.command == "scan":
        return _cmd_scan(args)
    parser.error(f"unknown command: {args.command}")
    return EXIT_ERROR


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
