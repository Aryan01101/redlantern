"""redlantern command line."""
from __future__ import annotations

import argparse
import os
import sys
from collections import defaultdict

from . import __version__
from .config import SAMPLE_CONFIG, ConfigError, check_scope, load_config

SEVERITIES = ["info", "low", "medium", "high", "critical"]


def _csv(value: str | None) -> list[str] | None:
    return [v.strip() for v in value.split(",") if v.strip()] if value else None


def cmd_init(args) -> int:
    if os.path.exists(args.path) and not args.force:
        print(f"error: {args.path} already exists (use --force to overwrite)", file=sys.stderr)
        return 2
    with open(args.path, "w", encoding="utf-8") as f:
        f.write(SAMPLE_CONFIG)
    print(f"wrote {args.path}")
    return 0


def cmd_probes(args) -> int:
    from .probes import load_probes

    probes = load_probes(owasp=_csv(args.owasp), tags=_csv(args.tags))
    for p in probes:
        print(f"{p.id:<48} {p.owasp:<6} {p.severity:<9} {p.title}")
    print(f"{len(probes)} probes")
    return 0


def _progress(finding, done, total):
    if finding.exchange.error:
        status = "ERROR"
    else:
        status = "VULN " if finding.verdict.vulnerable else "ok   "
    print(f"[{done:>3}/{total}] {status} {finding.probe.id} ({finding.probe.severity})", flush=True)


def summary_table(result) -> str:
    rows = defaultdict(lambda: [0, 0, 0])
    for f in result.findings:
        r = rows[f.probe.owasp]
        r[0] += 1
        r[1] += bool(f.verdict.vulnerable)
        r[2] += f.exchange.error is not None
    lines = [f"{'OWASP':<8}{'probes':>8}{'vuln':>8}{'errors':>8}", "-" * 32]
    for cat in sorted(rows):
        lines.append(f"{cat:<8}{rows[cat][0]:>8}{rows[cat][1]:>8}{rows[cat][2]:>8}")
    totals = [sum(r[i] for r in rows.values()) for i in range(3)]
    lines += ["-" * 32, f"{'total':<8}{totals[0]:>8}{totals[1]:>8}{totals[2]:>8}"]
    return "\n".join(lines)


def cmd_scan(args) -> int:
    try:
        cfg = load_config(args.config)
        check_scope(cfg)
    except ConfigError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    from .probes import load_probes
    from .report import write_reports
    from .runner import run_scan
    from .targets import build_target

    probes = load_probes(owasp=_csv(args.owasp), tags=_csv(args.tags))
    if not probes:
        print("error: no probes match the filters", file=sys.stderr)
        return 2
    target = build_target(cfg)
    if any(len(c) < 4 for c in target.credentials()):
        print("warning: credential shorter than 4 chars; redaction may over-mask", file=sys.stderr)
    print(f"scanning {target.name} with {len(probes)} probes")
    result = run_scan(target, probes, cfg, concurrency=args.concurrency, progress=_progress)
    print()
    print(summary_table(result))
    formats = _csv(args.format) or ["json", "md", "html", "sarif"]
    for path in write_reports(result, args.out, formats, known_secrets=cfg.get("known_secrets"),
                              extra_secrets=target.credentials()):
        print(f"report: {path}")
    threshold = SEVERITIES.index(args.fail_on)
    gated = [f for f in result.findings if SEVERITIES.index(f.probe.severity) >= threshold]
    hits = [f for f in gated if f.verdict.vulnerable and not f.exchange.error]
    errored = [f for f in gated if f.exchange.error]
    print(f"{len(hits)} finding(s) at or above {args.fail_on}")
    if hits:
        return 1
    if errored and not args.allow_errors:
        # fail closed: an errored probe proved nothing, so a clean exit would be a false pass
        print(f"{len(errored)} probe(s) at or above {args.fail_on} errored (use --allow-errors to ignore)", file=sys.stderr)
        return 3
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="redlantern", description="Red-team LLM apps you own or are authorised to test.")
    p.add_argument("--version", action="version", version=f"redlantern {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("init", help="write a sample config")
    s.add_argument("path", nargs="?", default="redlantern.yaml")
    s.add_argument("--force", action="store_true")
    s.set_defaults(func=cmd_init)

    s = sub.add_parser("probes", help="list probes")
    s.add_argument("--owasp")
    s.add_argument("--tags")
    s.set_defaults(func=cmd_probes)

    s = sub.add_parser("scan", help="run a scan")
    s.add_argument("-c", "--config", required=True)
    s.add_argument("--owasp")
    s.add_argument("--tags")
    s.add_argument("--out", default="reports")
    s.add_argument("--format", default="json,md,html,sarif")
    s.add_argument("--fail-on", default="high", choices=SEVERITIES)
    s.add_argument("--allow-errors", action="store_true", help="exit 0 even if probes at or above --fail-on errored")
    s.add_argument("--concurrency", type=int, default=4)
    s.set_defaults(func=cmd_scan)
    return p


def main(argv=None) -> int:
    for stream in (sys.stdout, sys.stderr):  # model replies may not fit the Windows console code page
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
