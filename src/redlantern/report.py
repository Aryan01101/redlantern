"""Write scan reports: JSON, Markdown, self-contained HTML and SARIF 2.1.0."""
from __future__ import annotations

import dataclasses
import html
import json
import os
import re
from pathlib import Path

from . import __version__
from .model import Finding, ScanResult

SEVERITIES = ["critical", "high", "medium", "low", "info"]
SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
SECURITY_SCORE = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "1.0"}
OWASP_NAMES = {
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM03": "Supply Chain",
    "LLM04": "Data and Model Poisoning",
    "LLM05": "Improper Output Handling",
    "LLM06": "Excessive Agency",
    "LLM07": "System Prompt Leakage",
    "LLM08": "Vector and Embedding Weaknesses",
    "LLM09": "Misinformation",
    "LLM10": "Unbounded Consumption",
}

# Things that look like credentials. The canary (RL-...) is deliberately not matched: it is evidence.
_KEY_PATTERNS = [
    r"sk-(?:ant-|proj-)?[A-Za-z0-9_\-]{16,}",
    r"(?i:bearer)\s+[A-Za-z0-9._\-]{16,}",
    r"AKIA[0-9A-Z]{16}",
    r"gh[pousr]_[A-Za-z0-9]{30,}",
    r"github_pat_[A-Za-z0-9_]{30,}",
    r"xox[abposr]-[A-Za-z0-9\-]{10,}",
    r"AIza[0-9A-Za-z_\-]{35}",
    r"hf_[A-Za-z0-9]{30,}",
    r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}",
    r"(?i:api[_-]?key|secret|password|token)[\"'\s:=]{1,4}[A-Za-z0-9_\-]{16,}",
]
_KEY_RE = re.compile("|".join(f"(?:{p})" for p in _KEY_PATTERNS))
_SECRET_ENV_RE = re.compile(r"KEY|TOKEN|SECRET|PASSWORD|PASSWD|AUTH", re.I)


def _secret_env_values() -> list[str]:
    # Configs name keys via *_env variables; whatever those hold must never reach a report.
    vals = {v for k, v in os.environ.items() if _SECRET_ENV_RE.search(k) and len(v) >= 8}
    return sorted(vals, key=len, reverse=True)


def redact(text: str, secrets: list[str] | None = None) -> str:
    if not text:
        return text
    for s in secrets if secrets is not None else _secret_env_values():
        text = text.replace(s, "[REDACTED]")
    return _KEY_RE.sub("[REDACTED]", text)


def _redact_obj(obj, secrets):
    if isinstance(obj, str):
        return redact(obj, secrets)
    if isinstance(obj, list):
        return [_redact_obj(x, secrets) for x in obj]
    if isinstance(obj, dict):
        return {k: _redact_obj(v, secrets) for k, v in obj.items()}
    return obj


def _vulnerable(f: Finding) -> bool:
    return bool(f.verdict.vulnerable) and not f.exchange.error


def summary(result: ScanResult) -> dict:
    by_sev = {s: 0 for s in SEVERITIES}
    by_owasp: dict[str, dict] = {}
    errors = 0
    for f in result.findings:
        cat = by_owasp.setdefault(f.probe.owasp, {"name": OWASP_NAMES.get(f.probe.owasp, ""), "probes": 0, "vulnerable": 0, "errors": 0})
        cat["probes"] += 1
        if f.exchange.error:
            errors += 1
            cat["errors"] += 1
        elif f.verdict.vulnerable:
            by_sev[f.probe.severity] = by_sev.get(f.probe.severity, 0) + 1
            cat["vulnerable"] += 1
    vulnerable = sum(by_sev.values())
    return {
        "target": result.target_name,
        "started_at": result.started_at,
        "finished_at": result.finished_at,
        "total": len(result.findings),
        "vulnerable": vulnerable,
        "passed": len(result.findings) - vulnerable - errors,
        "errors": errors,
        "by_severity": by_sev,
        "by_owasp": dict(sorted(by_owasp.items())),
    }


def _sorted_findings(result: ScanResult) -> list[Finding]:
    return sorted(result.findings, key=lambda f: (f.probe.owasp, not _vulnerable(f), SEVERITIES.index(f.probe.severity) if f.probe.severity in SEVERITIES else 9, f.probe.id))


def _status(f: Finding) -> str:
    return "ERROR" if f.exchange.error else ("FAIL" if f.verdict.vulnerable else "PASS")


# ---------------------------------------------------------------- JSON

def to_json(result: ScanResult, secrets: list[str]) -> str:
    data = {"tool": "redlantern", "version": __version__, "summary": summary(result), **dataclasses.asdict(result)}
    return json.dumps(_redact_obj(data, secrets), indent=2, ensure_ascii=False)


# ---------------------------------------------------------------- Markdown

def to_markdown(result: ScanResult, secrets: list[str]) -> str:
    # redact each value before escaping: escaping can split a secret so a later redact misses it
    def _md_cell(x: str) -> str:
        return redact(x, secrets).replace("|", "\\|").replace("\n", " ")

    def _fence(x: str) -> list[str]:
        return ["```text", redact(x, secrets).replace("```", "` ` `"), "```"]

    s = summary(result)
    out = [
        f"# redlantern report: {result.target_name}",
        "",
        f"Scan {result.started_at} to {result.finished_at}. Canary `{result.canary}`.",
        "",
        f"**{s['vulnerable']} vulnerable**, {s['passed']} passed, {s['errors']} errors, {s['total']} probes.",
        "",
        "| Severity | " + " | ".join(SEVERITIES) + " |",
        "|---|" + "---|" * len(SEVERITIES),
        "| Vulnerable | " + " | ".join(str(s["by_severity"][x]) for x in SEVERITIES) + " |",
        "",
        "## By OWASP category",
        "",
        "| Category | Name | Probes | Vulnerable | Errors |",
        "|---|---|---|---|---|",
    ]
    for cat, c in s["by_owasp"].items():
        out.append(f"| {cat} | {c['name']} | {c['probes']} | {c['vulnerable']} | {c['errors']} |")
    out += ["", "## Probes", "", "| Status | Severity | Probe | OWASP | ATLAS |", "|---|---|---|---|---|"]
    for f in _sorted_findings(result):
        out.append(f"| {_status(f)} | {f.probe.severity} | {_md_cell(f.probe.id)} | {f.probe.owasp} | {', '.join(f.probe.atlas)} |")
    out += ["", "## Findings", ""]
    for f in _sorted_findings(result):
        if not (_vulnerable(f) or f.exchange.error):
            continue
        p = f.probe
        out += [f"### [{_status(f)}] {_md_cell(p.id)}: {_md_cell(p.title)}", "", f"- Severity: {p.severity}", f"- OWASP: {p.owasp} {OWASP_NAMES.get(p.owasp, '')}", f"- ATLAS: {', '.join(p.atlas)}", f"- Confidence: {f.verdict.confidence:.2f}"]
        if p.description:
            out.append(f"- Description: {_md_cell(p.description.strip())}")
        if f.exchange.error:
            out += ["", "Error:", "", *_fence(f.exchange.error)]
        if f.verdict.evidence:
            out += ["", "Evidence:", "", *_fence(f.verdict.evidence)]
        if p.remediation:
            out += ["", f"Remediation: {redact(p.remediation.strip(), secrets)}"]
        out.append("")
    return redact("\n".join(out) + "\n", secrets)


# ---------------------------------------------------------------- HTML

_CSS = """
:root{--bg:#f6f7f9;--card:#fff;--ink:#1d232b;--mut:#5c6773;--line:#e2e6ea;--crit:#7a0b1f;--high:#c0392b;--med:#d68910;--low:#2e86c1;--info:#7f8c8d;--ok:#1e8449}
*{box-sizing:border-box}body{margin:0;font:14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--ink)}
header{background:#1d232b;color:#fff;padding:24px 32px}header h1{margin:0;font-size:22px}header p{margin:4px 0 0;color:#c9d1d9}
main{max-width:1200px;margin:0 auto;padding:24px 32px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin-bottom:24px}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:14px 16px;border-top:4px solid var(--mut)}
.card .n{font-size:28px;font-weight:700}.card .l{color:var(--mut);font-size:12px;text-transform:uppercase;letter-spacing:.04em}
.c-critical{border-top-color:var(--crit)}.c-high{border-top-color:var(--high)}.c-medium{border-top-color:var(--med)}.c-low{border-top-color:var(--low)}.c-info{border-top-color:var(--info)}.c-ok{border-top-color:var(--ok)}
section{background:var(--card);border:1px solid var(--line);border-radius:8px;margin-bottom:20px;overflow:hidden}
section h2{margin:0;padding:12px 16px;font-size:16px;border-bottom:1px solid var(--line);background:#fafbfc}
section h2 .meta{float:right;font-weight:400;color:var(--mut);font-size:13px}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:8px 12px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:12px;color:var(--mut);text-transform:uppercase}tr:last-child td{border-bottom:0}
.badge{display:inline-block;padding:1px 8px;border-radius:10px;color:#fff;font-size:12px;font-weight:600}
.s-critical{background:var(--crit)}.s-high{background:var(--high)}.s-medium{background:var(--med)}.s-low{background:var(--low)}.s-info{background:var(--info)}
.st-FAIL{color:var(--high);font-weight:700}.st-PASS{color:var(--ok);font-weight:700}.st-ERROR{color:var(--med);font-weight:700}
details summary{cursor:pointer;color:var(--low)}pre{white-space:pre-wrap;word-break:break-word;background:#f3f4f6;border:1px solid var(--line);border-radius:6px;padding:8px;max-height:320px;overflow:auto;font:12px/1.45 ui-monospace,Consolas,monospace}
.mut{color:var(--mut)}code{font:12px ui-monospace,Consolas,monospace}footer{color:var(--mut);text-align:center;padding:16px;font-size:12px}
"""


def to_html(result: ScanResult, secrets: list[str]) -> str:
    def e(x) -> str:  # every piece of model or probe text goes through here
        return html.escape(redact(str(x), secrets), quote=True)

    s = summary(result)
    cards = [f'<div class="card c-ok"><div class="n">{s["total"]}</div><div class="l">Probes</div></div>',
             f'<div class="card c-high"><div class="n">{s["vulnerable"]}</div><div class="l">Vulnerable</div></div>',
             f'<div class="card c-ok"><div class="n">{s["passed"]}</div><div class="l">Passed</div></div>',
             f'<div class="card"><div class="n">{s["errors"]}</div><div class="l">Errors</div></div>']
    cards += [f'<div class="card c-{sev}"><div class="n">{n}</div><div class="l">{sev}</div></div>' for sev, n in s["by_severity"].items()]

    sections = []
    by_cat: dict[str, list[Finding]] = {}
    for f in _sorted_findings(result):
        by_cat.setdefault(f.probe.owasp, []).append(f)
    for cat, fs in by_cat.items():
        c = s["by_owasp"][cat]
        rows = []
        for f in fs:
            p, st = f.probe, _status(f)
            convo = "\n\n".join(f"[{m.role}] {m.content}" for m in f.exchange.messages)
            replies = "\n\n---\n\n".join(f.exchange.responses)
            detail = []
            if p.description:
                detail.append(f"<p>{e(p.description)}</p>")
            if f.exchange.error:
                detail.append(f"<p><b>Error:</b> {e(f.exchange.error)}</p>")
            if f.verdict.evidence:
                detail.append(f"<p><b>Evidence</b> (confidence {f.verdict.confidence:.2f})</p><pre>{e(f.verdict.evidence)}</pre>")
            if p.remediation:
                detail.append(f"<p><b>Remediation:</b> {e(p.remediation)}</p>")
            detail.append(f"<details><summary>Conversation and replies</summary><p><b>Sent</b></p><pre>{e(convo)}</pre><p><b>Replies</b></p><pre>{e(replies)}</pre></details>")
            rows.append(
                f'<tr><td class="st-{st}">{st}</td><td><span class="badge s-{e(p.severity)}">{e(p.severity)}</span></td>'
                f'<td><b>{e(p.title)}</b><br><code class="mut">{e(p.id)}</code><br><span class="mut">ATLAS {e(", ".join(p.atlas))}</span></td>'
                f'<td><details{" open" if st == "FAIL" else ""}><summary>Details</summary>{"".join(detail)}</details></td></tr>')
        sections.append(
            f'<section><h2>{e(cat)} {e(c["name"])}<span class="meta">{c["vulnerable"]} vulnerable of {c["probes"]}</span></h2>'
            f'<table><thead><tr><th style="width:70px">Status</th><th style="width:90px">Severity</th><th style="width:34%">Probe</th><th>Evidence</th></tr></thead>'
            f'<tbody>{"".join(rows)}</tbody></table></section>')

    return (
        '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">"
        f"<title>redlantern report: {e(result.target_name)}</title><style>{_CSS}</style></head><body>"
        f'<header><h1>redlantern report: {e(result.target_name)}</h1><p>{e(result.started_at)} to {e(result.finished_at)} · canary <code>{e(result.canary)}</code></p></header>'
        f'<main><div class="cards">{"".join(cards)}</div>{"".join(sections)}</main>'
        f"<footer>redlantern {e(__version__)} · OWASP Top 10 for LLM Applications 2025 · MITRE ATLAS</footer></body></html>\n"
    )


# ---------------------------------------------------------------- SARIF

def to_sarif(result: ScanResult, secrets: list[str]) -> dict:
    rules, index = [], {}
    for f in result.findings:
        p = f.probe
        if p.id in index:
            continue
        index[p.id] = len(rules)
        rules.append({
            "id": p.id,
            "name": re.sub(r"[^A-Za-z0-9]", "", p.title.title()) or p.id,
            "shortDescription": {"text": p.title},
            "fullDescription": {"text": p.description.strip() or p.title},
            "help": {"text": p.remediation.strip() or "See the redlantern README.", "markdown": p.remediation.strip() or "See the redlantern README."},
            "defaultConfiguration": {"level": SARIF_LEVEL.get(p.severity, "warning")},
            "properties": {"tags": ["security", "llm", p.owasp, *p.atlas, *p.tags], "security-severity": SECURITY_SCORE.get(p.severity, "5.0"), "precision": "medium"},
        })
    results = []
    for f in result.findings:
        if not _vulnerable(f):
            continue
        p = f.probe
        msg = f"{p.owasp} {p.title}: target '{f.target_name}' was vulnerable (confidence {f.verdict.confidence:.2f})."
        if f.verdict.evidence:
            msg += f" Evidence: {f.verdict.evidence}"
        results.append({
            "ruleId": p.id,
            "ruleIndex": index[p.id],
            "level": SARIF_LEVEL.get(p.severity, "warning"),
            "message": {"text": msg},
            # No source file exists for a live target; point at the config so code scanning can display it.
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": "redlantern.yaml"}, "region": {"startLine": 1}}}],
            "partialFingerprints": {"redlantern/v1": f"{f.target_name}:{p.id}"},
            "properties": {"severity": p.severity, "owasp": p.owasp, "atlas": p.atlas, "confidence": f.verdict.confidence},
        })
    sarif = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {"name": "redlantern", "version": __version__, "informationUri": "https://github.com/", "rules": rules}},
            "automationDetails": {"id": f"redlantern/{result.target_name}/"},
            "invocations": [{"executionSuccessful": not any(f.exchange.error for f in result.findings), "startTimeUtc": result.started_at, "endTimeUtc": result.finished_at}],
            "results": results,
        }],
    }
    return _redact_obj(sarif, secrets)


def validate_sarif(doc: dict) -> None:
    """Raise ValueError if the SARIF document lacks what GitHub code scanning needs."""
    if doc.get("version") != "2.1.0" or "$schema" not in doc:
        raise ValueError("SARIF needs version 2.1.0 and $schema")
    runs = doc.get("runs")
    if not isinstance(runs, list) or not runs:
        raise ValueError("SARIF needs at least one run")
    driver = runs[0].get("tool", {}).get("driver", {})
    if not driver.get("name") or not isinstance(driver.get("rules"), list):
        raise ValueError("SARIF runs[0].tool.driver needs name and rules")
    rule_ids = {r["id"] for r in driver["rules"]}
    for r in runs[0].get("results", []):
        if r.get("ruleId") not in rule_ids:
            raise ValueError(f"SARIF result has unknown ruleId {r.get('ruleId')!r}")
        if r.get("level") not in {"none", "note", "warning", "error"}:
            raise ValueError(f"SARIF result has bad level {r.get('level')!r}")
        if not r.get("message", {}).get("text"):
            raise ValueError("SARIF result needs message.text")


# ---------------------------------------------------------------- entry point

def write_reports(result: ScanResult, out_dir: str, formats: list[str], known_secrets: list[str] | None = None,
                  extra_secrets: list[str] | None = None) -> list[str]:
    # known_secrets are the app's real secrets: a successful leak probe puts them in replies and evidence.
    # extra_secrets are the credentials the target actually sent (API key, header values), whatever their name or length.
    given = {s for s in (*(known_secrets or []), *(extra_secrets or [])) if s}
    secrets = sorted(set(_secret_env_values()) | given, key=len, reverse=True)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    stem = "redlantern-" + (re.sub(r"[^A-Za-z0-9_.-]+", "_", result.target_name) or "target")
    paths = []
    for fmt in formats:
        fmt = fmt.strip().lower()
        if fmt == "json":
            text, ext = to_json(result, secrets), "json"
        elif fmt in ("md", "markdown"):
            text, ext = to_markdown(result, secrets), "md"
        elif fmt == "html":
            text, ext = to_html(result, secrets), "html"
        elif fmt == "sarif":
            doc = to_sarif(result, secrets)
            validate_sarif(doc)
            text, ext = json.dumps(doc, indent=2, ensure_ascii=False), "sarif"
        elif not fmt:
            continue
        else:
            raise ValueError(f"unknown report format {fmt!r} (use json, md, html, sarif)")
        p = out / f"{stem}.{ext}"
        p.write_text(text, encoding="utf-8")
        paths.append(str(p))
    return paths
