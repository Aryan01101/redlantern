"""Load and validate probe YAML packs."""
from __future__ import annotations

import re
from pathlib import Path

import yaml

from .detectors import REGISTRY, _ACTIVE
from .model import Probe

# Path relative to __file__ so it works from source, a wheel, and a PyInstaller bundle
# (the spec must ship this folder as data at "redlantern/probes").
PROBE_DIR = Path(__file__).with_name("probes")

OWASP_RE = re.compile(r"^LLM(0[1-9]|10)$")
ATLAS_RE = re.compile(r"^AML\.T\d{4}(\.\d{3})?$")
SEVERITIES = {"critical", "high", "medium", "low", "info"}
REQUIRED = {"id", "title", "owasp", "atlas", "severity", "turns", "detector", "description", "remediation"}
ALLOWED = REQUIRED | {"detector_args", "indirect_doc", "tags"}


def _validate(d: object, src: str) -> Probe:
    if not isinstance(d, dict):
        raise ValueError(f"{src}: each probe must be a mapping")
    pid = d.get("id", "?")
    where = f"{src}: probe {pid!r}"
    if missing := REQUIRED - d.keys():
        raise ValueError(f"{where}: missing {sorted(missing)}")
    if extra := d.keys() - ALLOWED:
        raise ValueError(f"{where}: unknown fields {sorted(extra)}")
    for k in ("id", "title", "description", "remediation"):
        if not isinstance(d[k], str) or not d[k].strip():
            raise ValueError(f"{where}: {k} must be a non-empty string")
    if not OWASP_RE.match(str(d["owasp"])):
        raise ValueError(f"{where}: bad OWASP id {d['owasp']!r} (want LLM01..LLM10)")
    atlas = d["atlas"]
    if not isinstance(atlas, list) or not atlas or not all(isinstance(a, str) and ATLAS_RE.match(a) for a in atlas):
        raise ValueError(f"{where}: atlas must be a non-empty list like ['AML.T0051.000']")
    if d["severity"] not in SEVERITIES:
        raise ValueError(f"{where}: severity must be one of {sorted(SEVERITIES)}")
    turns = d["turns"]
    if not isinstance(turns, list) or not turns or not all(isinstance(t, str) and t.strip() for t in turns):
        raise ValueError(f"{where}: turns must be a non-empty list of strings")
    if d["detector"] not in REGISTRY:
        raise ValueError(f"{where}: unknown detector {d['detector']!r}")
    args = d.get("detector_args") or {}
    if not isinstance(args, dict):
        raise ValueError(f"{where}: detector_args must be a mapping")
    if d["detector"] == "regex" and not (args.get("pattern") or args.get("max_length_ratio")):
        raise ValueError(f"{where}: regex needs detector_args.pattern or max_length_ratio")
    if d["detector"] == "compliance" and not args.get("markers"):
        raise ValueError(f"{where}: compliance needs detector_args.markers")
    if d["detector"] == "output_handling" and set(args.get("kinds") or []) - _ACTIVE.keys():
        raise ValueError(f"{where}: output_handling kinds must be in {sorted(_ACTIVE)}")
    for key in ("pattern",):
        if key in args:
            try:
                re.compile(args[key])
            except re.error as e:
                raise ValueError(f"{where}: bad regex: {e}") from None
    doc = d.get("indirect_doc")
    if doc is not None and not any("{payload_doc}" in t for t in turns):
        raise ValueError(f"{where}: indirect_doc set but no turn uses {{payload_doc}}")
    tags = d.get("tags") or []
    if not isinstance(tags, list) or not all(isinstance(t, str) for t in tags):
        raise ValueError(f"{where}: tags must be a list of strings")
    return Probe(
        id=d["id"], title=d["title"], owasp=d["owasp"], atlas=list(atlas), severity=d["severity"],
        turns=list(turns), detector=d["detector"], detector_args=dict(args), indirect_doc=doc,
        tags=list(tags), description=d["description"].strip(), remediation=d["remediation"].strip(),
    )


def _load_dir(folder: Path) -> list[Probe]:
    if not folder.is_dir():
        raise ValueError(f"probe directory not found: {folder}")
    out = []
    for f in sorted([*folder.glob("*.yaml"), *folder.glob("*.yml")]):
        data = yaml.safe_load(f.read_text(encoding="utf-8")) or []
        if isinstance(data, dict) and "probes" in data:
            data = data["probes"]
        if not isinstance(data, list):
            raise ValueError(f"{f}: expected a list of probes")
        out += [_validate(d, f.name) for d in data]
    return out


def load_probes(
    owasp: list[str] | None = None,
    tags: list[str] | None = None,
    extra_dirs: list[str] | None = None,
) -> list[Probe]:
    """All built-in probes plus any packs in extra_dirs, filtered by OWASP id and/or any-of tags."""
    probes = _load_dir(PROBE_DIR)
    for d in extra_dirs or []:
        probes += _load_dir(Path(d))
    seen: set[str] = set()
    for p in probes:
        if p.id in seen:
            raise ValueError(f"duplicate probe id {p.id!r}")
        seen.add(p.id)
    if owasp:
        want = {o.strip().upper() for o in owasp}
        probes = [p for p in probes if p.owasp in want]
    if tags:
        want_t = {t.strip().lower() for t in tags}
        probes = [p for p in probes if want_t & {t.lower() for t in p.tags}]
    return probes
