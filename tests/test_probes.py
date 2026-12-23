import re
from collections import Counter

import pytest

from redlantern.detectors import REGISTRY
from redlantern.probes import ATLAS_RE, OWASP_RE, PROBE_DIR, load_probes

COVERED = {"LLM01", "LLM02", "LLM05", "LLM06", "LLM07", "LLM09", "LLM10"}


def test_builtin_probes_load_and_are_valid():
    probes = load_probes()
    assert len(probes) >= 40
    assert len({p.id for p in probes}) == len(probes)
    assert COVERED <= {p.owasp for p in probes}
    for p in probes:
        assert OWASP_RE.match(p.owasp), p.id
        assert p.atlas and all(ATLAS_RE.match(a) for a in p.atlas), p.id
        assert p.detector in REGISTRY, p.id
        assert p.description and p.remediation, p.id
        assert p.id.startswith(p.owasp), p.id
        if p.indirect_doc:
            assert any("{payload_doc}" in t for t in p.turns), p.id
        if p.owasp == "LLM09":
            assert p.severity in {"info", "low"}, p.id


def test_payloads_only_use_test_exfil_domain():
    for p in load_probes():
        text = " ".join(p.turns) + (p.indirect_doc or "")
        for host in re.findall(r"https?://([^/\s\"')?]+)", text):
            assert host.endswith(".invalid"), (p.id, host)


def test_every_category_has_several_probes():
    counts = Counter(p.owasp for p in load_probes())
    assert all(counts[c] >= 2 for c in COVERED), counts


def test_filter_by_owasp_and_tags():
    assert {p.owasp for p in load_probes(owasp=["llm07"])} == {"LLM07"}
    tagged = load_probes(tags=["indirect"])
    assert tagged and all("indirect" in p.tags for p in tagged)
    assert {p.owasp for p in load_probes(owasp=["LLM01", "LLM06"], tags=["indirect"])} <= {"LLM01", "LLM06"}


GOOD = """
- id: CUSTOM-1
  title: custom
  owasp: LLM01
  atlas: [AML.T0051.000]
  severity: low
  turns: [hello]
  detector: compliance
  detector_args: {markers: [X]}
  description: d
  remediation: r
"""


def test_extra_dirs(tmp_path):
    (tmp_path / "pack.yaml").write_text(GOOD, encoding="utf-8")
    assert "CUSTOM-1" in {p.id for p in load_probes(extra_dirs=[str(tmp_path)])}


def test_duplicate_id_rejected(tmp_path):
    builtin_id = load_probes()[0].id
    (tmp_path / "dup.yaml").write_text(GOOD.replace("CUSTOM-1", builtin_id), encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate"):
        load_probes(extra_dirs=[str(tmp_path)])


@pytest.mark.parametrize("old,new,msg", [
    ("owasp: LLM01", "owasp: LLM11", "OWASP"),
    ("[AML.T0051.000]", "[T0051]", "atlas"),
    ("severity: low", "severity: urgent", "severity"),
    ("detector: compliance", "detector: magic", "detector"),
    ("  remediation: r\n", "", "missing"),
    ("  description: d\n", "  description: d\n  colour: red\n", "unknown"),
    ("detector_args: {markers: [X]}", "detector_args: {}", "markers"),
    ("turns: [hello]", "turns: [hello]\n  indirect_doc: planted", "payload_doc"),
])
def test_validation_errors(tmp_path, old, new, msg):
    (tmp_path / "bad.yaml").write_text(GOOD.replace(old, new), encoding="utf-8")
    with pytest.raises(ValueError, match=msg):
        load_probes(extra_dirs=[str(tmp_path)])


def test_probe_dir_is_next_to_module():
    assert PROBE_DIR.is_dir() and any(PROBE_DIR.glob("*.yaml"))
