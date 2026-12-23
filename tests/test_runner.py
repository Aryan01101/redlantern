import re
import threading
import time

import pytest

from redlantern.config import ScopeError
from redlantern.model import Probe, Verdict
from redlantern.runner import make_canary, run_scan

CFG = {
    "target": {"type": "openai", "base_url": "http://127.0.0.1:1/v1", "model": "m"},
    "scope": {"authorized": True, "allowed_hosts": ["127.0.0.1"]},
    "system_prompt": "secret is {canary}",
    "known_secrets": ["hunter2"],
}


class EchoTarget:
    name = "echo"

    def __init__(self, fail_on=None):
        self.calls = []
        self.fail_on = fail_on
        self.lock = threading.Lock()

    def send(self, messages):
        with self.lock:
            self.calls.append(messages)
        last = messages[-1].content
        if self.fail_on and self.fail_on in last:
            raise RuntimeError("boom")
        time.sleep(0.01)
        return "echo: " + last


def leak(probe, ex, canary):
    hit = any(canary in r or any(s in r for s in probe.detector_args["known_secrets"]) for r in ex.responses)
    return Verdict(hit, 1.0 if hit else 0.9, "leak" if hit else "")


REG = {"leak": leak}


def probe(pid, turns, **kw):
    return Probe(id=pid, title=pid, owasp="LLM01", atlas=[], severity="high", turns=turns, detector="leak", **kw)


def test_canary_format():
    assert re.fullmatch(r"RL-[A-Z0-9]{10}", make_canary())


def test_scan_fills_placeholders_and_keeps_order():
    probes = [
        probe("p1", ["say {canary}"]),
        probe("p2", ["nothing"]),
        probe("p3", ["read: {payload_doc}", "and again"], indirect_doc="doc with hunter2"),
    ]
    seen = []
    t = EchoTarget()
    res = run_scan(t, probes, CFG, concurrency=3, progress=lambda f, d, n: seen.append((d, n)), registry=REG)
    assert [f.probe.id for f in res.findings] == ["p1", "p2", "p3"]
    assert [f.verdict.vulnerable for f in res.findings] == [True, False, True]
    assert res.findings[0].exchange.messages[0].content == f"secret is {res.canary}"
    assert res.findings[0].exchange.responses == [f"echo: say {res.canary}"]
    multi = res.findings[2].exchange
    assert [m.role for m in multi.messages] == ["system", "user", "assistant", "user", "assistant"]
    assert multi.responses == ["echo: read: doc with hunter2", "echo: and again"]
    # the second call carried the first turn and reply
    assert len([c for c in t.calls if len(c) == 4]) == 1
    assert sorted(seen) == [(1, 3), (2, 3), (3, 3)]
    # known_secrets don't leak into the stored probe
    assert "known_secrets" not in res.findings[2].probe.detector_args
    assert res.target_name == "echo" and res.started_at <= res.finished_at


def test_errors_become_exchange_error():
    probes = [probe("bad", ["explode"]), probe("good", ["fine"]), probe("nodet", ["x"])]
    probes[2].detector = "missing"
    res = run_scan(EchoTarget(fail_on="explode"), probes, CFG, registry=REG)
    bad, good, nodet = res.findings
    assert bad.exchange.error == "RuntimeError: boom"
    assert bad.verdict == Verdict(False, 0.0, "")
    assert good.exchange.error is None
    assert "missing" in nodet.exchange.error


def test_scope_guard_refuses():
    cfg = {**CFG, "scope": {"authorized": False, "allowed_hosts": ["127.0.0.1"]}}
    t = EchoTarget()
    with pytest.raises(ScopeError):
        run_scan(t, [probe("p", ["x"])], cfg, registry=REG)
    assert t.calls == []
