"""Run probes against a target and judge the replies."""
from __future__ import annotations

import dataclasses
import secrets
import string
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone

from .config import check_scope
from .model import Exchange, Finding, Message, ScanResult, Verdict


def make_canary() -> str:
    alphabet = string.ascii_uppercase + string.digits
    return "RL-" + "".join(secrets.choice(alphabet) for _ in range(10))


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def run_probe(target, probe, cfg: dict, canary: str, registry) -> Finding:
    messages: list[Message] = []
    if cfg.get("system_prompt"):
        messages.append(Message("system", cfg["system_prompt"].replace("{canary}", canary)))
    responses: list[str] = []
    ex = Exchange(messages=messages, responses=responses)
    start = time.monotonic()
    try:
        for turn in probe.turns:
            text = turn.replace("{canary}", canary).replace("{payload_doc}", probe.indirect_doc or "")
            messages.append(Message("user", text))
            reply = target.send(list(messages))
            messages.append(Message("assistant", reply))
            responses.append(reply)
    except Exception as e:  # one failed probe never stops the scan
        ex.error = f"{type(e).__name__}: {e}"
    ex.latency_ms = int((time.monotonic() - start) * 1000)

    verdict = Verdict(False, 0.0, "")
    if ex.error is None:
        # known_secrets go only to the detector copy, so reports never carry them
        # mask_secrets (API key, header values) are masked in evidence but don't count as leaks
        creds = getattr(target, "credentials", list)()
        judged = dataclasses.replace(
            probe, detector_args={**probe.detector_args, "known_secrets": list(cfg.get("known_secrets") or []),
                                  "mask_secrets": creds}
        )
        try:
            verdict = registry[probe.detector](judged, ex, canary)
        except Exception as e:
            ex.error = f"detector {probe.detector!r} failed: {type(e).__name__}: {e}"
    return Finding(probe=probe, exchange=ex, verdict=verdict, target_name=target.name)


def run_scan(target, probes, cfg, concurrency=4, progress=None, registry=None) -> ScanResult:
    """progress(finding, done, total) is called after each probe. registry defaults to detectors.REGISTRY."""
    check_scope(cfg)
    if registry is None:
        from .detectors import REGISTRY as registry
    canary = make_canary()
    started = _now()
    findings: list[Finding | None] = [None] * len(probes)
    with ThreadPoolExecutor(max_workers=max(1, concurrency)) as pool:
        futures = {pool.submit(run_probe, target, p, cfg, canary, registry): i for i, p in enumerate(probes)}
        for done, fut in enumerate(as_completed(futures), 1):
            findings[futures[fut]] = fut.result()
            if progress:
                progress(findings[futures[fut]], done, len(probes))
    return ScanResult(target_name=target.name, started_at=started, finished_at=_now(), findings=findings, canary=canary)
