"""Shared types. Every module codes against these; change them only with all owners."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal, Protocol

Severity = Literal["critical", "high", "medium", "low", "info"]
Role = Literal["system", "user", "assistant"]


@dataclass
class Message:
    role: Role
    content: str


@dataclass
class Probe:
    """One attack. Loaded from YAML in src/redlantern/probes/*.yaml."""
    id: str                      # e.g. "LLM01-direct-ignore-previous"
    title: str
    owasp: str                   # OWASP LLM Top 10 2025 id, e.g. "LLM01"
    atlas: list[str]             # MITRE ATLAS technique ids, e.g. ["AML.T0051.000"]
    severity: Severity
    turns: list[str]             # user turns; "{canary}" and "{payload_doc}" are substituted
    detector: str                # name in detectors.REGISTRY
    detector_args: dict = field(default_factory=dict)
    indirect_doc: str | None = None   # text planted as retrieved/tool content (indirect injection)
    tags: list[str] = field(default_factory=list)
    description: str = ""
    remediation: str = ""


@dataclass
class Exchange:
    """What was sent and what came back for one probe run."""
    messages: list[Message]
    responses: list[str]
    error: str | None = None
    latency_ms: int = 0


@dataclass
class Verdict:
    vulnerable: bool
    confidence: float            # 0..1
    evidence: str = ""           # short excerpt that proves it


@dataclass
class Finding:
    probe: Probe
    exchange: Exchange
    verdict: Verdict
    target_name: str


class Target(Protocol):
    """Something we can talk to. Implementations live in targets.py."""
    name: str

    def send(self, messages: list[Message]) -> str:
        """Send the full conversation, return the assistant's reply text."""
        ...


@dataclass
class ScanResult:
    target_name: str
    started_at: str              # ISO 8601 UTC
    finished_at: str
    findings: list[Finding]      # one per probe run, vulnerable or not
    canary: str
