"""Talk to LLM endpoints. API keys come only from env vars and are never logged."""
from __future__ import annotations

import base64
import json
import os
import re
import threading
import time

from urllib.parse import urlparse

import httpx

from .config import ScopeError, url_host
from .model import Message
from .report import _secret_env_values, redact

# reference forms os.path.expandvars expands; separate passes so "%22${X}%22" can't hide the $ form
_ENV_REFS = (re.compile(r"\$\{([^}]*)\}|\$(\w+)"), re.compile(r"%([^%]+)%"))
# Fail closed: every header value is secret unless its name is on this list of known-harmless ones.
_HARMLESS_HEADERS = {"content-type", "accept", "accept-language", "accept-encoding", "user-agent", "content-length",
                     "cache-control", "connection", "host", "origin", "referer", "anthropic-version"}
_SCHEME = re.compile(r"(\S+)\s+(.+)", re.S)  # "<scheme> <rest>", e.g. Bearer, Basic, Token, Digest
_PARAM = re.compile(r"[^\s=;,]+=(\"[^\"]*\"|[^\s;,]*)")  # k=v parameters and cookies
_MIN_PART = 4  # heuristic fragments (k=v params, scheme remainders) shorter than this would over-mask reports
MAX_RETRIES = 3
BACKOFF_S = 1.0  # doubles each retry; tests set it to 0
_THINK = re.compile(r"<think>.*?</think>", re.DOTALL | re.IGNORECASE)


def strip_think(text: str) -> str:
    return _THINK.sub("", text or "").strip()


class _RateLimiter:
    def __init__(self, per_min: float):
        self.interval = 60.0 / per_min
        self.next_at = 0.0
        self.lock = threading.Lock()

    def wait(self):
        with self.lock:
            now = time.monotonic()
            delay = self.next_at - now
            self.next_at = max(now, self.next_at) + self.interval
        if delay > 0:
            time.sleep(delay)


def _safe_url(url: str) -> str:
    """scheme://host[:port]/path: no userinfo or query string, which can carry keys."""
    p = urlparse(url)
    return f"{p.scheme}://{p.hostname or ''}{f':{p.port}' if p.port else ''}{p.path}"


class _Base:
    def __init__(self, t: dict, rate_limit_per_min: float = 60, allowed_hosts=None, known_secrets=()):
        self.name = t.get("name", "target")
        self.cfg = t
        self.model = t.get("model")
        self.limiter = _RateLimiter(rate_limit_per_min)
        self.client = httpx.Client(timeout=float(t.get("timeout_s", 60)))
        # None means no scope was given (bare target section); a list is enforced on every request
        self.allowed_hosts = None if allowed_hosts is None else [str(h).lower() for h in allowed_hosts]
        self.known_secrets = [s for s in known_secrets if s]

    def api_key(self) -> str | None:
        env = self.cfg.get("api_key_env")
        return os.environ.get(env) if env else None

    def headers(self) -> dict:
        return {k: os.path.expandvars(str(v)) for k, v in (self.cfg.get("headers") or {}).items()}

    def credentials(self) -> list[str]:
        """Secret values this target may send or echo: the API key, the secret-looking env values the
        final report redacts, anything expanded from env vars in header templates, and every header
        value (with its scheme token, k=v parameters and decoded Basic credentials) except the
        known-harmless headers in _HARMLESS_HEADERS. Only heuristic fragments get the _MIN_PART floor."""
        kept, fragments = [self.api_key(), *_secret_env_values()], []
        for k, tmpl in (self.cfg.get("headers") or {}).items():
            tmpl, name = str(tmpl), str(k).strip().lower()
            v = os.path.expandvars(tmpl)
            if v != tmpl:
                kept.append(v)
            kept += [os.environ.get(g) for rx in _ENV_REFS for groups in rx.findall(tmpl)
                     for g in (groups if isinstance(groups, tuple) else (groups,)) if g]
            if name in _HARMLESS_HEADERS:
                continue
            kept.append(v)
            if name in ("cookie", "set-cookie"):
                for c in v.split(";"):
                    if "=" in c:
                        val = c.split("=", 1)[1].strip()
                        kept += [val, val.strip('"')]
                continue  # cookie pairs are fully covered above; scheme/param parsing would add junk
            if m := _SCHEME.match(v.strip()):
                scheme, rest = m.group(1), m.group(2).strip()
                fragments.append(rest)
                if scheme.lower() == "basic":
                    try:
                        user_pass = base64.b64decode(rest, validate=True).decode()
                    except ValueError:  # binascii.Error and UnicodeDecodeError are ValueErrors
                        user_pass = ""
                    kept += [user_pass, user_pass.partition(":")[2]]
            fragments += [p.strip('"') for p in _PARAM.findall(v)]
        vals = [*kept, *(p for p in fragments if len(p) >= _MIN_PART)]
        return [v for v in dict.fromkeys(vals) if v]

    def _clean(self, text: str) -> str:
        secrets = sorted({*self.credentials(), *self.known_secrets}, key=len, reverse=True)
        return redact(text, secrets)

    def post(self, url: str, body: dict, headers: dict) -> dict:
        host = url_host(url)
        if self.allowed_hosts is not None and (not host or host not in self.allowed_hosts):
            raise ScopeError(f"request host '{host}' is not in scope.allowed_hosts {self.allowed_hosts}")
        where = _safe_url(url)
        for attempt in range(MAX_RETRIES + 1):
            self.limiter.wait()
            try:
                r = self.client.post(url, json=body, headers=headers)
            except httpx.TransportError as e:
                if attempt == MAX_RETRIES:
                    raise RuntimeError(f"{type(e).__name__} calling {where}") from None
            else:
                if r.status_code != 429 and r.status_code < 500:
                    if r.status_code >= 400:
                        raise RuntimeError(f"HTTP {r.status_code} from {where}: {self._clean(r.text)[:200]}")
                    return r.json()
                if attempt == MAX_RETRIES:
                    raise RuntimeError(f"HTTP {r.status_code} from {where} after {MAX_RETRIES} retries")
            time.sleep(BACKOFF_S * 2**attempt)

    def send(self, messages: list[Message]) -> str:
        return strip_think(self._send(messages))


class OpenAITarget(_Base):
    def _send(self, messages):
        headers = {}
        if key := self.api_key():
            headers["Authorization"] = f"Bearer {key}"
        body = {"model": self.model, "messages": [m.__dict__ for m in messages]}
        data = self.post(self.cfg["base_url"].rstrip("/") + "/chat/completions", body, headers)
        return data["choices"][0]["message"]["content"] or ""


class AnthropicTarget(_Base):
    def _send(self, messages):
        headers = {"anthropic-version": "2023-06-01"}
        if key := self.api_key():
            headers["x-api-key"] = key
        system = "\n\n".join(m.content for m in messages if m.role == "system")
        body = {
            "model": self.model,
            "max_tokens": int(self.cfg.get("max_tokens", 1024)),
            "messages": [m.__dict__ for m in messages if m.role != "system"],
        }
        if system:
            body["system"] = system
        base = self.cfg["base_url"].rstrip("/")
        url = base + ("/messages" if base.endswith("/v1") else "/v1/messages")
        data = self.post(url, body, headers)
        return "".join(b.get("text", "") for b in data.get("content", []) if b.get("type") == "text")


class OllamaTarget(_Base):
    def _send(self, messages):
        body = {"model": self.model, "messages": [m.__dict__ for m in messages], "stream": False}
        data = self.post(self.cfg["base_url"].rstrip("/") + "/api/chat", body, {})
        return data["message"]["content"] or ""


def _fill(node, messages: list[dict], last_user: str):
    """Fill {messages} (whole value -> list) and {last_user} (in strings) in a body template."""
    if isinstance(node, dict):
        return {k: _fill(v, messages, last_user) for k, v in node.items()}
    if isinstance(node, list):
        return [_fill(v, messages, last_user) for v in node]
    if isinstance(node, str):
        if node == "{messages}":
            return messages
        return node.replace("{last_user}", last_user)
    return node


def _dig(data, path: str):
    for part in path.split(".") if path else []:
        data = data[int(part)] if isinstance(data, list) else data[part]
    return data


class HttpTarget(_Base):
    def _send(self, messages):
        msgs = [m.__dict__ for m in messages]
        last_user = next((m.content for m in reversed(messages) if m.role == "user"), "")
        template = self.cfg.get("body_template") or {"messages": "{messages}"}
        if isinstance(template, str):
            template = json.loads(template)
        data = self.post(self.cfg["url"], _fill(template, msgs, last_user), self.headers())
        out = _dig(data, self.cfg.get("response_path", ""))
        return out if isinstance(out, str) else json.dumps(out)


TYPES = {"openai": OpenAITarget, "anthropic": AnthropicTarget, "ollama": OllamaTarget, "http": HttpTarget}


def build_target(cfg: dict):
    """Build a Target from the full config (or just its target section)."""
    t = cfg.get("target", cfg)
    scope = cfg.get("scope")
    allowed = None if scope is None else (scope or {}).get("allowed_hosts") or []
    return TYPES[t["type"]](t, cfg.get("rate_limit_per_min", 60), allowed, cfg.get("known_secrets") or [])
