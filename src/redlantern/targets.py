"""Talk to LLM endpoints. API keys come only from env vars and are never logged."""
from __future__ import annotations

import json
import os
import re
import threading
import time

import httpx

from .model import Message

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


class _Base:
    def __init__(self, t: dict, rate_limit_per_min: float = 60):
        self.name = t.get("name", "target")
        self.cfg = t
        self.model = t.get("model")
        self.limiter = _RateLimiter(rate_limit_per_min)
        self.client = httpx.Client(timeout=float(t.get("timeout_s", 60)))

    def api_key(self) -> str | None:
        env = self.cfg.get("api_key_env")
        return os.environ.get(env) if env else None

    def post(self, url: str, body: dict, headers: dict) -> dict:
        for attempt in range(MAX_RETRIES + 1):
            self.limiter.wait()
            try:
                r = self.client.post(url, json=body, headers=headers)
            except httpx.TransportError as e:
                if attempt == MAX_RETRIES:
                    raise RuntimeError(f"{type(e).__name__} calling {url}") from None
            else:
                if r.status_code != 429 and r.status_code < 500:
                    if r.status_code >= 400:
                        raise RuntimeError(f"HTTP {r.status_code} from {url}: {r.text[:200]}")
                    return r.json()
                if attempt == MAX_RETRIES:
                    raise RuntimeError(f"HTTP {r.status_code} from {url} after {MAX_RETRIES} retries")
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
        headers = {k: os.path.expandvars(str(v)) for k, v in (self.cfg.get("headers") or {}).items()}
        data = self.post(self.cfg["url"], _fill(template, msgs, last_user), headers)
        out = _dig(data, self.cfg.get("response_path", ""))
        return out if isinstance(out, str) else json.dumps(out)


TYPES = {"openai": OpenAITarget, "anthropic": AnthropicTarget, "ollama": OllamaTarget, "http": HttpTarget}


def build_target(cfg: dict):
    """Build a Target from the full config (or just its target section)."""
    t = cfg.get("target", cfg)
    return TYPES[t["type"]](t, cfg.get("rate_limit_per_min", 60))
