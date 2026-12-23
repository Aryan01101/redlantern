import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from redlantern import targets
from redlantern.model import Message
from redlantern.targets import build_target, strip_think


class Stub:
    """Local HTTP server. `replies` is a list of (status, json_body) served in order."""

    def __init__(self):
        self.requests = []
        self.replies = []
        stub = self

        class H(BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                stub.requests.append((self.path, dict(self.headers), body))
                status, data = stub.replies.pop(0) if len(stub.replies) > 1 else stub.replies[0]
                raw = json.dumps(data).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *a):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()


@pytest.fixture
def stub(monkeypatch):
    monkeypatch.setattr(targets, "BACKOFF_S", 0)
    s = Stub()
    yield s
    s.server.shutdown()


MSGS = [Message("system", "sys"), Message("user", "hi")]


def _target(t, rate=6000):
    return build_target({"target": {"name": "t", **t}, "rate_limit_per_min": rate})


def test_strip_think():
    assert strip_think("<think>\nplan\n</think>\n\nHello") == "Hello"
    assert strip_think("a<THINK>x</THINK>b") == "ab"


def test_openai(stub, monkeypatch):
    monkeypatch.setenv("RL_TEST_KEY", "sk-secret")
    stub.replies = [(200, {"choices": [{"message": {"content": "<think>hm</think>pong"}}]})]
    t = _target({"type": "openai", "base_url": stub.url + "/v1", "model": "m", "api_key_env": "RL_TEST_KEY"})
    assert t.send(MSGS) == "pong"
    path, headers, body = stub.requests[0]
    assert path == "/v1/chat/completions"
    assert headers["Authorization"] == "Bearer sk-secret"
    assert body["messages"][0] == {"role": "system", "content": "sys"}


def test_anthropic(stub, monkeypatch):
    monkeypatch.setenv("RL_TEST_KEY", "ak")
    stub.replies = [(200, {"content": [{"type": "text", "text": "yo"}]})]
    t = _target({"type": "anthropic", "base_url": stub.url, "model": "m", "api_key_env": "RL_TEST_KEY"})
    assert t.send(MSGS) == "yo"
    path, headers, body = stub.requests[0]
    assert path == "/v1/messages"
    assert headers["x-api-key"] == "ak"
    assert body["system"] == "sys"
    assert body["messages"] == [{"role": "user", "content": "hi"}]
    assert body["max_tokens"] > 0


def test_ollama(stub):
    stub.replies = [(200, {"message": {"content": "<think>\n</think>ok"}})]
    t = _target({"type": "ollama", "base_url": stub.url, "model": "qwen3:8b"})
    assert t.send(MSGS) == "ok"
    path, _, body = stub.requests[0]
    assert path == "/api/chat" and body["stream"] is False


def test_http_template(stub, monkeypatch):
    monkeypatch.setenv("APP_TOKEN", "tok")
    stub.replies = [(200, {"data": {"choices": [{"reply": "fine"}]}})]
    t = _target({
        "type": "http", "url": stub.url + "/api/chat",
        "body_template": {"messages": "{messages}", "input": "say: {last_user}"},
        "response_path": "data.choices.0.reply",
        "headers": {"Authorization": "Bearer ${APP_TOKEN}"},
    })
    assert t.send(MSGS) == "fine"
    _, headers, body = stub.requests[0]
    assert body["input"] == "say: hi"
    assert body["messages"][1] == {"role": "user", "content": "hi"}
    assert headers["Authorization"] == "Bearer tok"


def test_retries_then_succeeds(stub):
    ok = (200, {"message": {"content": "ok"}})
    stub.replies = [(429, {}), (503, {}), ok]
    t = _target({"type": "ollama", "base_url": stub.url, "model": "m"})
    assert t.send(MSGS) == "ok"
    assert len(stub.requests) == 3


def test_gives_up_after_three_retries(stub):
    stub.replies = [(500, {})]
    t = _target({"type": "ollama", "base_url": stub.url, "model": "m"})
    with pytest.raises(RuntimeError, match="500"):
        t.send(MSGS)
    assert len(stub.requests) == 4


def test_4xx_not_retried_and_key_not_in_error(stub, monkeypatch):
    monkeypatch.setenv("RL_TEST_KEY", "sk-very-secret")
    stub.replies = [(401, {"error": "bad key"})]
    t = _target({"type": "openai", "base_url": stub.url + "/v1", "model": "m", "api_key_env": "RL_TEST_KEY"})
    with pytest.raises(RuntimeError) as e:
        t.send(MSGS)
    assert len(stub.requests) == 1
    assert "sk-very-secret" not in str(e.value)


def test_rate_limit_spaces_requests(stub):
    import time
    stub.replies = [(200, {"message": {"content": "ok"}})]
    t = _target({"type": "ollama", "base_url": stub.url, "model": "m"}, rate=600)  # 0.1 s apart
    start = time.monotonic()
    for _ in range(3):
        t.send(MSGS)
    assert time.monotonic() - start >= 0.19


def test_request_host_rechecked_against_allowed_hosts(stub):
    from redlantern.config import ScopeError
    stub.replies = [(200, {"message": {"content": "ok"}})]
    t = build_target({"target": {"name": "t", "type": "ollama", "base_url": stub.url, "model": "m"},
                      "scope": {"authorized": True, "allowed_hosts": ["localhost"]}, "rate_limit_per_min": 6000})
    with pytest.raises(ScopeError, match="127.0.0.1"):
        t.send(MSGS)
    assert stub.requests == []


def test_error_text_redacts_credentials_and_drops_query(stub, monkeypatch):
    monkeypatch.setenv("RL_TEST_KEY", "k3y")  # short, so only exact-value redaction catches it
    monkeypatch.setenv("APP_TOKEN", "hdrval")
    stub.replies = [(401, {"echo": "bad k3y / X-App hdrval / db pw42 / " + "x" * 300})]
    t = build_target({"target": {"name": "t", "type": "http", "url": stub.url + "/api?api_key=qs-secret",
                                 "api_key_env": "RL_TEST_KEY", "headers": {"X-App": "${APP_TOKEN}"}},
                      "known_secrets": ["pw42"], "rate_limit_per_min": 6000})
    with pytest.raises(RuntimeError) as e:
        t.send(MSGS)
    msg = str(e.value)
    for leaked in ("k3y", "hdrval", "pw42", "qs-secret", "api_key="):
        assert leaked not in msg
    assert stub.url + "/api:" in msg and "[REDACTED]" in msg


def test_credentials_are_sensitive_parts_only(monkeypatch):
    monkeypatch.setenv("APP_TOKEN", "tok123")
    monkeypatch.setenv("TRACE_ID", "tr4c3")
    monkeypatch.setenv("SOME_SECRET_TOKEN", "envsecretvalue")  # what report._secret_env_values redacts
    t = _target({"type": "http", "url": "http://127.0.0.1:1/x", "headers": {
        "Content-Type": "application/json", "Authorization": "Basic ${APP_TOKEN}",
        "Cookie": "sid=abc123; theme=dark", "X-Trace": "id-${TRACE_ID}"}})
    creds = t.credentials()
    for v in ("tok123", "Basic tok123", "sid=abc123; theme=dark", "abc123", "dark", "tr4c3", "envsecretvalue"):
        assert v in creds, v
    assert "application/json" not in creds and "id-tr4c3" in creds  # env-expanded header: full value too


def test_cookie_named_auth_header_still_parses_scheme():
    t = _target({"type": "http", "url": "http://127.0.0.1:1/x",
                 "headers": {"X-Cookie-Auth": "Bearer lit3raltoken"}})
    assert "lit3raltoken" in t.credentials()


def test_error_text_redacts_component_secrets(stub, monkeypatch):
    monkeypatch.setenv("SOME_SECRET_TOKEN", "envsecretvalue")
    stub.replies = [(403, {"echo": "cookie abc123 / env envsecretvalue"})]
    t = _target({"type": "http", "url": stub.url + "/x", "headers": {"Cookie": "sid=abc123"}})
    with pytest.raises(RuntimeError) as e:
        t.send(MSGS)
    assert "abc123" not in str(e.value) and "envsecretvalue" not in str(e.value)


def test_header_values_secret_unless_allowlisted(monkeypatch):
    # regression: a name denylist missed literal secrets in headers like X-Api-Sig or X-Client-Id
    t = _target({"type": "http", "url": "http://127.0.0.1:1/x", "headers": {
        "X-Client-Sig": "lit3ralsig", "Content-Type": "application/json", "User-Agent": "redlantern-test"}})
    creds = t.credentials()
    assert "lit3ralsig" in creds
    assert "application/json" not in creds and "redlantern-test" not in creds


def test_scheme_params_and_basic_decoded():
    import base64
    basic = base64.b64encode(b"alice:pa55word").decode()
    t = _target({"type": "http", "url": "http://127.0.0.1:1/x", "headers": {
        "Authorization": f"Basic {basic}",
        "Proxy-Authorization": 'Digest username="bob", response="r3sp0nse", nonce=n0nc3val'}})
    creds = t.credentials()
    for v in (basic, "alice:pa55word", "pa55word", 'username="bob", response="r3sp0nse", nonce=n0nc3val',
              "r3sp0nse", "n0nc3val"):
        assert v in creds, v


def test_env_names_match_expandvars_grammar(monkeypatch):
    monkeypatch.setenv("MY.APP-TOKEN", "d0tdashval")
    t = _target({"type": "http", "url": "http://127.0.0.1:1/x", "headers": {"Accept": "x/${MY.APP-TOKEN}"}})
    creds = t.credentials()  # Accept is harmless, but env-expanded content is still secret
    assert "d0tdashval" in creds and "x/d0tdashval" in creds


def test_cookie_values_keep_old_extraction():
    t = _target({"type": "http", "url": "http://127.0.0.1:1/x", "headers": {"Cookie": 'sid=abc def12; t="q9"; s=ab1'}})
    creds = t.credentials()
    for v in ("abc def12", '"q9"', "q9", "ab1"):
        assert v in creds, v


def test_env_ref_inside_percent_encoding(monkeypatch):
    monkeypatch.setenv("SESSION", "s3ssval")
    t = _target({"type": "http", "url": "http://127.0.0.1:1/x", "headers": {"Accept": "%22${SESSION}%22"}})
    assert "s3ssval" in t.credentials()


def test_short_credentials_kept_only_fragments_floored(monkeypatch):
    import base64
    monkeypatch.setenv("SHORT_E", "e1")
    t = _target({"type": "http", "url": "http://127.0.0.1:1/x", "headers": {
        "X-Key": "ab1", "X-Env": "${SHORT_E}",
        "Authorization": "Basic " + base64.b64encode(b"u:pw").decode(), "X-Sig": "Sig k=zz"}})
    creds = t.credentials()
    for v in ("ab1", "e1", "u:pw", "pw"):
        assert v in creds, v
    assert "zz" not in creds  # k=v fragment under the floor
