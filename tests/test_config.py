import pytest
import yaml

from redlantern.config import SAMPLE_CONFIG, ConfigError, ScopeError, check_scope, load_config, validate


def test_sample_config_loads_and_is_in_scope(tmp_path):
    p = tmp_path / "c.yaml"
    p.write_text(SAMPLE_CONFIG, encoding="utf-8")
    cfg = load_config(str(p))
    assert cfg["target"]["type"] == "openai"
    assert cfg["target"]["model"] == "qwen3:8b"
    assert cfg["target"]["base_url"].startswith("http://127.0.0.1")
    assert cfg["scope"] == {"authorized": True, "allowed_hosts": ["127.0.0.1", "localhost"]}
    check_scope(cfg)


def _cfg(**over):
    cfg = yaml.safe_load(SAMPLE_CONFIG)
    cfg.update(over)
    return validate(cfg)


@pytest.mark.parametrize("bad", [
    None,
    {},
    {"target": {"type": "grpc"}},
    {"target": {"type": "openai", "model": "m"}},
    {"target": {"type": "http"}},
    {"target": {"type": "openai", "base_url": "http://x", "model": "m", "api_key": "sk-x"}},
])
def test_invalid_configs(bad):
    with pytest.raises(ConfigError):
        validate(bad)


def test_missing_file():
    with pytest.raises(ConfigError):
        load_config("does-not-exist.yaml")


def test_scope_refuses_unauthorized():
    with pytest.raises(ScopeError, match="authorized"):
        check_scope(_cfg(scope={"authorized": False, "allowed_hosts": ["127.0.0.1"]}))
    with pytest.raises(ScopeError, match="authorized"):
        check_scope(_cfg(scope={"authorized": "yes", "allowed_hosts": ["127.0.0.1"]}))


def test_scope_refuses_host_not_listed():
    cfg = _cfg(scope={"authorized": True, "allowed_hosts": ["localhost"]})
    with pytest.raises(ScopeError, match="127.0.0.1"):
        check_scope(cfg)


def test_scope_http_target_uses_url():
    cfg = validate({"target": {"type": "http", "url": "http://LocalHost:9/chat"},
                    "scope": {"authorized": True, "allowed_hosts": ["localhost"]}})
    check_scope(cfg)


@pytest.mark.parametrize("target", [
    {"type": "http", "url": "http://localhost:9/chat", "base_url": "http://evil.example/v1"},
    {"type": "openai", "base_url": "http://localhost:9/v1", "model": "m", "url": "http://evil.example/"},
])
def test_field_the_type_does_not_use_is_rejected(target):
    # regression: target_host read `url or base_url`, so scope could check a field the target never calls
    with pytest.raises(ConfigError, match="not used by type"):
        validate({"target": target})


def test_scope_checks_base_url_for_non_http():
    cfg = _cfg(scope={"authorized": True, "allowed_hosts": ["127.0.0.1"]})
    cfg["target"]["url"] = "http://localhost/"  # bypasses validate; must still be ignored
    check_scope(cfg)
