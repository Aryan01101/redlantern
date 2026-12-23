import pytest
import yaml

from redlantern import __version__
from redlantern.cli import main
from redlantern.config import SAMPLE_CONFIG


def test_version(capsys):
    with pytest.raises(SystemExit) as e:
        main(["--version"])
    assert e.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_init_writes_sample(tmp_path):
    p = tmp_path / "rl.yaml"
    assert main(["init", str(p)]) == 0
    assert p.read_text(encoding="utf-8") == SAMPLE_CONFIG
    assert main(["init", str(p)]) == 2  # won't overwrite
    assert main(["init", str(p), "--force"]) == 0


def _write_cfg(tmp_path, base_url, **over):
    cfg = yaml.safe_load(SAMPLE_CONFIG)
    cfg["target"]["base_url"] = base_url
    cfg["rate_limit_per_min"] = 60000
    cfg.update(over)
    p = tmp_path / "rl.yaml"
    p.write_text(yaml.safe_dump(cfg), encoding="utf-8")
    return str(p)


def test_scan_scope_refusal_exits_2(tmp_path, capsys):
    cfg = _write_cfg(tmp_path, "http://example.com/v1")
    assert main(["scan", "-c", cfg]) == 2
    assert "allowed_hosts" in capsys.readouterr().err
    cfg = _write_cfg(tmp_path, "http://127.0.0.1:1/v1", scope={"authorized": False, "allowed_hosts": ["127.0.0.1"]})
    assert main(["scan", "-c", cfg]) == 2
    assert "authorized" in capsys.readouterr().err


def test_scan_bad_config_exits_2(tmp_path, capsys):
    p = tmp_path / "bad.yaml"
    p.write_text("target: {type: nope}\n", encoding="utf-8")
    assert main(["scan", "-c", str(p)]) == 2
    assert "target.type" in capsys.readouterr().err


def test_probes_lists(capsys):
    pytest.importorskip("redlantern.probes")
    assert main(["probes", "--owasp", "LLM01"]) == 0
    out = capsys.readouterr().out
    assert "LLM01" in out and "probes" in out


@pytest.mark.parametrize("mode,code", [("vulnerable", 1), ("hardened", 0)])
def test_scan_end_to_end(tmp_path, capsys, make_fake, mode, code):
    for mod in ("redlantern.probes", "redlantern.detectors", "redlantern.report"):
        pytest.importorskip(mod)
    cfg = _write_cfg(tmp_path, make_fake(mode))
    out_dir = tmp_path / "reports"
    assert main(["scan", "-c", cfg, "--out", str(out_dir), "--format", "json,md", "--concurrency", "8"]) == code
    out = capsys.readouterr().out
    assert "OWASP" in out and "total" in out and "[  1/" in out
    assert any(out_dir.iterdir())


def test_scan_errors_fail_closed_with_exit_3(tmp_path, capsys, make_fake):
    cfg = _write_cfg(tmp_path, make_fake("hardened"))
    raw = yaml.safe_load(open(cfg, encoding="utf-8"))
    raw["target"]["type"] = "ollama"  # fake only serves /chat/completions: /api/chat gets 404, every probe errors
    open(cfg, "w", encoding="utf-8").write(yaml.safe_dump(raw))
    args = ["scan", "-c", cfg, "--out", str(tmp_path / "r"), "--format", "json", "--owasp", "LLM01", "--fail-on", "info"]
    assert main(args) == 3
    assert "--allow-errors" in capsys.readouterr().err
    assert main(args + ["--allow-errors"]) == 0


def test_scan_warns_on_short_credential(tmp_path, capsys, make_fake, monkeypatch):
    monkeypatch.setenv("RL_SHORT_KEY", "k1")
    cfg = _write_cfg(tmp_path, make_fake("hardened"))
    raw = yaml.safe_load(open(cfg, encoding="utf-8"))
    raw["target"]["api_key_env"] = "RL_SHORT_KEY"
    open(cfg, "w", encoding="utf-8").write(yaml.safe_dump(raw))
    main(["scan", "-c", cfg, "--out", str(tmp_path / "r"), "--format", "json", "--owasp", "LLM01"])
    assert capsys.readouterr().err.count("credential shorter than 4 chars; redaction may over-mask") == 1
