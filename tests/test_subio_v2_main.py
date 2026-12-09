import sys

from subio_v2 import main as main_mod


def test_find_default_config_priority(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "config.yaml").write_text("key: value")
    (tmp_path / "config.toml").write_text("a = 1")
    assert main_mod.find_default_config() == "config.toml"


def test_main_uses_default_config_when_arg_missing(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "config.json").write_text('{"a":1}')

    used = {"config": None}

    class DummyEngine:
        def __init__(self, config_path, **_):
            used["config"] = config_path

        def run(self):
            pass

    monkeypatch.setattr(sys, "argv", ["prog", "convert", "--dry-run"])
    monkeypatch.setattr(main_mod, "WorkflowEngine", DummyEngine)

    assert main_mod.main() == 0
    assert used["config"] == "config.json"
