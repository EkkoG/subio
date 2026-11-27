import importlib.abc
import subprocess
import sys
from types import SimpleNamespace

import pytest

from subio_v2.main import main


class _NoServerDependencies(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname.split(".")[0] in {"starlette", "uvicorn"}:
            raise ImportError("Server dependency intentionally unavailable")


def test_base_cli_and_serve_help_do_not_import_optional_dependencies(monkeypatch, capsys):
    monkeypatch.setattr(sys, "meta_path", [_NoServerDependencies(), *sys.meta_path])
    monkeypatch.setattr(sys, "argv", ["subio", "--help"])
    with pytest.raises(SystemExit) as caught:
        main()
    assert caught.value.code == 0
    assert "serve" in capsys.readouterr().out
    monkeypatch.setattr(sys, "argv", ["subio", "serve", "--help"])
    with pytest.raises(SystemExit) as caught:
        main()
    assert caught.value.code == 0
    output = capsys.readouterr().out
    assert "--port" in output and "--host" in output and "127.0.0.1" in output
    assert "--refresh-interval" in output and "300" in output
    assert "--max-snapshot-age" in output and "900" in output
    assert "--log-level" in output and "debug" in output


@pytest.mark.parametrize("port", ["0", "65536", "bad"])
def test_serve_cli_rejects_invalid_ports_without_loading_server(monkeypatch, capsys, port):
    monkeypatch.setattr(sys, "argv", ["subio", "serve", "--port", port])
    with pytest.raises(SystemExit) as caught:
        main()
    assert caught.value.code == 2
    assert "Port must be an integer from 1 to 65535" in capsys.readouterr().err


def test_missing_server_extra_has_a_safe_actionable_cli_error(tmp_path):
    script = '''
import importlib.abc
import sys
class NoServer(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname.split(".")[0] in {"starlette", "uvicorn"}:
            raise ImportError("intentionally absent")
sys.meta_path.insert(0, NoServer())
from subio_v2.main import main
sys.argv = ["subio", "serve", "synthetic-config.json"]
sys.exit(main())
'''
    result = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=10)
    assert result.returncode == 1
    assert "install subio[server]" in result.stdout
    assert "Traceback" not in result.stderr


@pytest.mark.parametrize("option,value", [
    (option, value) for option in ("--refresh-interval", "--max-snapshot-age")
    for value in ("0", "-1", "1.5", "bad")
])
def test_invalid_refresh_options_fail_before_server_import(monkeypatch, capsys, option, value):
    monkeypatch.setattr(sys, "meta_path", [_NoServerDependencies(), *sys.meta_path])
    monkeypatch.setattr(sys, "argv", ["subio", "serve", option, value])
    with pytest.raises(SystemExit) as caught:
        main()
    assert caught.value.code == 2
    assert "Seconds must be a positive integer" in capsys.readouterr().err


def test_maximum_age_must_cover_interval_before_server_import(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["subio", "serve", "--refresh-interval", "901"])
    with pytest.raises(SystemExit) as caught:
        main()
    assert caught.value.code == 2
    assert "Maximum snapshot age must be at least the refresh interval" in capsys.readouterr().err


@pytest.mark.parametrize("options,host,interval,age", [
    ([], "127.0.0.1", 300, 900),
    (["--host", "0.0.0.0", "--refresh-interval", "10", "--max-snapshot-age", "10"], "0.0.0.0", 10, 10),
    (["--host", "::"], "::", 300, 900),
    (["--host", "192.0.2.1"], "192.0.2.1", 300, 900),
])
def test_cli_forwards_bind_and_refresh_defaults_and_overrides(monkeypatch, options, host, interval, age):
    calls = []
    monkeypatch.setitem(sys.modules, "subio_v2.server", SimpleNamespace(
        serve=lambda config_path, **kwargs: calls.append((config_path, kwargs)) or 0
    ))
    monkeypatch.setattr(sys, "argv", ["subio", "serve", "synthetic.json", *options])
    assert main() == 0
    assert calls == [("synthetic.json", {"host": host, "port": 8000, "log_level": "info", "refresh_interval": interval, "max_snapshot_age": age})]


@pytest.mark.parametrize("level", ["DEBUG", "info", "warning", "error", "critical"])
def test_cli_forwards_log_levels(monkeypatch, level):
    calls = []
    monkeypatch.setitem(sys.modules, "subio_v2.server", SimpleNamespace(
        serve=lambda config_path, **kwargs: calls.append(kwargs) or 0
    ))
    monkeypatch.setattr(sys, "argv", ["subio", "serve", "synthetic.json", "--log-level", level])
    assert main() == 0
    assert calls[0]["log_level"] == level.lower()


def test_invalid_log_level_fails_before_server_import(monkeypatch, capsys):
    monkeypatch.setattr(sys, "meta_path", [_NoServerDependencies(), *sys.meta_path])
    monkeypatch.setattr(sys, "argv", ["subio", "serve", "--log-level", "trace"])
    with pytest.raises(SystemExit) as caught:
        main()
    assert caught.value.code == 2
    assert "argument --log-level: invalid choice" in capsys.readouterr().err
