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


@pytest.mark.parametrize("args,expected_error", [
    *([["--port", port], "Port must be an integer from 1 to 65535"] for port in ("0", "65536", "bad")),
    *(
        [[option, value], "Seconds must be a positive integer"]
        for option in ("--refresh-interval", "--max-snapshot-age")
        for value in ("0", "-1", "1.5", "bad")
    ),
    (["--refresh-interval", "901"], "Maximum snapshot age must be at least the refresh interval"),
    (["--log-level", "trace"], "Invalid value for '--log-level'"),
])
def test_serve_cli_rejects_invalid_options_before_server_import(monkeypatch, capsys, args, expected_error):
    monkeypatch.setattr(sys, "meta_path", [_NoServerDependencies(), *sys.meta_path])
    monkeypatch.setattr(sys, "argv", ["subio", "serve", *args])
    with pytest.raises(SystemExit) as caught:
        main()
    assert caught.value.code == 2
    assert expected_error in capsys.readouterr().err


@pytest.mark.parametrize("options,expected", [
    ([], {"host": "127.0.0.1", "port": 8000, "log_level": "info", "refresh_interval": 300, "max_snapshot_age": 900}),
    (
        ["--host", "0.0.0.0", "--refresh-interval", "10", "--max-snapshot-age", "10", "--log-level", "DEBUG"],
        {"host": "0.0.0.0", "port": 8000, "log_level": "debug", "refresh_interval": 10, "max_snapshot_age": 10},
    ),
    (["--host", "::", "--log-level", "warning"], {"host": "::", "port": 8000, "log_level": "warning", "refresh_interval": 300, "max_snapshot_age": 900}),
    (["--host", "192.0.2.1", "--log-level", "error"], {"host": "192.0.2.1", "port": 8000, "log_level": "error", "refresh_interval": 300, "max_snapshot_age": 900}),
    (["--log-level", "critical"], {"host": "127.0.0.1", "port": 8000, "log_level": "critical", "refresh_interval": 300, "max_snapshot_age": 900}),
])
def test_cli_forwards_bind_refresh_and_log_level_options(monkeypatch, options, expected):
    calls = []
    monkeypatch.setitem(sys.modules, "subio_v2.server", SimpleNamespace(
        serve=lambda config_path, **kwargs: calls.append((config_path, kwargs)) or 0
    ))
    monkeypatch.setattr(sys, "argv", ["subio", "serve", "synthetic.json", *options])
    assert main() == 0
    assert calls == [("synthetic.json", expected)]
