import json
import sys
from pathlib import Path

import pytest

from subio_v2.infrastructure.remote import RemoteFetchResult, RemoteMetadata
from subio_v2.main import main


def _write_config(tmp_path):
    (tmp_path / "nodes.yaml").write_text(
        "proxies:\n  - name: HK-1\n    type: ss\n    server: example.com\n"
        "    port: 8388\n    cipher: aes-256-gcm\n    password: secret\n"
    )
    config = tmp_path / "config.toml"
    config.write_text(
        """
[[provider]]
name = "source"
type = "mihomo"
file = "nodes.yaml"

[[artifact]]
name = "out.yaml"
type = "mihomo"
providers = ["source"]
""".strip()
    )
    return config


def test_check_json_is_machine_readable_and_has_no_dist_side_effect(
    tmp_path, monkeypatch, capsys
):
    config = _write_config(tmp_path)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        "subio_v2.workflow.uploader.GistBatchUploader.reset",
        lambda _self: (_ for _ in ()).throw(AssertionError("check uploaded")),
    )
    monkeypatch.setattr(sys, "argv", ["subio", "check", str(config), "--format", "json"])

    assert main() == 0

    captured = capsys.readouterr()
    report = json.loads(captured.out)
    assert report["status"] == "ok"
    assert report["summary"]["artifact_count"] == 1
    assert report["artifacts"][0]["supported_nodes"] == 1
    assert not (tmp_path / "dist").exists()
    assert "secret" not in captured.out + captured.err


def test_check_text_reports_dist_comparison(tmp_path, monkeypatch, capsys):
    config = _write_config(tmp_path)
    monkeypatch.chdir(tmp_path)
    (tmp_path / "dist").mkdir()
    (tmp_path / "dist" / "out.yaml").write_text("old")
    monkeypatch.setattr(
        sys,
        "argv",
        ["subio", "check", str(config), "--compare-dist"],
    )

    assert main() == 0

    output = capsys.readouterr().out
    assert "artifact out.yaml:" in output
    assert "changed" in output


def test_check_json_missing_config_is_still_machine_readable(
    tmp_path, monkeypatch, capsys
):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        sys,
        "argv",
        ["subio", "check", "missing.toml", "--format", "json"],
    )

    assert main() == 1

    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "error"
    assert report["error"] == "Config file not found"


def test_check_compare_dist_reports_manifest_orphans(tmp_path, monkeypatch, capsys):
    config = _write_config(tmp_path)
    monkeypatch.chdir(tmp_path)
    dist = tmp_path / "dist"
    dist.mkdir()
    (dist / ".subio-manifest.json").write_text(
        json.dumps({"version": 1, "artifacts": {"old.yaml": {}, "OUT.YAML": {}}})
    )
    def reject_probe(*args, **kwargs):
        raise AssertionError("Dist comparison must not create a probe directory")

    monkeypatch.setattr(
        "subio_v2.infrastructure.files.tempfile.TemporaryDirectory", reject_probe
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "subio",
            "check",
            str(config),
            "--format",
            "json",
            "--compare-dist",
        ],
    )

    assert main() == 0

    report = json.loads(capsys.readouterr().out)
    assert report["orphan_files"] == ["old.yaml"]


def test_check_json_reports_stale_ruleset_from_real_prepare_path(
    tmp_path, monkeypatch, capsys
):
    (tmp_path / "nodes.yaml").write_text(
        "proxies:\n  - {name: direct, type: direct}\n"
    )
    (tmp_path / "template").mkdir()
    (tmp_path / "template" / "out.j2").write_text(
        '{{ remote_rules("DIRECT") }}'
    )
    config = tmp_path / "config.toml"
    config.write_text(
        """
[[provider]]
name = "source"
type = "mihomo"
file = "nodes.yaml"

[[ruleset]]
name = "rules"
url = "https://example.test/rules"

[[artifact]]
name = "out.yaml"
type = "mihomo"
providers = ["source"]
template = "out.j2"
""".strip()
    )

    def stale_fetch(loader, url, *, headers=None):
        loader.last_result = RemoteFetchResult(
            b"DOMAIN,example.com",
            RemoteMetadata(state="stale"),
        )
        return b"DOMAIN,example.com"

    monkeypatch.setattr("subio_v2.infrastructure.remote.RunRemoteLoader.fetch", stale_fetch)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        sys,
        "argv",
        ["subio", "check", str(config), "--format", "json"],
    )

    assert main() == 0

    report = json.loads(capsys.readouterr().out)
    assert report["rulesets"] == [
        {
            "name": "rules",
            "state": "stale",
            "etag": False,
            "last_modified": False,
            "content_length": None,
        }
    ]
    assert [issue["code"] for issue in report["issues"]] == [
        "remote.stale-cache"
    ]


@pytest.mark.parametrize(
    "command", [["check"], ["inspect", "providers"], ["inspect", "artifacts"]]
)
@pytest.mark.parametrize("output_format", ["text", "json"])
def test_provider_directory_error_returns_a_report(
    tmp_path, monkeypatch, capsys, command, output_format
):
    config = _write_config(tmp_path)
    config.write_text(config.read_text().replace('file = "nodes.yaml"', 'file = "."'))
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        sys, "argv", ["subio", *command, str(config), "--format", output_format]
    )
    assert main() == 1
    output = capsys.readouterr()
    if output_format == "json":
        assert json.loads(output.out)["status"] == "error"
    assert "IsADirectoryError" in output.out
    assert "Traceback" not in output.out + output.err


@pytest.mark.parametrize("output_format", ["text", "json"])
def test_dist_read_failure_returns_safe_report(
    tmp_path, monkeypatch, capsys, output_format
):
    config = _write_config(tmp_path)
    target = tmp_path / "dist" / "out.yaml"
    target.parent.mkdir()
    target.write_text("old")
    original = Path.open

    def denied(path, *args, **kwargs):
        if path.absolute() == target:
            raise PermissionError("PRIVATE_IO_CANARY")
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", denied)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        sys,
        "argv",
        ["subio", "check", str(config), "--compare-dist", "--format", output_format],
    )
    assert main() == 1
    output = capsys.readouterr()
    if output_format == "json":
        assert json.loads(output.out)["status"] == "error"
    assert "PermissionError" in output.out
    assert "PRIVATE_IO_CANARY" not in output.out + output.err
    assert "Traceback" not in output.out + output.err


def test_missing_git_returns_safe_cli_error(tmp_path, monkeypatch, capsys):
    config = _write_config(tmp_path)
    config.write_text(
        config.read_text()
        + """
[[uploader]]
name = "gist"
type = "gist"
id = "synthetic"
token = "PRIVATE_TOKEN_CANARY"
[[artifact.upload]]
to = "gist"
"""
    )

    def unavailable(*args, **kwargs):
        raise FileNotFoundError("PRIVATE_IO_CANARY PRIVATE_TOKEN_CANARY")

    monkeypatch.setattr("subio_v2.workflow.uploader.subprocess.run", unavailable)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", ["subio", "convert", str(config)])
    assert main() == 1
    output = capsys.readouterr()
    assert "FileNotFoundError" in output.out
    assert "PRIVATE_IO_CANARY" not in output.out + output.err
    assert "PRIVATE_TOKEN_CANARY" not in output.out + output.err
    assert "Traceback" not in output.out + output.err
