import io
import subprocess
from pathlib import Path

from rich.console import Console

from subio_v2.adapters.base import BaseEmitter
from subio_v2.core.results import ConversionIssue, IssueSeverity
from subio_v2.infrastructure.logging import (
    Logger,
    compact_line_fields,
    display_width,
    format_bytes,
    format_count,
    format_duration,
    friendly_error_reason,
    pad_display,
    summarize_names,
)
from subio_v2.workflow.config import ArtifactConfig, UploadConfig, UploaderConfig
from subio_v2.workflow.config import (
    ArtifactConfig,
    ProviderConfig,
    RemoteConfig,
    RunConfig,
    warn_platform_replacements,
)
from subio_v2.workflow.uploader import GistBatchUploader, upload


def _capture_logger(*, timestamps: bool = False) -> tuple[Logger, io.StringIO]:
    stream = io.StringIO()
    log = Logger(timestamps=timestamps)
    log.console = Console(file=stream, force_terminal=False, width=120, soft_wrap=True)
    return log, stream


def test_formatting_helpers_handle_units_plurals_cjk_and_line_ranges():
    assert format_bytes(0) == "0 B"
    assert format_bytes(776) == "776 B"
    assert format_bytes(219634) == "214.5 KiB"
    assert format_bytes(2 * 1024 * 1024) == "2.0 MiB"

    assert format_duration(0.082) == "82ms"
    assert format_duration(3.44) == "3.4s"
    assert format_duration(125.2) == "2m 5.2s"

    assert format_count(0, "node") == "0 nodes"
    assert format_count(1, "node") == "1 node"
    assert format_count(35, "node") == "35 nodes"

    assert display_width("备用") == 4
    assert display_width(pad_display("备用", 10)) == 10
    assert display_width(pad_display("shadow-tls", 10)) == 10

    assert summarize_names(["a", "a", "b", "c", "d"], limit=2) == "a ×2, b, +2 more"
    assert summarize_names(["a", "a", "b"], limit=0) == "a ×2, b"

    assert compact_line_fields(["line 2", "line 3", "line 4", "line 5", "line 6"]) == "lines 2-6"
    assert compact_line_fields(["line 2", "line 3", "line 7"]) == "lines 2-3, 7"
    assert compact_line_fields(["line 5"]) == "line 5"

    assert friendly_error_reason(TimeoutError("secret")) == "request timed out"
    assert friendly_error_reason(PermissionError("secret")) == "permission denied"
    assert friendly_error_reason(FileNotFoundError("secret")) == "file not found"
    assert friendly_error_reason(ValueError("secret")) == "ValueError"


def test_structured_logger_methods_redact_secrets_and_keep_markup_literal():
    log, stream = _capture_logger()
    secret = "top-secret-token"
    literal = "[bold red]node[/bold red]"
    with log.redacting([secret]):
        log.header(f"SubIO {literal}", f"path/{secret}.toml", badge="dry-run")
        log.section(f"Providers {literal}", 2)
        log.item("✓", "success", f"{literal}-{secret}", [("mihomo", "badge"), (secret, "dim")], label_width=24)
        log.tree_line("├─", "warn", "warning", f"{literal} {secret}", extra=f"({secret})")
        log.diff_file_line("╰─", "M", f"{literal}-{secret}.yml", 12, 3, name_width=24, add_width=3, del_width=2)
        log.summary(True, f"Finished {literal}", [(secret, "dim")])

    output = stream.getvalue()
    assert secret not in output
    assert "<redacted>" in output
    assert literal in output


def test_config_validator_groups_repeated_platform_alias_warnings(monkeypatch):
    warnings: list[str] = []
    monkeypatch.setattr("subio_v2.workflow.config.logger.warning", warnings.append)

    warn_platform_replacements(
        RunConfig(
            providers=(
                ProviderConfig(name="备用", provider_type="clash-meta", file="a.yaml"),
                ProviderConfig(name="主力机场2", provider_type="clash-meta", file="b.yaml"),
            ),
            artifacts=(
                ArtifactConfig(name="clash-for-{user}.yml", artifact_type="clash-meta"),
                ArtifactConfig(name="clash-for-{user}.yml", artifact_type="clash-meta"),
                ArtifactConfig(name="clash-for-a.yml", artifact_type="clash-meta"),
                ArtifactConfig(name="clash-for-b.yml", artifact_type="clash-meta"),
                ArtifactConfig(name="clash-for-c.yml", artifact_type="clash-meta"),
            ),
            uploaders=(),
            rulesets=(),
            selectors={},
            remote=RemoteConfig(),
            options={},
            filters=None,
            allow_conversion_errors=False,
            age_secret_key="",
            age_public_key="",
            log_level=None,
            extra={},
        )
    )

    assert warnings == [
        "2 providers use alias 'clash-meta' — use 'mihomo' instead (备用, 主力机场2)",
        "5 artifacts use alias 'clash-meta' — use 'mihomo' instead (clash-for-{user}.yml ×2, clash-for-a.yml, clash-for-b.yml, +1 more)",
    ]


def test_base_emitter_log_issues_groups_by_default_and_expands_in_verbose(monkeypatch):
    log, stream = _capture_logger()
    monkeypatch.setattr("subio_v2.adapters.base.logger", log)

    issues = [
        ConversionIssue(
            severity=IssueSeverity.WARNING,
            node=f"HK-{i}",
            protocol="vmess",
            source="p1",
            target="stash",
            field="extra",
            message="Source-only fields cannot be represented by this target: alterId",
            stage="emit",
            code="conversion.unconsumed-source-field",
        )
        for i in range(1, 5)
    ] + [
        ConversionIssue(
            severity=IssueSeverity.ERROR,
            node=None,
            protocol=None,
            source="ai",
            target="stash",
            field=f"line {line}",
            message="Rule type PROCESS-PATH-REGEX cannot be rendered for stash",
            stage="render",
            code="ruleset.unsupported-target-rule",
        )
        for line in (2, 3, 4)
    ]

    BaseEmitter.log_issues(issues)
    compact = stream.getvalue()
    assert compact.count("Source-only fields") == 1
    assert "(4 nodes: HK-1, HK-2, +2 more)" in compact
    assert "Ruleset 'ai' (lines 2-4, target 'stash')" in compact
    assert "(×3)" in compact
    # Errors are displayed before warnings.
    assert compact.index("err") < compact.index("warn")

    stream.seek(0)
    stream.truncate(0)
    with log.at_level("debug"):
        BaseEmitter.log_issues(issues)
    expanded = stream.getvalue()
    assert expanded.count("Source-only fields") == 4
    assert "Node 'HK-4':" in expanded
    assert "line 2, target 'stash'" in expanded
    assert "line 4, target 'stash'" in expanded


def test_uploader_renders_clean_diff_stat_and_hides_queue_spam_unless_verbose(monkeypatch):
    log, stream = _capture_logger()
    monkeypatch.setattr("subio_v2.workflow.uploader.logger", log)
    monkeypatch.setenv("TEST_GIST_TOKEN", "secret-token")

    batch = GistBatchUploader()
    upload(
        "content",
        ArtifactConfig(name="a.yml", artifact_type="mihomo", upload=(UploadConfig(target="my-gist"),)),
        [
            UploaderConfig(
                name="my-gist",
                uploader_type="gist",
                id="5c0e1e8218c5c0f3a492696f1010575b",
                token="ENV_TEST_GIST_TOKEN",
            )
        ],
        batch,
    )
    assert "Queued" not in stream.getvalue()

    def fake_run(args, **kwargs):
        if args[:2] == ["git", "clone"]:
            Path(args[-1]).mkdir()
        rc = 1 if args[-2:] == ["--cached", "--quiet"] else 0
        stdout = ""
        if "--numstat" in args:
            stdout = "1111\t1111\ta.yml\x00120\t0\tb.yml\x000\t45\told.yml\x00"
        elif "--name-status" in args:
            stdout = "M\x00a.yml\x00A\x00b.yml\x00D\x00old.yml\x00"
        elif "ls-files" in args:
            stdout = "a.yml\0"
        return subprocess.CompletedProcess(args, rc, stdout=stdout, stderr="")

    monkeypatch.setattr("subio_v2.workflow.uploader.subprocess.run", fake_run)
    batch.flush()
    output = stream.getvalue()
    assert "Uploads (1)" in output
    assert "my-gist" in output and "gist" in output and "5c0e1e82" in output
    assert "3 changes" in output
    assert "+1,231" in output and "-1,156" in output
    assert "├─ ~ a.yml" in output and "+1,111" in output and "-1,111" in output
    assert "├─ + b.yml" in output and "+120" in output
    assert "╰─ - old.yml" in output and "-45" in output
    assert "secret-token" not in output
