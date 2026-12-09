from pathlib import Path

import pytest
import yaml

from subio_v2.adapters.base import BaseEmitter
from subio_v2.core.errors import ArtifactGenerationError, ConfigError, UploadError
from subio_v2.core.results import WorkflowResult
from subio_v2.workflow.artifacts import (
    ArtifactDraft,
    ArtifactGenerationResult,
    ArtifactGenerationService,
)
from subio_v2.workflow.config import (
    ArtifactConfig,
    ProviderConfig,
    RuleSetConfig,
    RunConfig,
    UploadConfig,
    UploaderConfig,
)
from subio_v2.workflow.engine import WorkflowEngine
from subio_v2.workflow.filters import F
from subio_v2.workflow.providers import ProviderLoadResult


def write(tmp_path: Path, name: str, content: str):
    p = tmp_path / name
    p.write_text(content)
    return p


def test_load_config_formats(tmp_path, monkeypatch):
    # TOML
    toml_p = write(tmp_path, "cfg.toml", "a = 1")
    eng = WorkflowEngine(str(toml_p))
    assert eng.config.extra["a"] == 1
    assert isinstance(eng.config, RunConfig)
    assert eng.config.providers == ()
    # JSON
    json_p = write(tmp_path, "cfg.json", '{"a":2}')
    eng = WorkflowEngine(str(json_p))
    assert eng.config.extra["a"] == 2
    # JSON5
    json5_p = write(tmp_path, "cfg.json5", "// c\n{a: 3}")
    eng = WorkflowEngine(str(json5_p))
    assert eng.config.extra["a"] == 3
    # YAML
    yaml_p = write(tmp_path, "cfg.yaml", "a: 4")
    eng = WorkflowEngine(str(yaml_p))
    assert eng.config.extra["a"] == 4


def _write_config(tmp_path: Path) -> Path:
    config = tmp_path / "config.toml"
    config.write_text(
        """
log_level = "INFO"
unknown_future_key = "preserved"

[options]
proxy_test_url = "https://connectivity-check.example.test/generate_204"

[[provider]]
name = "source"
type = "mihomo"
file = "nodes.yaml"
[provider.filters]
include = "^source"
[provider.rename]
add_prefix = "via-"
replace = [{ old = "source", new = "edge" }]

[[artifact]]
name = "out.yaml"
type = "mihomo"
providers = ["source"]
options = { work = true }
upload = [{ to = "gist", file_name = "out-{user}.yaml" }]

[[uploader]]
name = "gist"
type = "gist"
id = "fixture-gist"

[[ruleset]]
name = "rules"
url = "https://connectivity-check.example.test/rules.list"
type = "stash"
behavior = "classical"
format = "text"
""".strip()
    )
    return config


def test_config_sections_are_typed_records_without_mapping_facades(tmp_path):
    config = WorkflowEngine(str(_write_config(tmp_path)), dry_run=True).config

    assert isinstance(config, RunConfig)
    assert isinstance(config.providers[0], ProviderConfig)
    assert isinstance(config.artifacts[0], ArtifactConfig)
    assert isinstance(config.uploaders[0], UploaderConfig)
    assert isinstance(config.rulesets[0], RuleSetConfig)
    assert config.extra["unknown_future_key"] == "preserved"
    assert config.providers[0].filters is not None
    assert config.providers[0].rename is not None
    assert config.providers[0].rename.replace[0].old == "source"
    assert config.artifacts[0].upload[0].target == "gist"


def test_config_rejects_missing_provider_reference(tmp_path):
    cfg = write(
        tmp_path,
        "config.toml",
        """
[[artifact]]
name = "out.yaml"
type = "clash-meta"
providers = ["missing"]
""".strip(),
    )

    with pytest.raises(ConfigError, match="missing provider"):
        WorkflowEngine(str(cfg), dry_run=True)


def test_mihomo_and_alias_workflows_preserve_same_dialect_extensions(
    tmp_path, monkeypatch
):
    write(
        tmp_path,
        "nodes.yml",
        """
proxies:
  - name: future-field
    type: vmess
    server: example.com
    port: 443
    uuid: 00000000-0000-0000-0000-000000000001
    cipher: auto
    future-mihomo-field: false
  - name: future-transport-field
    type: vmess
    server: example.com
    port: 443
    uuid: 00000000-0000-0000-0000-000000000002
    cipher: auto
    network: ws
    ws-opts:
      path: /ws
      future-option: false
  - name: future-protocol
    type: future-protocol
    server: example.com
    port: 443
    future-option: false
""".strip(),
    )
    cfg = write(
        tmp_path,
        "config.toml",
        """
[[provider]]
name = "alias-source"
type = "clash-meta"
file = "nodes.yml"

[[provider]]
name = "canonical-source"
type = "mihomo"
file = "nodes.yml"

[[artifact]]
name = "alias-to-canonical.yml"
type = "mihomo"
providers = ["alias-source"]

[[artifact]]
name = "canonical-to-alias.yml"
type = "clash-meta"
providers = ["canonical-source"]
""".strip(),
    )
    monkeypatch.chdir(tmp_path)

    result = WorkflowEngine(str(cfg), dry_run=True).run()

    alias_to_canonical = yaml.safe_load(
        (tmp_path / "dist" / "alias-to-canonical.yml").read_text()
    )
    canonical_to_alias = yaml.safe_load(
        (tmp_path / "dist" / "canonical-to-alias.yml").read_text()
    )
    assert alias_to_canonical == canonical_to_alias
    proxies = alias_to_canonical["proxies"]
    assert proxies[0]["future-mihomo-field"] is False
    assert proxies[1]["ws-opts"]["future-option"] is False
    assert proxies[2]["type"] == "future-protocol"
    assert proxies[2]["future-option"] is False
    assert result.issues == []


def test_duplicate_artifact_name_reports_both_entry_positions(tmp_path):
    cfg = write(
        tmp_path,
        "config.toml",
        """
[[artifact]]
name = "clash-for-{user}.yml"
type = "clash-meta"

[[artifact]]
name = "other.yml"
type = "clash-meta"

[[artifact]]
name = "clash-for-{user}.yml"
type = "stash"
""".strip(),
    )

    with pytest.raises(
        ConfigError,
        match=(
            r"Duplicate artifact name 'clash-for-\{user\}\.yml': "
            r"artifact entry #3 duplicates artifact entry #1"
        ),
    ):
        WorkflowEngine(str(cfg), dry_run=True)


def test_artifact_users_require_user_placeholder_in_name(tmp_path):
    cfg = write(
        tmp_path,
        "config.toml",
        """
[[artifact]]
name = "clash-config-normal.yml"
type = "clash-meta"
users = ["laomu", "qiyu"]
""".strip(),
    )

    with pytest.raises(
        ConfigError,
        match=(
            r"Artifact entry #1 'clash-config-normal\.yml' defines users, "
            r"so its name must contain '\{user\}'"
        ),
    ):
        WorkflowEngine(str(cfg), dry_run=True)


def test_duplicate_artifact_templates_allow_disjoint_users(tmp_path):
    cfg = write(
        tmp_path,
        "config.toml",
        """
[[artifact]]
name = "clash-for-{user}.yml"
type = "clash-meta"
users = ["alice"]

[[artifact]]
name = "clash-for-{user}.yml"
type = "stash"
users = ["bob"]
""".strip(),
    )

    WorkflowEngine(str(cfg), dry_run=True)


def test_duplicate_artifact_templates_report_overlapping_user(tmp_path):
    cfg = write(
        tmp_path,
        "config.toml",
        """
[[artifact]]
name = "clash-for-{user}.yml"
type = "clash-meta"
users = ["alice", "bob"]

[[artifact]]
name = "clash-for-{user}.yml"
type = "stash"
users = ["bob", "charlie"]
""".strip(),
    )

    with pytest.raises(
        ConfigError,
        match=(
            r"Duplicate artifact output name 'clash-for-bob\.yml': "
            r"artifact entry #2 \(user 'bob'\) duplicates "
            r"artifact entry #1 \(user 'bob'\)"
        ),
    ):
        WorkflowEngine(str(cfg), dry_run=True)


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ("options = []", "options must be an object"),
        ('[filters]\ninclude = ["hk"]', "include must be a string"),
        ('[filters]\ninclude = "["', "not a valid regex"),
        (
            '[[artifact]]\nname = "out"\ntype = "surge"\nproviders = "p"',
            "providers must be a list",
        ),
        (
            '[[artifact]]\nname = "out"\ntype = "surge"\nusers = "alice"',
            "users must be a list",
        ),
        (
            '[[artifact]]\nname = "out"\ntype = "surge"\n'
            'user = "alice"\nusers = ["bob"]',
            "cannot define both user and users",
        ),
        (
            '[[artifact]]\nname = "out"\ntype = "surge"\n'
            'upload = [{file_name = "out"}]',
            "upload target must be a non-empty string",
        ),
        (
            '[[artifact]]\nname = "out"\ntype = "surge"\n'
            'upload = [{to = "missing"}]',
            "references missing uploader",
        ),
    ],
)
def test_config_shape_errors_are_reported_as_config_errors(
    tmp_path, content, message
):
    cfg = write(tmp_path, "config.toml", content)

    with pytest.raises(ConfigError, match=message):
        WorkflowEngine(str(cfg), dry_run=True)


def test_upload_failure_aborts_the_run_queue(tmp_path, monkeypatch):
    cfg = write(tmp_path, "config.toml", "a = 1")
    engine = WorkflowEngine(str(cfg), dry_run=False)
    monkeypatch.setattr(
        "subio_v2.workflow.engine.ProviderLoaderService.load",
        lambda self, config, loader: ProviderLoadResult({}, {}),
    )

    def generate(self):
        engine.batch_uploader.add(
            "content",
            ArtifactConfig(name="out.txt", artifact_type="v2rayn"),
            UploadConfig(target="gist"),
            UploaderConfig(
                name="gist", uploader_type="gist", id="abc123", token="token"
            ),
        )
        return ArtifactGenerationResult(
            (ArtifactDraft("out.txt", "content"),), []
        )

    monkeypatch.setattr(
        "subio_v2.workflow.engine.ArtifactGenerationService.generate", generate
    )
    monkeypatch.setattr(engine, "_commit_artifacts", lambda drafts: None)

    def fail_flush():
        raise UploadError("injected upload failure")

    monkeypatch.setattr(engine.batch_uploader, "flush", fail_flush)

    with pytest.raises(UploadError, match="injected upload failure"):
        engine.run()

    assert engine.batch_uploader.pending_uploads() == []


def test_failed_engine_run_does_not_upload_stale_queue_on_retry(
    tmp_path, monkeypatch
):
    config = tmp_path / "config.toml"
    config.write_text("a = 1\n")
    engine = WorkflowEngine(str(config), dry_run=False)
    attempts = 0

    monkeypatch.setattr(
        "subio_v2.workflow.engine.ProviderLoaderService.load",
        lambda self, config, loader: ProviderLoadResult({}, {}),
    )
    monkeypatch.setattr(engine, "_commit_artifacts", lambda drafts: None)
    monkeypatch.setattr(engine.batch_uploader, "flush", lambda: None)

    def generate(self):
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            engine.batch_uploader.add(
                "old",
                ArtifactConfig(name="old.txt", artifact_type="v2rayn"),
                UploadConfig(target="gist", file_name="old.txt"),
                UploaderConfig(
                    name="gist", uploader_type="gist", id="abc123", token="token"
                ),
            )
            raise ArtifactGenerationError("first run failed")

        engine.batch_uploader.add(
            "new",
            ArtifactConfig(name="new.txt", artifact_type="v2rayn"),
            UploadConfig(target="gist", file_name="new.txt"),
            UploaderConfig(
                name="gist", uploader_type="gist", id="abc123", token="token"
            ),
        )
        return ArtifactGenerationResult((ArtifactDraft("new.txt", "new"),), [])

    monkeypatch.setattr(
        "subio_v2.workflow.engine.ArtifactGenerationService.generate", generate
    )

    with pytest.raises(ArtifactGenerationError):
        engine.run()
    result = engine.run()

    assert result.generated == ["new.txt"]
    assert result.uploaded == ["abc123:new.txt"]


def _write_conversion_workflow(
    tmp_path: Path,
    *,
    global_options: str = "",
    artifact_options: str = "",
    nodes: str,
) -> Path:
    write(tmp_path, "nodes.yaml", nodes.strip())
    return write(
        tmp_path,
        "config.toml",
        f"""
{global_options}

[[provider]]
name = "source-provider"
type = "clash-meta"
file = "nodes.yaml"

[[artifact]]
name = "out.txt"
type = "v2rayn"
providers = ["source-provider"]
{artifact_options}
""".strip(),
    )


def test_conversion_errors_abort_before_write_and_flush(tmp_path, monkeypatch):
    cfg = _write_conversion_workflow(
        tmp_path,
        nodes="""
proxies:
  - name: unsupported
    type: hysteria2
    server: example.com
    port: 443
    password: p
""",
    )
    monkeypatch.chdir(tmp_path)
    engine = WorkflowEngine(str(cfg), dry_run=True)
    flushed = []
    monkeypatch.setattr(engine.batch_uploader, "flush", lambda: flushed.append(True))

    with pytest.raises(ArtifactGenerationError) as exc_info:
        engine.run()

    assert exc_info.value.issues
    assert exc_info.value.issues[0].source == "source-provider"
    assert exc_info.value.issues[0].target == "v2rayn"
    assert not (tmp_path / "dist").exists()
    assert flushed == []


@pytest.mark.parametrize("allow_errors", [False, True])
def test_invalid_user_override_aborts_static_run_with_structured_issue(
    tmp_path, monkeypatch, allow_errors
):
    write(tmp_path, "nodes.yaml", yaml.safe_dump({"proxies": [
        {"name": "shared", "type": "socks5", "server": "example.test", "port": 1080},
        {"name": "per-user", "type": "socks5", "server": "example.test", "port": 1080,
         "users": {"fixed": {"port": 0}}},
    ]}))
    cfg = write(tmp_path, "config.yaml", yaml.safe_dump({
        "allow_conversion_errors": allow_errors,
        "provider": [{"name": "source", "type": "mihomo", "file": "nodes.yaml"}],
        "artifact": [{"name": "out.yaml", "type": "mihomo", "providers": ["source"],
                      "user": "fixed", "allow_conversion_errors": allow_errors}],
    }))
    monkeypatch.chdir(tmp_path)
    engine = WorkflowEngine(str(cfg))
    monkeypatch.setattr(
        ArtifactGenerationService, "_stage", lambda *args: pytest.fail("Staged partial output")
    )
    monkeypatch.setattr(
        engine.batch_uploader, "flush", lambda: pytest.fail("Flushed a failed artifact")
    )

    with pytest.raises(ArtifactGenerationError, match="Invalid user overrides") as error:
        engine.run()

    assert len(error.value.issues) == 1
    issue = error.value.issues[0]
    assert issue.severity == "error" and issue.code == "conversion.invalid-value"
    assert issue.artifact == "out.yaml" and issue.user == "fixed"
    assert issue.target == "mihomo" and issue.field == "users"
    assert issue.stage == "selection"
    assert not (tmp_path / "dist").exists()


def test_allow_conversion_errors_still_requires_allow_empty(tmp_path, monkeypatch):
    cfg = _write_conversion_workflow(
        tmp_path,
        artifact_options="allow_conversion_errors = true",
        nodes="""
proxies:
  - name: unsupported
    type: hysteria2
    server: example.com
    port: 443
    password: p
""",
    )
    monkeypatch.chdir(tmp_path)

    with pytest.raises(ArtifactGenerationError, match="No usable nodes"):
        WorkflowEngine(str(cfg), dry_run=True).run()


def test_workflow_returns_issues_when_conversion_errors_are_allowed(
    tmp_path, monkeypatch
):
    cfg = _write_conversion_workflow(
        tmp_path,
        artifact_options="allow_conversion_errors = true",
        nodes="""
proxies:
  - name: supported
    type: ss
    server: example.com
    port: 8388
    cipher: aes-256-gcm
    password: p
  - name: unsupported
    type: hysteria2
    server: example.com
    port: 443
    password: p
""",
    )
    monkeypatch.chdir(tmp_path)

    result = WorkflowEngine(str(cfg), dry_run=True).run()

    assert isinstance(result, WorkflowResult)
    assert result.generated == ["out.txt"]
    assert result.uploaded == []
    assert len(result.errors) == 1
    assert result.errors[0].source == "source-provider"
    assert result.errors[0].node == "unsupported"
    assert (tmp_path / "dist" / "out.txt").read_text()


def _write_ruleset_issue_workflow(tmp_path: Path, *, allow_errors: bool) -> Path:
    (tmp_path / "template").mkdir()
    (tmp_path / "template" / "out.j2").write_text(
        "proxies:\n{{ proxies | indent(2, true) }}\nrules:\n"
        "{{ remote_bad('Proxy') | indent(2, true) }}\n"
    )
    write(
        tmp_path,
        "nodes.yaml",
        """
proxies:
  - name: supported
    type: ss
    server: example.com
    port: 8388
    cipher: aes-256-gcm
    password: p
""".strip(),
    )
    allow_line = "allow_conversion_errors = true" if allow_errors else ""
    return write(
        tmp_path,
        "config.toml",
        f"""
[[provider]]
name = "source-provider"
type = "clash-meta"
file = "nodes.yaml"

[[artifact]]
name = "out.yaml"
type = "clash-meta"
providers = ["source-provider"]
template = "out.j2"
{allow_line}

[[ruleset]]
name = "bad"
url = "https://example.test/bad.list"
type = "surge"
""".strip(),
    )


def test_ruleset_errors_abort_before_artifact_staging(tmp_path, monkeypatch):
    cfg = _write_ruleset_issue_workflow(tmp_path, allow_errors=False)
    monkeypatch.chdir(tmp_path)
    logged_issues = []
    monkeypatch.setattr(
        BaseEmitter,
        "log_issues",
        staticmethod(lambda issues: logged_issues.extend(issues)),
    )
    monkeypatch.setattr(
        "subio_v2.rules.runtime.load_remote_resource",
        lambda *args, **kwargs: b"USER-AGENT,*Safari*\n",
    )
    engine = WorkflowEngine(str(cfg), dry_run=True)

    with pytest.raises(ArtifactGenerationError) as exc_info:
        engine.run()

    assert [issue.code for issue in exc_info.value.issues] == [
        "ruleset.unsupported-target-rule"
    ]
    assert exc_info.value.issues[0].artifact == "out.yaml"
    assert exc_info.value.issues[0].target == "mihomo"
    assert logged_issues == list(exc_info.value.issues)
    assert not (tmp_path / "dist").exists()


def test_allowed_ruleset_errors_are_returned_by_workflow(tmp_path, monkeypatch):
    cfg = _write_ruleset_issue_workflow(tmp_path, allow_errors=True)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        "subio_v2.rules.runtime.load_remote_resource",
        lambda *args, **kwargs: b"USER-AGENT,*Safari*\n",
    )

    result = WorkflowEngine(str(cfg), dry_run=True).run()

    assert result.generated == ["out.yaml"]
    assert [issue.code for issue in result.errors] == [
        "ruleset.unsupported-target-rule"
    ]
    assert result.errors[0].artifact == "out.yaml"
    assert (tmp_path / "dist" / "out.yaml").is_file()


def test_parse_errors_abort_before_artifact_write(tmp_path, monkeypatch):
    cfg = _write_conversion_workflow(
        tmp_path,
        nodes="""
proxies:
  - name: supported
    type: ss
    server: example.com
    port: 8388
    cipher: aes-256-gcm
    password: p
  - name: invalid-port
    type: ss
    server: example.com
    port: invalid
    cipher: aes-256-gcm
    password: p
""",
    )
    monkeypatch.chdir(tmp_path)

    with pytest.raises(ArtifactGenerationError) as exc_info:
        WorkflowEngine(str(cfg), dry_run=True).run()

    issue = exc_info.value.issues[0]
    assert issue.code == "parse.node"
    assert issue.source == "source-provider"
    assert issue.artifact == "out.txt"
    assert issue.node == "invalid-port"
    assert not (tmp_path / "dist").exists()


def test_allowed_parse_errors_are_returned_with_artifact_context(tmp_path, monkeypatch):
    cfg = _write_conversion_workflow(
        tmp_path,
        artifact_options="allow_conversion_errors = true",
        nodes="""
proxies:
  - name: supported
    type: ss
    server: example.com
    port: 8388
    cipher: aes-256-gcm
    password: p
  - name: invalid-port
    type: ss
    server: example.com
    port: invalid
    cipher: aes-256-gcm
    password: p
""",
    )
    monkeypatch.chdir(tmp_path)

    result = WorkflowEngine(str(cfg), dry_run=True).run()

    assert result.generated == ["out.txt"]
    assert len(result.errors) == 1
    assert result.errors[0].code == "parse.node"
    assert result.errors[0].artifact == "out.txt"


def _write_surge_workflow(
    tmp_path: Path,
    *,
    providers: list[tuple[str, str]],
    artifact_options: str = "",
) -> Path:
    provider_config = []
    provider_names = []
    for name, content in providers:
        filename = f"{name}.conf"
        write(tmp_path, filename, content.strip())
        provider_names.append(name)
        provider_config.append(
            f"""
[[provider]]
name = "{name}"
type = "surge"
file = "{filename}"
""".strip()
        )
    names = ", ".join(f'"{name}"' for name in provider_names)
    return write(
        tmp_path,
        "config.toml",
        "\n\n".join(provider_config)
        + f"""


[[artifact]]
name = "out.conf"
type = "surge"
providers = [{names}]
{artifact_options}
""",
    )


def test_surge_parse_errors_abort_before_artifact_write(tmp_path, monkeypatch):
    cfg = _write_surge_workflow(
        tmp_path,
        providers=[
            (
                "source",
                """
[Proxy]
good = ss, example.com, 8388, encrypt-method=aes-256-gcm, password=p
bad = vmess, example.com, invalid, username=u
""",
            )
        ],
    )
    monkeypatch.chdir(tmp_path)

    with pytest.raises(ArtifactGenerationError) as exc_info:
        WorkflowEngine(str(cfg), dry_run=True).run()

    issue = exc_info.value.issues[0]
    assert issue.code == "parse.line"
    assert issue.source == "source"
    assert issue.artifact == "out.conf"
    assert issue.node == "bad"
    assert not (tmp_path / "dist").exists()


def test_allowed_surge_parse_errors_are_returned(tmp_path, monkeypatch):
    cfg = _write_surge_workflow(
        tmp_path,
        providers=[
            (
                "source",
                """
[Proxy]
good = ss, example.com, 8388, encrypt-method=aes-256-gcm, password=p
bad = vmess, example.com, invalid, username=u
""",
            )
        ],
        artifact_options="allow_conversion_errors = true",
    )
    monkeypatch.chdir(tmp_path)

    result = WorkflowEngine(str(cfg), dry_run=True).run()

    assert result.generated == ["out.conf"]
    assert [issue.code for issue in result.errors] == ["parse.line"]
    assert "good = ss" in (tmp_path / "dist" / "out.conf").read_text()


def test_surge_workflow_preserves_referenced_keystore_attachment(tmp_path, monkeypatch):
    cfg = _write_surge_workflow(
        tmp_path,
        providers=[
            (
                "source",
                """
[Proxy]
ssh = ssh, example.com, 22, username=root, private-key=shared-key
[Keystore]
shared-key = type = openssh-private-key, base64 = S0VZ
""",
            )
        ],
    )
    monkeypatch.chdir(tmp_path)

    WorkflowEngine(str(cfg), dry_run=True).run()

    output = (tmp_path / "dist" / "out.conf").read_text()
    assert "private-key=shared-key" in output
    assert "[Keystore]" in output
    assert "shared-key = type = openssh-private-key, base64 = S0VZ" in output


def test_surge_workflow_rejects_conflicting_keystore_attachments(tmp_path, monkeypatch):
    cfg = _write_surge_workflow(
        tmp_path,
        providers=[
            (
                "first",
                """
[Proxy]
first = ssh, first.example.com, 22, username=root, private-key=shared-key
[Keystore]
shared-key = type = openssh-private-key, base64 = RklSU1Q=
""",
            ),
            (
                "second",
                """
[Proxy]
second = ssh, second.example.com, 22, username=root, private-key=shared-key
[Keystore]
shared-key = type = openssh-private-key, base64 = U0VDT05E
""",
            ),
        ],
    )
    monkeypatch.chdir(tmp_path)

    with pytest.raises(ArtifactGenerationError) as exc_info:
        WorkflowEngine(str(cfg), dry_run=True).run()

    assert [issue.code for issue in exc_info.value.issues] == [
        "conversion.attachment-conflict"
    ]
    assert "shared-key" in exc_info.value.issues[0].message
    assert "FIRST" not in exc_info.value.issues[0].message
    assert "SECOND" not in exc_info.value.issues[0].message
    assert not (tmp_path / "dist").exists()


def test_surge_attachment_backed_nodes_are_not_treated_as_empty(tmp_path, monkeypatch):
    write(
        tmp_path,
        "surge.tpl",
        "[Proxy]\n{{ proxies }}\n\n[Proxy Group]\n{{ proxies_names }}\n",
    )
    cfg = _write_surge_workflow(
        tmp_path,
        providers=[
            (
                "source",
                """
[Proxy]
Tailnet = tailscale, section-name=office
On = direct
[Tailscale office]
auth-key = tskey-auth-example
hostname = surge-client
""",
            )
        ],
        artifact_options='template = "surge.tpl"',
    )
    monkeypatch.chdir(tmp_path)

    WorkflowEngine(str(cfg), dry_run=True).run()

    output = (tmp_path / "dist" / "out.conf").read_text()
    assert "Tailnet = tailscale" in output
    assert "On = direct" in output
    assert "PROXY = select, Tailnet, On" in output


def test_surge_workflow_rejects_conflicting_named_sections(tmp_path, monkeypatch):
    cfg = _write_surge_workflow(
        tmp_path,
        providers=[
            (
                "first",
                """
[Proxy]
first = tailscale, section-name=shared
[Tailscale shared]
auth-key = first-key
""",
            ),
            (
                "second",
                """
[Proxy]
second = tailscale, section-name=shared
[Tailscale shared]
auth-key = second-key
""",
            ),
        ],
    )
    monkeypatch.chdir(tmp_path)

    with pytest.raises(ArtifactGenerationError) as exc_info:
        WorkflowEngine(str(cfg), dry_run=True).run()

    assert "conflicting Surge tailscale" in exc_info.value.issues[0].message
    assert not (tmp_path / "dist").exists()


@pytest.mark.parametrize(
    "section",
    ["selectors", "options", "filters", "remote", "provider", "artifact", "uploader", "ruleset"],
)
def test_null_root_collections_are_config_errors(section):
    with pytest.raises(ConfigError):
        RunConfig.from_mapping({section: None})


@pytest.mark.parametrize(
    "field",
    ["options", "params", "providers", "users", "upload", "on_duplicate_name"],
)
def test_invalid_artifact_collection_and_enum_types_are_config_errors(field):
    for value in (None, [] if field == "on_duplicate_name" else None):
        with pytest.raises(ConfigError):
            RunConfig.from_mapping(
                {"artifact": [{"name": "out", "type": "mihomo", field: value}]}
            )


@pytest.mark.parametrize(
    "key", ["name_regex", "all_of", "not", "protocols", "sort_by"]
)
def test_null_selector_collections_are_config_errors(key):
    with pytest.raises(ConfigError):
        RunConfig.from_mapping({"selectors": {"test": {key: None}}})


@pytest.mark.parametrize("code", ["hk", "tw", "sg", "jp", "kr", "us"])
def test_region_abbreviations_have_two_letter_boundaries(code):
    valid = [code.upper() + "-01", "01" + code.upper(), "节点" + code.upper()]
    assert (
        getattr(F, code)(["status", "BUS", "word" + code, code + "word", *valid])
        == valid
    )
