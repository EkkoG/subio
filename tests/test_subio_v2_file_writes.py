import os
import stat
from contextlib import closing
from pathlib import Path

import pytest

from subio_v2.core.errors import ArtifactGenerationError
from subio_v2.infrastructure.files import atomic_write_bytes as _atomic_write_bytes
from subio_v2.infrastructure.files import filename_aliases
from subio_v2.infrastructure.remote import RunRemoteLoader
from subio_v2.workflow.artifacts import ArtifactDraft
from subio_v2.workflow.publish import (
    MANIFEST_NAME,
    ArtifactPublisher,
    apply_manifest,
    build_manifest,
    write_manifest,
)
from tests.test_subio_v2_manifest import summary
from tests.test_subio_v2_remote_cache import Response, Session


def test_filename_aliases_need_no_directory(tmp_path):
    missing = tmp_path / "missing"
    assert filename_aliases(missing, ["Stra\u00dfe", "STRASSE", "\u00e9", "e\u0301"]) == {
        "Stra\u00dfe": "strasse", "STRASSE": "strasse", "\u00e9": "\u00e9", "e\u0301": "\u00e9",
    }
    assert not missing.exists()
    with pytest.raises(ValueError, match="path separators"):
        filename_aliases(missing, ["../out.yaml"])


def test_missing_fchmod_preserves_all_write_owners(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delattr(os, "fchmod")
    _atomic_write_bytes("plaintext", b"synthetic")
    ArtifactPublisher().commit([ArtifactDraft("out.yaml", "synthetic")])
    write_manifest(tmp_path / "dist", {"version": 1, "artifacts": {}})
    monkeypatch.setattr("subio_v2.infrastructure.remote.requests.Session",
                        lambda: Session([Response()]))
    with closing(RunRemoteLoader(cache_enabled=True, cache_dir=tmp_path / "cache")) as loader:
        assert loader.fetch("https://example.test/data") == b"payload"
    assert (tmp_path / "plaintext").read_bytes() == b"synthetic"
    assert (tmp_path / "dist" / "out.yaml").read_text() == "synthetic"
    assert list((tmp_path / "cache").glob("*.json"))
    for path in [tmp_path / "plaintext", tmp_path / "dist" / "out.yaml",
                 tmp_path / "dist" / MANIFEST_NAME]:
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_optional_cache_permission_failure_keeps_download(tmp_path, monkeypatch):
    monkeypatch.setattr("subio_v2.infrastructure.remote.requests.Session",
                        lambda: Session([Response()]))
    def denied(*args, **kwargs):
        raise PermissionError("synthetic")
    monkeypatch.setattr(os, "fchmod", denied)
    with closing(RunRemoteLoader(cache_enabled=True, cache_dir=tmp_path)) as loader:
        assert loader.fetch("https://example.test/data") == b"payload"
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("owner", ["atomic", "publisher", "manifest", "cache"])
def test_interrupt_removes_unpublished_temporary_plaintext(tmp_path, monkeypatch, owner):
    monkeypatch.chdir(tmp_path)
    def interrupt(*args, **kwargs):
        raise KeyboardInterrupt
    monkeypatch.setattr(os, "replace", interrupt)
    with pytest.raises(KeyboardInterrupt):
        if owner == "atomic":
            _atomic_write_bytes("output", b"PLAINTEXT_CANARY")
        elif owner == "publisher":
            ArtifactPublisher().commit([ArtifactDraft("output", "PLAINTEXT_CANARY")])
        elif owner == "manifest":
            write_manifest(tmp_path / "dist", {"canary": "PLAINTEXT_CANARY"})
        else:
            monkeypatch.setattr("subio_v2.infrastructure.remote.requests.Session",
                                lambda: Session([Response(content=b"PLAINTEXT_CANARY")]))
            with closing(RunRemoteLoader(cache_enabled=True, cache_dir=tmp_path / "cache")) as loader:
                loader.fetch("https://example.test/data")
    assert not [path for path in tmp_path.rglob("*") if path.is_file()]


def test_legal_long_names_publish_and_clean_without_long_temp_prefix(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    filename = "x" * 245 + ".yaml"
    _atomic_write_bytes(filename, b"atomic")
    ArtifactPublisher().commit([ArtifactDraft(filename, "artifact")])
    assert (tmp_path / filename).read_bytes() == b"atomic"
    assert (tmp_path / "dist" / filename).read_text() == "artifact"
    config = tmp_path / "config.toml"
    config.write_text("options = {}")
    write_manifest(tmp_path / "dist", build_manifest(str(config), (summary(filename),)))
    apply_manifest(str(config), (), dist_dir=tmp_path / "dist", clean=True)
    assert not (tmp_path / "dist" / filename).exists()
    assert {path.name for path in (tmp_path / "dist").iterdir()} == {MANIFEST_NAME}


@pytest.mark.parametrize("failure", ["write", "flush", "fsync"])
def test_failed_preparation_cleans_current_and_previous_temporary_files(
    tmp_path, monkeypatch, failure
):
    monkeypatch.chdir(tmp_path)
    dist = Path("dist")
    dist.mkdir()
    (dist / "first.yaml").write_text("old-first")
    (dist / "second.yaml").write_text("old-second")
    import subio_v2.workflow.publish as publication

    original_fdopen = publication.os.fdopen
    original_fsync = publication.os.fsync
    opened = 0
    synced = 0

    class FailingOutput:
        def __init__(self, output):
            self.output = output

        def __enter__(self):
            return self

        def __exit__(self, *args):
            self.output.close()

        def write(self, content):
            self.output.write(content)
            if failure == "write":
                raise OSError("injected write failure")

        def flush(self):
            self.output.flush()
            if failure == "flush":
                raise OSError("injected flush failure")

        def fileno(self):
            return self.output.fileno()

    def fdopen(*args, **kwargs):
        nonlocal opened
        opened += 1
        output = original_fdopen(*args, **kwargs)
        return FailingOutput(output) if opened == 2 else output

    def fsync(fd):
        nonlocal synced
        synced += 1
        if failure == "fsync" and synced == 2:
            raise OSError("injected fsync failure")
        return original_fsync(fd)

    monkeypatch.setattr(publication.os, "fdopen", fdopen)
    monkeypatch.setattr(publication.os, "fsync", fsync)
    with pytest.raises(ArtifactGenerationError, match="injected"):
        ArtifactPublisher().commit(
            (
                ArtifactDraft("first.yaml", "new-first"),
                ArtifactDraft("second.yaml", "synthetic-credential"),
            )
        )

    assert {path.name for path in dist.iterdir()} == {"first.yaml", "second.yaml"}
    assert (dist / "first.yaml").read_text() == "old-first"
    assert (dist / "second.yaml").read_text() == "old-second"


def test_commit_artifacts_is_atomic_per_file_not_for_the_whole_batch(
    tmp_path, monkeypatch
):
    monkeypatch.chdir(tmp_path)
    dist = tmp_path / "dist"
    dist.mkdir()
    (dist / "first.txt").write_text("old-first")
    (dist / "second.txt").write_text("old-second")
    drafts = (
        ArtifactDraft("first.txt", "new-first"),
        ArtifactDraft("second.txt", "new-second"),
    )
    real_replace = os.replace
    replacements = 0

    def fail_second_replace(source, target):
        nonlocal replacements
        replacements += 1
        if replacements == 2:
            raise OSError("injected replace failure")
        real_replace(source, target)

    monkeypatch.setattr(os, "replace", fail_second_replace)

    with pytest.raises(ArtifactGenerationError, match="injected replace failure"):
        ArtifactPublisher().commit(drafts)

    assert (dist / "first.txt").read_text() == "new-first"
    assert (dist / "second.txt").read_text() == "old-second"
    assert not list(dist.glob(".*.tmp"))
