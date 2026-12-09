import subprocess
from pathlib import Path

import pytest

from subio_v2.core.errors import UploadError
from subio_v2.workflow.config import (
    ArtifactConfig,
    UploadConfig,
    UploaderConfig,
)
from subio_v2.workflow.uploader import GistBatchUploader, upload


@pytest.mark.parametrize("first,second", [("A.txt", "a.txt"), ("\u00e9.txt", "e\u0301.txt")])
def test_upload_queue_rejects_portable_filename_collisions(first, second):
    batch = GistBatchUploader(dry_run=True)
    uploader = UploaderConfig(name="gist", uploader_type="gist", id="abc123")
    target = UploadConfig(target="gist")
    batch.add("content", ArtifactConfig(name=first, artifact_type="surge"), target, uploader)
    with pytest.raises(UploadError, match="conflicts"):
        batch.add("content", ArtifactConfig(name=second, artifact_type="surge"), target, uploader)
    assert batch.pending_uploads() == [f"abc123:{first}"]


def test_upload_queues_to_gist_and_flush(monkeypatch):
    batch = GistBatchUploader(dry_run=True, clean_gist=True)
    artifact_conf = ArtifactConfig(
        name="out.txt",
        artifact_type="v2rayn",
        upload=(UploadConfig(target="gist1", file_name="file-{user}.txt"),),
    )
    uploader_configs = [
        UploaderConfig(
            name="gist1", uploader_type="gist", id="abc123", token="ENV_FAKE"
        )
    ]

    upload(
        "content",
        artifact_conf,
        uploader_configs,
        batch,
        username="alice",
    )

    assert batch.pending_uploads() == ["abc123:file-alice.txt"]
    monkeypatch.setattr(
        "subio_v2.workflow.uploader.subprocess.run",
        lambda *args, **kwargs: pytest.fail("dry-run must not execute git"),
    )
    batch.flush()
    assert batch.pending_uploads() == []


def test_real_upload_requires_environment_token(monkeypatch):
    monkeypatch.delenv("MISSING_GIST_TOKEN", raising=False)
    batch = GistBatchUploader()
    artifact_conf = ArtifactConfig(
        name="out.txt",
        artifact_type="v2rayn",
        upload=(UploadConfig(target="gist1"),),
    )
    uploader_configs = [
        UploaderConfig(
            name="gist1",
            uploader_type="gist",
            id="abc123",
            token="ENV_MISSING_GIST_TOKEN",
        )
    ]

    with pytest.raises(UploadError, match="MISSING_GIST_TOKEN"):
        upload("content", artifact_conf, uploader_configs, batch)


def test_upload_rejects_path_traversal_filename():
    batch = GistBatchUploader(dry_run=True)
    artifact_conf = ArtifactConfig(
        name="out.txt",
        artifact_type="v2rayn",
        upload=(UploadConfig(target="gist1", file_name="../secret.txt"),),
    )
    uploader_configs = [
        UploaderConfig(name="gist1", uploader_type="gist", id="abc123")
    ]

    with pytest.raises(UploadError, match="Invalid upload filename"):
        upload("content", artifact_conf, uploader_configs, batch)


def test_gist_token_is_not_put_in_git_argv(monkeypatch):
    token = "super-secret-token"
    monkeypatch.setenv("TEST_GIST_TOKEN", token)
    batch = GistBatchUploader()
    upload(
        "content",
        ArtifactConfig(
            name="out.txt",
            artifact_type="v2rayn",
            upload=(UploadConfig(target="gist1"),),
        ),
        [
            UploaderConfig(
                name="gist1",
                uploader_type="gist",
                id="abc123",
                token="ENV_TEST_GIST_TOKEN",
            )
        ],
        batch,
    )

    calls = []

    def fake_run(args, **kwargs):
        calls.append((args, kwargs.get("env", {})))
        if args[:2] == ["git", "clone"]:
            Path(args[-1]).mkdir()
        return_code = 1 if args[-2:] == ["--cached", "--quiet"] else 0
        stdout = ""
        if "--numstat" in args:
            stdout = "1\t0\tout.txt\0"
        elif "--name-status" in args:
            stdout = "A\0out.txt\0"
        elif "ls-files" in args:
            stdout = "out.txt\0"
        return subprocess.CompletedProcess(args, return_code, stdout=stdout, stderr="")

    monkeypatch.setattr("subio_v2.workflow.uploader.subprocess.run", fake_run)
    batch.flush()

    assert calls
    assert all(token not in repr(args) for args, _ in calls)
    assert calls[0][0][2] == "https://gist.github.com/abc123.git"
    assert all(env["SUBIO_GIST_TOKEN"] == token for _, env in calls)


@pytest.mark.parametrize("global_clean", [False, True])
def test_gist_effective_clean_policy_is_order_independent(global_clean):
    for order in ((False, True), (True, False)):
        batch = GistBatchUploader(dry_run=True, clean_gist=global_clean)
        base = UploaderConfig(name="g", uploader_type="gist", id="synthetic")
        batch.add(
            "a",
            ArtifactConfig(name="a", artifact_type="mihomo"),
            UploadConfig(target="g"),
            base.model_copy(update={"clean": order[0]}),
        )
        if global_clean:
            batch.add(
                "b",
                ArtifactConfig(name="b", artifact_type="mihomo"),
                UploadConfig(target="g"),
                base.model_copy(update={"clean": order[1]}),
            )
        else:
            with pytest.raises(UploadError, match="Conflicting clean"):
                batch.add(
                    "b",
                    ArtifactConfig(name="b", artifact_type="mihomo"),
                    UploadConfig(target="g"),
                    base.model_copy(update={"clean": order[1]}),
                )


@pytest.mark.parametrize("clean", [False, True])
def test_local_gist_upload_forces_literal_ignored_files(tmp_path, monkeypatch, clean):
    def git(*args, **kwargs):
        return subprocess.run(
            ["git", *args], check=True, text=True, capture_output=True, **kwargs
        )

    remote = tmp_path / "remote.git"
    seed = tmp_path / "seed"
    git("init", "--bare", str(remote))
    git("init", str(seed))
    git("-C", str(seed), "config", "user.email", "test@example.test")
    git("-C", str(seed), "config", "user.name", "Test")
    (seed / "old.txt").write_text("old")
    (seed / ".gitignore").write_text("*.yaml\n")
    git("-C", str(seed), "add", "old.txt", ".gitignore")
    git("-C", str(seed), "commit", "-m", "seed")
    git("-C", str(seed), "remote", "add", "origin", str(remote))
    git("-C", str(seed), "push", "origin", "HEAD")
    branch = git("-C", str(seed), "branch", "--show-current").stdout.strip()
    git("--git-dir", str(remote), "symbolic-ref", "HEAD", "refs/heads/" + branch)
    excludes = tmp_path / "excludes"
    excludes.write_text("*.yaml\n")
    original = GistBatchUploader._run_git

    def local_git(args, env, token, **kwargs):
        env = dict(
            env,
            GIT_CONFIG_COUNT="3",
            GIT_CONFIG_KEY_0="core.excludesFile",
            GIT_CONFIG_VALUE_0=str(excludes),
            GIT_CONFIG_KEY_1="user.email",
            GIT_CONFIG_VALUE_1="test@example.test",
            GIT_CONFIG_KEY_2="user.name",
            GIT_CONFIG_VALUE_2="Test",
        )
        if args[:2] == ["git", "clone"]:
            args = ["git", "clone", str(remote), args[-1]]
        assert not any("gist.github.com" in part for part in args)
        return original(args, env, token, **kwargs)

    monkeypatch.setattr(GistBatchUploader, "_run_git", staticmethod(local_git))
    files = {
        "subscription.yaml": "payload",
        "[abc].yaml": "literal",
        ":(glob)*.yaml": "magic",
    }
    GistBatchUploader()._upload_batch("synthetic", "synthetic", files, clean=clean)
    tracked = set(
        git(
            "--git-dir", str(remote), "ls-tree", "-r", "--name-only", "HEAD"
        ).stdout.splitlines()
    )
    assert set(files) <= tracked
    assert ("old.txt" in tracked) is not clean
