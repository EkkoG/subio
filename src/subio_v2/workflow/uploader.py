import os
import re
import shutil
import subprocess
import tempfile
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from subio_v2.core.errors import UploadError
from subio_v2.infrastructure.files import filename_aliases, validate_safe_filename
from subio_v2.infrastructure.logging import format_duration, logger
from subio_v2.workflow.artifacts import ArtifactUploadRequest
from subio_v2.workflow.config import (
    ArtifactConfig,
    UploadConfig,
    UploaderConfig,
    resolve_output_name,
)

_GIST_ID_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_ASKPASS_SCRIPT = (
    "#!/bin/sh\n"
    'case "$1" in\n'
    "  *Username*) printf '%s\\n' oauth2 ;;\n"
    '  *) printf \'%s\\n\' "$SUBIO_GIST_TOKEN" ;;\n'
    "esac\n"
)


def _redact(value: str, secret: str | None) -> str:
    return value.replace(secret, "***") if secret else value


def resolve_uploader_token(token: str) -> tuple[str, str | None]:
    """Resolve an uploader token, returning (resolved_value, env_var_name_or_none)."""
    if token.startswith("ENV_"):
        env_var = token[4:]
        return os.getenv(env_var, ""), env_var
    return token, None


class GistBatchUploader:
    """Collect all files for a workflow run and upload each Gist once."""

    def __init__(self, dry_run: bool = False, clean_gist: bool = False):
        self._pending: dict[str, dict[str, Any]] = {}
        self.dry_run = dry_run
        self.clean_gist = clean_gist

    def reset(self) -> None:
        self._pending.clear()

    def pending_uploads(self) -> list[str]:
        return [
            f"{gist_id}:{filename}"
            for gist_id, data in self._pending.items()
            for filename in data["files"]
        ]

    def add(
        self,
        content: str,
        artifact_config: ArtifactConfig,
        upload_item: UploadConfig,
        uploader: UploaderConfig,
        username: str | None = None,
    ) -> None:
        token, env_var = resolve_uploader_token(uploader.token)
        if not token and not self.dry_run:
            if env_var is not None:
                raise UploadError(f"Environment variable {env_var} required by uploader '{uploader.name}' is not set")
            raise UploadError(f"Token required by uploader '{uploader.name}' is missing")

        gist_id = uploader.id
        if not isinstance(gist_id, str) or not _GIST_ID_RE.fullmatch(gist_id):
            raise UploadError(f"Invalid Gist ID: {gist_id!r}")

        file_name = upload_item.file_name or artifact_config.name
        if isinstance(file_name, str):
            file_name = resolve_output_name(file_name, username)
        if not isinstance(file_name, str) or not file_name:
            raise UploadError("Upload filename is missing")

        try:
            safe_filename = validate_safe_filename(file_name)
        except ValueError:
            raise UploadError(f"Invalid upload filename: {file_name}") from None
        if safe_filename.casefold() == ".git":
            raise UploadError("Upload filename conflicts with Git metadata")

        clean = self.clean_gist or uploader.clean
        pending = self._pending.setdefault(
            gist_id,
            {"names": [uploader.name], "token": token, "files": {}, "clean": clean},
        )
        if uploader.name not in pending["names"]:
            pending["names"].append(uploader.name)
        if pending["token"] != token:
            raise UploadError(f"Conflicting credentials configured for Gist {gist_id}")
        if pending["clean"] != clean:
            raise UploadError(f"Conflicting clean settings configured for Gist {gist_id}")
        existing = pending["files"].get(safe_filename)
        if existing is not None and existing != content:
            raise UploadError(f"Multiple artifacts would overwrite '{safe_filename}' in Gist {gist_id}")
        if existing is None:
            self._validate_batch_filenames(gist_id, [*pending["files"], safe_filename])

        pending["files"][safe_filename] = content
        logger.debug(f"Queued upload {safe_filename} -> {uploader.name}")

    def flush(self) -> None:
        if not self._pending:
            return
        if self.dry_run:
            for gist_id, data in self._pending.items():
                label = ", ".join(data.get("names") or []) or gist_id[:8]
                logger.info(f"Upload {label} (gist, {len(data['files'])} files, dry run)")
            self.reset()
            return

        for gist_id, data in self._pending.items():
            label = ", ".join(data.get("names") or []) or gist_id[:8]
            self._upload_batch(gist_id, data["token"], data["files"], data.get("clean", False), label=label)
        self.reset()

    @staticmethod
    def _git_env(askpass_path: str, token: str) -> dict[str, str]:
        env = os.environ.copy()
        env.update({"GIT_ASKPASS": askpass_path, "GIT_TERMINAL_PROMPT": "0", "SUBIO_GIST_TOKEN": token})
        return env

    @staticmethod
    def _run_git(
        args: list[str], env: dict[str, str], token: str, *, check: bool = True
    ) -> subprocess.CompletedProcess[str]:
        try:
            return subprocess.run(args, check=check, capture_output=True, text=True, env=env, timeout=120)
        except subprocess.TimeoutExpired as exc:
            raise UploadError("Git command timed out") from exc
        except subprocess.CalledProcessError as exc:
            detail = _redact((exc.stderr or exc.stdout or str(exc)).strip(), token)
            raise UploadError(f"Git command failed: {detail}") from exc
        except OSError as exc:
            raise UploadError(f"Cannot start Git command ({type(exc).__name__})") from exc

    @staticmethod
    def _validate_batch_filenames(gist_id: str, file_names: list[str]) -> None:
        try:
            aliases = filename_aliases(None, [".git", *file_names])
        except ValueError as exc:
            raise UploadError(f"Invalid upload filename: {exc}") from exc
        seen = {aliases[".git"]: ".git"}
        for filename in file_names:
            alias = aliases[filename]
            existing = seen.get(alias)
            if existing == ".git":
                raise UploadError("Upload filename conflicts with Git metadata")
            if existing is not None:
                raise UploadError(f"Upload filename '{filename}' conflicts with '{existing}' in Gist {gist_id}")
            seen[alias] = filename

    def _upload_batch(
        self, gist_id: str, token: str, files: dict[str, str], clean: bool = False, *, label: str = ""
    ) -> None:
        if not files:
            raise UploadError(f"Refusing to upload an empty file set to Gist {gist_id}")

        file_names = list(files)
        self._validate_batch_filenames(gist_id, file_names)
        label = label or gist_id[:8]
        started_at = time.monotonic()

        temp_base = tempfile.mkdtemp(prefix="subio-v2-gist-")
        repo_dir = os.path.join(temp_base, gist_id)
        askpass_path = os.path.join(temp_base, "askpass.sh")

        try:
            Path(askpass_path).write_text(_ASKPASS_SCRIPT, encoding="ascii")
            os.chmod(askpass_path, 0o700)
            git_env = self._git_env(askpass_path, token)
            clone_url = f"https://gist.github.com/{gist_id}.git"

            self._run_git(["git", "clone", clone_url, repo_dir], git_env, token)

            if clean:
                for item in Path(repo_dir).iterdir():
                    if item.name == ".git":
                        continue
                    if item.is_dir() and not item.is_symlink():
                        shutil.rmtree(item)
                    else:
                        item.unlink()

            for filename, content in files.items():
                target = Path(repo_dir) / filename
                if target.is_symlink():
                    target.unlink()
                elif target.is_dir():
                    raise UploadError("Upload target is a directory")
                target.write_bytes(content.encode("utf-8"))

            if clean:
                self._run_git(["git", "-C", repo_dir, "add", "-u"], git_env, token)
            self._run_git(
                ["git", "--literal-pathspecs", "-C", repo_dir, "add", "-f", "--", *file_names],
                git_env, token,
            )
            tracked = self._run_git(
                ["git", "--literal-pathspecs", "-C", repo_dir, "ls-files", "-z", "--", *file_names],
                git_env, token,
            )
            if set(tracked.stdout.split("\0")) - {""} != set(file_names):
                raise UploadError("Requested upload files were not staged")
            diff = self._run_git(
                ["git", "-C", repo_dir, "diff", "--cached", "--quiet"],
                git_env, token, check=False,
            )
            elapsed = format_duration(time.monotonic() - started_at)
            if diff.returncode == 0:
                logger.info(f"Upload {label}: up to date ({elapsed})")
                return
            if diff.returncode != 1:
                detail = _redact((diff.stderr or diff.stdout).strip(), token)
                raise UploadError(f"Unable to inspect Gist changes: {detail}")

            self._run_git(
                ["git", "-C", repo_dir, "commit", "-m", f"update {', '.join(file_names)}"],
                git_env, token,
            )
            self._run_git(["git", "-C", repo_dir, "push"], git_env, token)
            logger.success(f"Uploaded {len(files)} file(s) to {label} ({elapsed})")
        except Exception:
            logger.error(f"Upload failed for {label}")
            raise
        finally:
            shutil.rmtree(temp_base, ignore_errors=True)


def upload(
    content: str,
    artifact_config: ArtifactConfig,
    uploader_configs: Sequence[UploaderConfig],
    batch_uploader: GistBatchUploader,
    username: str | None = None,
) -> None:
    """Validate upload references and queue an artifact in the run-local uploader."""
    uploaders_by_name = {item.name: item for item in uploader_configs}
    for upload_item in artifact_config.upload:
        if not upload_item.target:
            raise UploadError(f"Upload target is missing in artifact {artifact_config.name!r}")
        uploader = uploaders_by_name.get(upload_item.target)
        if not uploader:
            raise UploadError(f"Uploader {upload_item.target!r} is not configured")
        if uploader.uploader_type != "gist":
            raise UploadError(f"Unsupported uploader type: {uploader.uploader_type!r}")
        batch_uploader.add(content, artifact_config, upload_item, uploader, username)


def queue_upload_requests(
    requests: Sequence[ArtifactUploadRequest],
    uploader_configs: Sequence[UploaderConfig],
    batch_uploader: GistBatchUploader,
) -> None:
    """Validate and queue uploads after all artifact drafts are complete."""
    for req in requests:
        upload(req.content, req.artifact_config, uploader_configs, batch_uploader, req.username)
