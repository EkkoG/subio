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
from subio_v2.infrastructure.files import (
    filename_aliases,
    validate_safe_filename,
)
from subio_v2.infrastructure.logging import (
    format_count,
    format_duration,
    logger,
)
from subio_v2.workflow.artifacts import ArtifactUploadRequest
from subio_v2.workflow.config import ArtifactConfig, UploadConfig, UploaderConfig

_GIST_ID_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def _redact(value: str, secret: str | None) -> str:
    if secret:
        return value.replace(secret, "***")
    return value


class GistBatchUploader:
    """Collect all files for a workflow run and upload each Gist once."""

    def __init__(self, dry_run: bool = False, clean_gist: bool = False):
        self._pending: dict[str, dict[str, Any]] = {}
        self.dry_run = dry_run
        self.clean_gist = clean_gist

    def begin(self) -> None:
        """Start a run with an empty queue."""
        self.reset()

    def reset(self) -> None:
        self._pending.clear()

    def abort(self) -> None:
        """Discard files queued by a failed run."""
        self.reset()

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
        token = uploader.token
        if token.startswith("ENV_"):
            env_var = token[4:]
            token = os.getenv(env_var, "")
            if not token and not self.dry_run:
                raise UploadError(
                    f"Environment variable {env_var} required by uploader "
                    f"'{uploader.name}' is not set"
                )
        elif not token and not self.dry_run:
            raise UploadError(
                f"Token required by uploader '{uploader.name}' is missing"
            )

        gist_id = uploader.id
        if not isinstance(gist_id, str) or not _GIST_ID_RE.fullmatch(gist_id):
            raise UploadError(f"Invalid Gist ID: {gist_id!r}")

        file_name = upload_item.file_name or artifact_config.name
        if username and isinstance(file_name, str):
            file_name = file_name.replace("{user}", username)
        if not isinstance(file_name, str) or not file_name:
            raise UploadError("Upload filename is missing")

        try:
            safe_filename = validate_safe_filename(file_name)
        except ValueError:
            raise UploadError(f"Invalid upload filename: {file_name}") from None
        if safe_filename.casefold() == ".git":
            raise UploadError("Upload filename conflicts with Git metadata")
        clean = self.clean_gist or uploader.clean
        if gist_id not in self._pending:
            self._pending[gist_id] = {"token": token, "files": {}, "clean": clean}

        pending = self._pending[gist_id]
        if pending["token"] != token:
            raise UploadError(f"Conflicting credentials configured for Gist {gist_id}")
        if pending["clean"] != clean:
            raise UploadError(f"Conflicting clean settings configured for Gist {gist_id}")
        existing = pending["files"].get(safe_filename)
        if existing is not None and existing != content:
            raise UploadError(
                f"Multiple artifacts would overwrite '{safe_filename}' in Gist {gist_id}"
            )
        if existing is None:
            self._validate_batch_filenames(gist_id, [*pending["files"], safe_filename])

        pending["files"][safe_filename] = content
        logger.debug(f"Queued upload {safe_filename} -> Gist {gist_id}")

    def flush(self) -> None:
        if not self._pending:
            return

        section_count = len(self._pending) if len(self._pending) > 1 else None
        if self.dry_run:
            logger.section("Upload (dry-run)", section_count)
            for gist_id, data in self._pending.items():
                file_names = list(data["files"])
                logger.item(
                    "·",
                    "info",
                    f"Gist {gist_id}",
                    [(f"{format_count(len(file_names), 'file')} would be uploaded", "dim")],
                )
                if logger.is_verbose:
                    for idx, file_name in enumerate(file_names):
                        branch = "╰─" if idx == len(file_names) - 1 else "├─"
                        logger.tree_line(branch, None, "dim", file_name, message_style="dim")
            self.reset()
            return

        logger.section("Upload", section_count)
        for gist_id, data in self._pending.items():
            self._upload_batch(
                gist_id, data["token"], data["files"], data.get("clean", False)
            )
        self.reset()

    @staticmethod
    def _git_env(askpass_path: str, token: str) -> dict[str, str]:
        env = os.environ.copy()
        env.update(
            {
                "GIT_ASKPASS": askpass_path,
                "GIT_TERMINAL_PROMPT": "0",
                "SUBIO_GIST_TOKEN": token,
            }
        )
        return env

    @staticmethod
    def _run_git(
        args: list[str], env: dict[str, str], token: str, *, check: bool = True
    ) -> subprocess.CompletedProcess[str]:
        try:
            return subprocess.run(
                args,
                check=check,
                capture_output=True,
                text=True,
                env=env,
                timeout=120,
            )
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
        seen_aliases = {aliases[".git"]: ".git"}
        for filename in file_names:
            alias = aliases[filename]
            existing_name = seen_aliases.get(alias)
            if existing_name == ".git":
                raise UploadError("Upload filename conflicts with Git metadata")
            if existing_name is not None:
                raise UploadError(
                    f"Upload filename '{filename}' conflicts with '{existing_name}' in Gist {gist_id}"
                )
            seen_aliases[alias] = filename

    def _upload_batch(
        self, gist_id: str, token: str, files: dict[str, str], clean: bool = False
    ) -> None:
        if not files:
            raise UploadError(f"Refusing to upload an empty file set to Gist {gist_id}")

        file_names = list(files)
        self._validate_batch_filenames(gist_id, file_names)
        started_at = time.monotonic()

        temp_base = tempfile.mkdtemp(prefix="subio-v2-gist-")
        repo_dir = os.path.join(temp_base, gist_id)
        askpass_path = os.path.join(temp_base, "askpass.sh")

        try:
            with open(askpass_path, "w", encoding="ascii") as askpass:
                askpass.write(
                    "#!/bin/sh\n"
                    'case "$1" in\n'
                    "  *Username*) printf '%s\\n' oauth2 ;;\n"
                    "  *) printf '%s\\n' \"$SUBIO_GIST_TOKEN\" ;;\n"
                    "esac\n"
                )
            os.chmod(askpass_path, 0o700)
            git_env = self._git_env(askpass_path, token)
            clone_url = f"https://gist.github.com/{gist_id}.git"

            with logger.status(
                f"Uploading {format_count(len(files), 'file')} to Gist {gist_id}..."
            ) as status:
                status.update(f"Cloning Gist {gist_id}...")
                self._run_git(["git", "clone", clone_url, repo_dir], git_env, token)

                if clean:
                    status.update(f"Cleaning existing files in Gist {gist_id}...")
                    for item in os.listdir(repo_dir):
                        if item == ".git":
                            continue
                        item_path = os.path.join(repo_dir, item)
                        if os.path.isfile(item_path) or os.path.islink(item_path):
                            os.remove(item_path)
                        elif os.path.isdir(item_path):
                            shutil.rmtree(item_path)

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
                    git_env,
                    token,
                    check=False,
                )
                if diff.returncode == 0:
                    elapsed = format_duration(time.monotonic() - started_at)
                    logger.item(
                        "·",
                        "dim",
                        f"Gist {gist_id}",
                        [
                            (f"{format_count(len(files), 'file')} · unchanged", "dim"),
                            (elapsed, "dim"),
                        ],
                    )
                    return
                if diff.returncode != 1:
                    detail = _redact((diff.stderr or diff.stdout).strip(), token)
                    raise UploadError(f"Unable to inspect Gist changes: {detail}")

                stat = self._run_git(
                    ["git", "-C", repo_dir, "diff", "--cached", "--stat"],
                    git_env,
                    token,
                )

                status.update(f"Pushing {format_count(len(files), 'file')} to Gist {gist_id}...")
                commit_msg = f"update {', '.join(file_names)}"
                self._run_git(
                    ["git", "-C", repo_dir, "commit", "-m", commit_msg],
                    git_env,
                    token,
                )
                self._run_git(["git", "-C", repo_dir, "push"], git_env, token)

            elapsed = format_duration(time.monotonic() - started_at)
            meta = [f"{format_count(len(files), 'file')} updated"]
            if clean:
                meta.append("cleaned")
            logger.item(
                "✓",
                "success",
                f"Gist {gist_id}",
                [(" · ".join(meta), "none"), (elapsed, "dim")],
            )
            stat_lines = [
                line[1:] if line.startswith(" ") else line
                for line in stat.stdout.splitlines()
                if line.strip()
            ]
            for idx, stat_line in enumerate(stat_lines):
                branch = "╰─" if idx == len(stat_lines) - 1 else "├─"
                logger.diff_stat_line(branch, stat_line)
        except Exception:
            logger.item(
                "✗",
                "error",
                f"Gist {gist_id}",
                [("upload failed", "error")],
                level="error",
            )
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
    for upload_item in artifact_config.upload:
        uploader_name = upload_item.target
        if not uploader_name:
            raise UploadError(
                f"Upload target is missing in artifact {artifact_config.name!r}"
            )

        uploader = next(
            (item for item in uploader_configs if item.name == uploader_name),
            None,
        )
        if not uploader:
            raise UploadError(f"Uploader {uploader_name!r} is not configured")
        if uploader.uploader_type != "gist":
            raise UploadError(f"Unsupported uploader type: {uploader.uploader_type!r}")

        batch_uploader.add(content, artifact_config, upload_item, uploader, username)


def queue_upload_requests(
    requests: Sequence[ArtifactUploadRequest],
    uploader_configs: Sequence[UploaderConfig],
    batch_uploader: GistBatchUploader,
) -> None:
    """Validate and queue uploads after all artifact drafts are complete."""
    for request in requests:
        upload(
            request.content,
            request.artifact_config,
            uploader_configs,
            batch_uploader,
            request.username,
        )
