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
    compute_column_width,
    format_count,
    format_duration,
    logger,
    pad_display,
)
from subio_v2.workflow.artifacts import ArtifactUploadRequest
from subio_v2.workflow.config import ArtifactConfig, UploadConfig, UploaderConfig

_GIST_ID_RE = re.compile(r"^[A-Za-z0-9_-]+$")


_HEX_CHARS = frozenset("0123456789abcdefABCDEF")


def _short_gist_id(gist_id: str) -> str:
    if len(gist_id) > 12 and all(ch in _HEX_CHARS for ch in gist_id):
        return gist_id[:8]
    return gist_id


def _parse_git_diff_changes(
    numstat_output: str, name_status_output: str
) -> list[tuple[str, str, int | None, int | None]]:
    """Parse NUL-delimited git diff --numstat and --name-status output."""
    statuses: dict[str, str] = {}
    if name_status_output:
        tokens = name_status_output.split("\0")
        idx = 0
        while idx + 1 < len(tokens):
            code = tokens[idx]
            if not code:
                break
            path = tokens[idx + 1]
            statuses[path] = code[0]
            idx += 2

    changes: list[tuple[str, str, int | None, int | None]] = []
    if numstat_output:
        for entry in numstat_output.split("\0"):
            if not entry:
                continue
            parts = entry.split("\t", 2)
            if len(parts) != 3:
                continue
            raw_add, raw_del, path = parts
            if raw_add == "-" or raw_del == "-":
                added, deleted = None, None
            else:
                try:
                    added, deleted = int(raw_add), int(raw_del)
                except ValueError:
                    added, deleted = None, None
            status = statuses.get(
                path,
                "A"
                if added and not deleted
                else "D"
                if deleted and not added
                else "M",
            )
            changes.append((status, path, added, deleted))
    return changes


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
            self._pending[gist_id] = {
                "names": [uploader.name],
                "type": uploader.uploader_type,
                "token": token,
                "files": {},
                "clean": clean,
            }
        elif uploader.name not in self._pending[gist_id]["names"]:
            self._pending[gist_id]["names"].append(uploader.name)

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
        logger.debug(f"Queued upload {safe_filename} -> {uploader.name} ({_short_gist_id(gist_id)})")

    def flush(self) -> None:
        if not self._pending:
            return

        labels = {
            gist_id: ", ".join(data.get("names") or []) or _short_gist_id(gist_id)
            for gist_id, data in self._pending.items()
        }
        types = {
            gist_id: data.get("type", "gist")
            for gist_id, data in self._pending.items()
        }
        name_width = compute_column_width(labels.values(), min_width=14, max_width=32)
        type_width = compute_column_width(types.values(), min_width=6, max_width=12)

        logger.section("Uploads", len(self._pending))
        if self.dry_run:
            for gist_id, data in self._pending.items():
                file_names = list(data["files"])
                meta_parts = [_short_gist_id(gist_id), "dry run"]
                logger.item(
                    "·",
                    "info",
                    labels[gist_id],
                    [
                        (pad_display(types[gist_id], type_width), "badge"),
                        (
                            pad_display(
                                format_count(len(file_names), "file"), 11, align="right"
                            ),
                            "dim",
                        ),
                        (" · ".join(meta_parts), "dim"),
                    ],
                    label_width=name_width,
                )
                if logger.is_verbose:
                    for idx, file_name in enumerate(file_names):
                        branch = "╰─" if idx == len(file_names) - 1 else "├─"
                        logger.tree_line(branch, None, "dim", file_name, message_style="dim")
            self.reset()
            return

        for gist_id, data in self._pending.items():
            self._upload_batch(
                gist_id,
                data["token"],
                data["files"],
                data.get("clean", False),
                name=labels[gist_id],
                uploader_type=types[gist_id],
                name_width=name_width,
                type_width=type_width,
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
        self,
        gist_id: str,
        token: str,
        files: dict[str, str],
        clean: bool = False,
        *,
        name: str | None = None,
        uploader_type: str = "gist",
        name_width: int = 14,
        type_width: int = 6,
    ) -> None:
        if not files:
            raise UploadError(f"Refusing to upload an empty file set to Gist {gist_id}")

        file_names = list(files)
        self._validate_batch_filenames(gist_id, file_names)
        short_id = _short_gist_id(gist_id)
        label = name or short_id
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
                f"Uploading {format_count(len(files), 'file')} to {label}..."
            ) as status:
                status.update(f"Cloning {label}...")
                self._run_git(["git", "clone", clone_url, repo_dir], git_env, token)

                if clean:
                    status.update(f"Cleaning {label}...")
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
                        label,
                        [
                            (pad_display(uploader_type, type_width), "badge"),
                            (
                                pad_display(
                                    format_count(len(files), "file"), 11, align="right"
                                ),
                                "dim",
                            ),
                            (f"{short_id} · up to date · {elapsed}", "dim"),
                        ],
                        label_width=name_width,
                    )
                    return
                if diff.returncode != 1:
                    detail = _redact((diff.stderr or diff.stdout).strip(), token)
                    raise UploadError(f"Unable to inspect Gist changes: {detail}")

                numstat = self._run_git(
                    ["git", "-C", repo_dir, "diff", "--cached", "--numstat", "--no-renames", "-z"],
                    git_env,
                    token,
                )
                name_status = self._run_git(
                    ["git", "-C", repo_dir, "diff", "--cached", "--name-status", "--no-renames", "-z"],
                    git_env,
                    token,
                )
                changes = _parse_git_diff_changes(numstat.stdout, name_status.stdout)

                status.update(f"Pushing to {label}...")
                commit_msg = f"update {', '.join(file_names)}"
                self._run_git(
                    ["git", "-C", repo_dir, "commit", "-m", commit_msg],
                    git_env,
                    token,
                )
                self._run_git(["git", "-C", repo_dir, "push"], git_env, token)

            elapsed = format_duration(time.monotonic() - started_at)
            changed_count = len(changes)
            if 0 < changed_count < len(files):
                count_text = f"{changed_count}/{len(files)} files"
            elif changed_count > len(files):
                count_text = format_count(changed_count, "change")
            else:
                count_text = format_count(len(files), "file")

            meta_parts = [short_id]
            if clean:
                meta_parts.append("cleaned")
            meta_parts.append(elapsed)

            total_add = sum(added for _, _, added, _ in changes if added)
            total_del = sum(deleted for _, _, _, deleted in changes if deleted)
            columns: list[tuple[str, str]] = [
                (pad_display(uploader_type, type_width), "badge"),
                (pad_display(count_text, 11, align="right"), "none"),
                (" · ".join(meta_parts), "dim"),
            ]
            if total_add:
                columns.append((f"+{total_add:,}", "diff_add"))
            if total_del:
                columns.append((f"-{total_del:,}", "diff_del"))

            logger.item("✓", "success", label, columns, label_width=name_width)

            if changes:
                limit = len(changes) if logger.is_verbose else 8
                visible = changes[:limit]
                overflow = len(changes) - len(visible)
                file_width = compute_column_width(
                    (path for _, path, _, _ in visible), min_width=16, max_width=38
                )
                add_width = max(
                    (len(f"+{added:,}") for _, _, added, _ in visible if added),
                    default=0,
                )
                del_width = max(
                    (len(f"-{deleted:,}") for _, _, _, deleted in visible if deleted),
                    default=0,
                )
                for idx, (file_status, path, added, deleted) in enumerate(visible):
                    is_last = idx == len(visible) - 1 and overflow == 0
                    logger.diff_file_line(
                        "╰─" if is_last else "├─",
                        file_status,
                        path,
                        added,
                        deleted,
                        name_width=file_width,
                        add_width=add_width,
                        del_width=del_width,
                    )
                if overflow > 0:
                    logger.tree_line(
                        "╰─",
                        None,
                        "dim",
                        f"... and {format_count(overflow, 'more file')}",
                        message_style="dim",
                    )
        except Exception:
            logger.item(
                "✗",
                "error",
                label,
                [
                    (pad_display(uploader_type, type_width), "badge"),
                    ("push failed", "error"),
                    (short_id, "dim"),
                ],
                label_width=name_width,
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
