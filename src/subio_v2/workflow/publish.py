"""Local artifact publication and optional privacy-safe manifest management."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from subio_v2.core.errors import ArtifactGenerationError
from subio_v2.infrastructure.files import (
    atomic_write_bytes,
    filename_aliases,
    set_private_permissions,
    validate_safe_filename,
)
from subio_v2.workflow.artifacts import ArtifactDraft, ArtifactSummary
from subio_v2.workflow.providers import ProviderSummary

MANIFEST_NAME = ".subio-manifest.json"
MANIFEST_VERSION = 1


def _is_safe_manifest_filename(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        validate_safe_filename(value)
    except ValueError:
        return False
    return True


def read_manifest(dist_dir: Path) -> dict[str, Any] | None:
    path = dist_dir / MANIFEST_NAME
    if not path.is_file() or path.is_symlink():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict) or data.get("version") != MANIFEST_VERSION:
        return None
    artifacts = data.get("artifacts")
    if not isinstance(artifacts, dict):
        return None
    if any(not _is_safe_manifest_filename(name) for name in artifacts):
        return None
    return data


def _config_digest(config_path: str) -> str:
    hasher = hashlib.sha256()
    with open(config_path, "rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def build_manifest(
    config_path: str,
    summaries: tuple[ArtifactSummary, ...],
    provider_summaries: Mapping[str, ProviderSummary] | None = None,
) -> dict[str, Any]:
    return {
        "version": MANIFEST_VERSION,
        "generated_at": datetime.now(UTC).isoformat(),
        "config_sha256": _config_digest(config_path),
        "providers": {
            name: {
                "content_sha256": summary.content_sha256,
                "parsed_nodes": summary.parsed_nodes,
                "selected_nodes": summary.selected_nodes,
            }
            for name, summary in (provider_summaries or {}).items()
        },
        "artifacts": {
            summary.filename: {
                "name": summary.name,
                "type": summary.artifact_type,
                "user": summary.user,
                "bytes": summary.content_bytes,
                "sha256": summary.content_sha256,
                "input_nodes": summary.input_nodes,
                "supported_nodes": summary.supported_nodes,
                "issue_codes": list(summary.issue_codes),
                **(
                    {
                        "parameterized_providers": {
                            provider.name: {
                                "content_sha256": provider.content_sha256,
                                "parsed_nodes": provider.parsed_nodes,
                                "selected_nodes": provider.selected_nodes,
                            }
                            for provider in summary.parameterized_providers
                        },
                    }
                    if summary.parameterized_providers
                    else {}
                ),
            }
            for summary in summaries
        },
    }


def find_orphan_filenames(
    dist_dir: Path,
    previous: dict[str, Any] | None,
    current_filenames: set[str],
) -> tuple[str, ...]:
    if previous is None:
        return ()
    managed = set(previous.get("artifacts", {}))
    if not managed:
        return ()
    aliases = filename_aliases(
        dist_dir, [MANIFEST_NAME, *sorted(current_filenames), *sorted(managed)]
    )
    protected = {aliases[name] for name in current_filenames | {MANIFEST_NAME}}
    return tuple(sorted(name for name in managed if aliases[name] not in protected))


def managed_orphans(
    dist_dir: Path,
    previous: dict[str, Any] | None,
    current_filenames: set[str],
) -> tuple[str, ...]:
    orphaned = find_orphan_filenames(dist_dir, previous, current_filenames)
    for filename in orphaned:
        target = dist_dir / filename
        if (
            target.is_symlink()
            or target.is_dir()
            or target.resolve().parent != dist_dir.resolve()
        ):
            raise ArtifactGenerationError(
                f"Refusing to clean unsafe managed artifact path: {filename!r}"
            )
    return orphaned


def write_manifest(dist_dir: Path, manifest: dict[str, Any]) -> None:
    payload = (
        json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")
    atomic_write_bytes(dist_dir / MANIFEST_NAME, payload, prefix=".subio-manifest-")


def apply_manifest(
    config_path: str,
    summaries: tuple[ArtifactSummary, ...],
    provider_summaries: Mapping[str, ProviderSummary] | None = None,
    *,
    dist_dir: Path,
    clean: bool,
    orphaned: tuple[str, ...] | None = None,
) -> tuple[str, ...]:
    if orphaned is None:
        current = {summary.filename for summary in summaries}
        orphaned = (
            managed_orphans(dist_dir, read_manifest(dist_dir), current) if clean else ()
        )
    manifest = build_manifest(config_path, summaries, provider_summaries)
    write_manifest(dist_dir, manifest)
    for filename in orphaned:
        (dist_dir / filename).unlink(missing_ok=True)
    return orphaned


class ArtifactPublisher:
    def commit(self, drafts: Iterable[ArtifactDraft]) -> None:
        dist_dir = Path("dist").resolve()
        dist_dir.mkdir(parents=True, exist_ok=True)
        prepared: list[tuple[str, Path]] = []

        try:
            drafts = tuple(drafts)
            filenames = [draft.filename for draft in drafts]
            aliases = filename_aliases(dist_dir, [MANIFEST_NAME, *filenames])
            if len(set(aliases.values())) != len(filenames) + 1:
                raise ArtifactGenerationError(
                    "Artifact filenames conflict with another output or the reserved manifest name"
                )
            for draft in drafts:
                filename, content = draft.filename, draft.content
                target = dist_dir / filename
                if target.parent != dist_dir:
                    raise ArtifactGenerationError(
                        f"Artifact path escapes dist directory: {filename!r}"
                    )
                fd, temp_name = tempfile.mkstemp(
                    prefix=".subio-artifact-", suffix=".tmp", dir=dist_dir
                )
                prepared.append((temp_name, target))
                with os.fdopen(fd, "w", encoding="utf-8") as output:
                    set_private_permissions(output.fileno(), temp_name)
                    output.write(content)
                    output.flush()
                    os.fsync(output.fileno())

            for temp_name, target in prepared:
                os.replace(temp_name, target)
            prepared.clear()
        except ArtifactGenerationError:
            raise
        except Exception as exc:
            raise ArtifactGenerationError(
                f"Failed to write generated artifacts: {exc}"
            ) from exc
        finally:
            for temp_name, _ in prepared:
                try:
                    os.unlink(temp_name)
                except FileNotFoundError:
                    pass
