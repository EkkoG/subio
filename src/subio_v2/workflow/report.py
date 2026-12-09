"""Privacy-safe workflow reports for check and inspect commands."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from subio_v2.core.errors import ArtifactGenerationError
from subio_v2.core.results import ConversionIssue, IssueSeverity
from subio_v2.infrastructure.logging import logger
from subio_v2.infrastructure.remote import RemoteMetadata
from subio_v2.workflow.artifacts import ArtifactGenerationResult
from subio_v2.workflow.providers import ProviderLoadResult
from subio_v2.workflow.publish import MANIFEST_NAME, find_orphan_filenames, read_manifest

_REDACT_KEYS = ("node", "source", "message", "suggestion")


def _issue_dict(issue: ConversionIssue) -> dict[str, Any]:
    data = {
        "severity": issue.severity.value,
        "code": issue.code,
        "stage": issue.stage,
        "node": issue.node,
        "protocol": issue.protocol,
        "source": issue.source,
        "target": issue.target,
        "field": issue.field,
        "artifact": issue.artifact,
        "user": issue.user,
        "message": issue.message,
        "suggestion": issue.suggestion,
    }
    for key in _REDACT_KEYS:
        if isinstance(data[key], str):
            data[key] = logger.redact(data[key])
    return data


def _issue_counts(issues: list[ConversionIssue]) -> dict[str, int]:
    return {
        "errors": sum(i.severity == IssueSeverity.ERROR for i in issues),
        "warnings": sum(i.severity == IssueSeverity.WARNING for i in issues),
        "infos": sum(i.severity == IssueSeverity.INFO for i in issues),
    }


def _dist_status(dist_dir: Path | None, filename: str, digest: str) -> str:
    if dist_dir is None:
        return "not-compared"
    target = dist_dir / filename
    try:
        if target.is_symlink():
            raise ArtifactGenerationError("Refusing to compare generated artifact through a symbolic link")
        if not target.is_file():
            return "new"
        hasher = hashlib.sha256()
        with target.open("rb") as source:
            for chunk in iter(lambda: source.read(1024 * 1024), b""):
                hasher.update(chunk)
    except ArtifactGenerationError:
        raise
    except OSError as exc:
        raise ArtifactGenerationError(f"Cannot compare generated artifact ({type(exc).__name__})") from exc
    return "unchanged" if hasher.hexdigest() == digest else "changed"


def _remote_dict(metadata: RemoteMetadata, *, include_usage: bool = False) -> dict[str, Any]:
    data: dict[str, Any] = {
        "state": metadata.state,
        "etag": bool(metadata.etag),
        "last_modified": bool(metadata.last_modified),
        "content_length": metadata.content_length,
    }
    if include_usage:
        data["subscription_user_info"] = dict(metadata.subscription_user_info or {})
    return data


def _stale_issue(kind: str, name: str) -> ConversionIssue:
    return ConversionIssue(
        severity=IssueSeverity.WARNING,
        node=None,
        protocol=None,
        source=name,
        target=None,
        field=None,
        message=f"Request failed; using stale {kind} cache",
        stage="remote",
        code="remote.stale-cache",
    )


def build_report(
    provider_result: ProviderLoadResult | None = None,
    artifact_result: ArtifactGenerationResult | None = None,
    *,
    dist_dir: Path | None = None,
    fatal_error: str | None = None,
    extra_issues: tuple[ConversionIssue, ...] = (),
    ruleset_metadata: Mapping[str, RemoteMetadata] | None = None,
) -> dict[str, Any]:
    provider_result = provider_result or ProviderLoadResult({}, {})
    artifact_result = artifact_result or ArtifactGenerationResult(())
    issues = list(dict.fromkeys([*extra_issues, *artifact_result.issues]))
    providers: list[dict[str, Any]] = []
    for name, nodes in provider_result.providers.items():
        p_issues = list(provider_result.issues.get(name, ()))
        summary = provider_result.summaries.get(name)
        entry: dict[str, Any] = {
            "name": name,
            "node_count": len(nodes),
            "parsed_nodes": summary.parsed_nodes if summary is not None else len(nodes),
            "content_sha256": summary.content_sha256 if summary is not None else None,
            "issue_counts": _issue_counts(p_issues),
            "issue_codes": sorted({i.code for i in p_issues}),
        }
        for issue in p_issues:
            if issue not in issues:
                issues.append(issue)
        if (metadata := provider_result.metadata.get(name)) is not None:
            entry["remote"] = _remote_dict(metadata, include_usage=True)
            if metadata.state == "stale":
                issues.append(_stale_issue("provider", name))
        providers.append(entry)

    rulesets: list[dict[str, Any]] = []
    for name, metadata in (ruleset_metadata or {}).items():
        rulesets.append({"name": name, **_remote_dict(metadata)})
        if metadata.state == "stale":
            issues.append(_stale_issue("ruleset", name))

    artifacts = [
        {
            "name": s.name,
            "type": s.artifact_type,
            "filename": s.filename,
            "user": s.user,
            "input_nodes": s.input_nodes,
            "supported_nodes": s.supported_nodes,
            "bytes": s.content_bytes,
            "sha256": s.content_sha256,
            "dist_status": _dist_status(dist_dir, s.filename, s.content_sha256),
            "issue_codes": list(s.issue_codes),
        }
        for s in artifact_result.summaries
    ]
    has_errors = bool(fatal_error) or any(i.severity == IssueSeverity.ERROR for i in issues)
    report: dict[str, Any] = {
        "version": 1,
        "status": "error" if has_errors else "ok",
        "summary": {
            "provider_count": len(providers),
            "artifact_count": len(artifacts),
            "issue_counts": _issue_counts(issues),
        },
        "providers": providers,
        "rulesets": rulesets,
        "artifacts": artifacts,
        "issues": [_issue_dict(issue) for issue in issues],
    }
    if dist_dir is not None:
        previous = read_manifest(dist_dir)
        if previous is not None:
            current = {a["filename"] for a in artifacts}
            try:
                report["orphan_files"] = list(find_orphan_filenames(dist_dir, previous, current))
            except (OSError, ValueError):
                report["orphan_files"] = sorted(set(previous.get("artifacts", {})) - current - {MANIFEST_NAME})
        else:
            report["orphan_files"] = []
    if fatal_error:
        report["error"] = logger.redact(fatal_error)
    return report


def render_report(report: dict[str, Any], output_format: str) -> str:
    if output_format == "json":
        return json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n"

    lines = [
        f"status: {report['status']}",
        "summary: " + json.dumps(report["summary"], ensure_ascii=False, sort_keys=True),
    ]
    if report.get("error"):
        lines.append(f"error: {report['error']}")
    for p in report["providers"]:
        remote = f", remote={p['remote']['state']}" if p.get("remote") is not None else ""
        lines.append(f"provider {p['name']}: {p['node_count']} nodes{remote}")
    for rs in report.get("rulesets", []):
        lines.append(f"ruleset {rs['name']}: remote={rs['state']}")
    for a in report["artifacts"]:
        lines.append(
            f"artifact {a['filename']}: {a['supported_nodes']}/{a['input_nodes']} nodes, "
            f"{a['dist_status']}, sha256:{a['sha256'][:12]}"
        )
    if report.get("orphan_files"):
        lines.append("orphan files: " + ", ".join(report["orphan_files"]))
    for issue in report["issues"]:
        location = issue.get("artifact") or issue.get("source") or issue.get("node")
        prefix = f"{location}: " if location else ""
        lines.append(f"{issue['severity']} {issue['code']}: {prefix}{issue['message']}")
    return "\n".join(lines) + "\n"
