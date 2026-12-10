import hashlib
import json
import os
import tempfile
import unicodedata
from collections.abc import Iterable
from pathlib import Path
from typing import Any

import json5
import toml
import yaml

STRUCTURED_EXTENSIONS = (".toml", ".yaml", ".yml", ".json", ".json5")
_STRUCTURED_PARSERS = {
    ".toml": ("toml", toml.loads),
    ".yaml": ("yaml", yaml.safe_load),
    ".yml": ("yaml", yaml.safe_load),
    ".json": ("json", json.loads),
    ".json5": ("json5", json5.loads),
}
_AUTO_STRUCTURED_PARSERS = (
    ("toml", toml.loads, (toml.TomlDecodeError,)),
    ("json", json.loads, (json.JSONDecodeError,)),
    ("json5", json5.loads, (ValueError,)),
    ("yaml", yaml.safe_load, (yaml.YAMLError, ValueError)),
)


def decode_structured_document(
    content: str,
    *,
    ext: str | None = None,
    require_mapping: bool = False,
) -> tuple[Any, str]:
    """Decode TOML/JSON/JSON5/YAML by explicit extension or fallback order."""
    if ext is not None and (entry := _STRUCTURED_PARSERS.get(ext.lower())) is not None:
        fmt, parser = entry
        return parser(content), fmt
    for fmt, parser, errors in _AUTO_STRUCTURED_PARSERS:
        try:
            data = parser(content)
        except errors:
            continue
        if data is None or (require_mapping and not isinstance(data, dict)):
            continue
        return data, fmt
    raise ValueError("Unknown format (tried toml, json, json5, yaml)")


def sha256_file(path: str | Path) -> str:
    """Compute a chunked SHA-256 hex digest for a file."""
    hasher = hashlib.sha256()
    with Path(path).open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def set_private_permissions(fd: int, temporary_path: str) -> None:
    """Set permissions on a newly created temporary file."""
    if hasattr(os, "fchmod"):
        os.fchmod(fd, 0o600)
    else:
        os.chmod(temporary_path, 0o600)


def validate_safe_filename(name: object, *, allow_control: bool = False) -> str:
    """Validate that name is a single safe filename without path separators."""
    if not isinstance(name, str) or not name or name in {".", ".."}:
        raise ValueError("Expected a single filename")
    if "/" in name or "\\" in name:
        raise ValueError("Filename must not contain path separators")
    if not allow_control and any(ord(ch) < 32 or ord(ch) == 127 for ch in name):
        raise ValueError("Filename must not contain control characters")
    if os.path.basename(name) != name:
        raise ValueError("Expected a single filename")
    return name


def stage_private_temp_file(
    directory: Path,
    data: bytes,
    *,
    prefix: str = ".subio-write-",
    suffix: str = ".tmp",
) -> str:
    """Write bytes to a private, fsynced temporary file inside directory."""
    fd, temp_name = tempfile.mkstemp(prefix=prefix, suffix=suffix, dir=directory)
    try:
        with os.fdopen(fd, "wb") as output:
            set_private_permissions(output.fileno(), temp_name)
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
    except BaseException:
        try:
            os.unlink(temp_name)
        except FileNotFoundError:
            pass
        raise
    return temp_name


def atomic_write_bytes(
    target: str | Path,
    data: bytes,
    *,
    prefix: str = ".subio-write-",
    suffix: str = ".tmp",
) -> None:
    """Atomically write bytes with private permissions without following a target symlink."""
    raw = Path(target)
    target_path = raw.parent.resolve() / raw.name
    target_path.parent.mkdir(parents=True, exist_ok=True)
    temp_name = stage_private_temp_file(target_path.parent, data, prefix=prefix, suffix=suffix)
    try:
        os.replace(temp_name, target_path)
    finally:
        try:
            os.unlink(temp_name)
        except FileNotFoundError:
            pass


def filename_aliases(directory: Path | None, names: Iterable[str]) -> dict[str, str]:
    """Return portable filename keys without accessing the given directory."""
    return {
        name: unicodedata.normalize("NFC", validate_safe_filename(name)).casefold()
        for name in names
    }
