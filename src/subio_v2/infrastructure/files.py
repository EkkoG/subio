import os
import tempfile
from collections.abc import Iterable
from pathlib import Path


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
    fd, temp_name = tempfile.mkstemp(prefix=prefix, suffix=suffix, dir=target_path.parent)
    try:
        with os.fdopen(fd, "wb") as output:
            set_private_permissions(output.fileno(), temp_name)
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temp_name, target_path)
    finally:
        try:
            os.unlink(temp_name)
        except FileNotFoundError:
            pass


def filename_aliases(directory: Path, names: Iterable[str]) -> dict[str, str]:
    """Resolve filename equivalence with exclusive creates on the target filesystem."""
    aliases = {}
    representatives = {}
    with tempfile.TemporaryDirectory(prefix=".subio-names-", dir=directory) as probe:
        for name in names:
            validate_safe_filename(name)
            path = Path(probe) / name
            if path.parent != Path(probe):
                raise ValueError("Expected a single filename")
            try:
                fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            except FileExistsError:
                pass
            else:
                os.close(fd)
            info = path.stat()
            identity = (info.st_dev, info.st_ino)
            aliases[name] = representatives.setdefault(identity, name)
    return aliases
