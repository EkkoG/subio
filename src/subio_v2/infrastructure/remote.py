"""Run-scoped HTTP loading with bounded, opt-in persistent caching."""

from __future__ import annotations

import base64
import hashlib
import json
import math
import os
import re
import sys
import time
import zlib
from collections.abc import Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

import requests
import zstandard
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from subio_v2.infrastructure.files import atomic_write_bytes
from subio_v2.infrastructure.logging import logger


_USAGE_FIELDS = {"upload", "download", "total", "expire"}
_MAX_USAGE = 2**63 - 1
_USAGE_NUMBER = re.compile(r"\+?(?=[0-9]|\.[0-9])([0-9]*)(?:\.([0-9]*))?(?:[eE]([+-]?[0-9]+))?")


class RemoteLoadError(RuntimeError):
    """Sanitized remote resource failure."""


class _BoundedRetry(Retry):
    """Retry policy with a hard cap on Retry-After sleep duration."""

    DEFAULT_MAX_RETRY_AFTER = 10.0

    def __init__(self, *args: Any, max_retry_after: float = DEFAULT_MAX_RETRY_AFTER, **kwargs: Any):
        super().__init__(*args, **kwargs)
        self.max_retry_after = max_retry_after

    def new(self, **kw: Any) -> "_BoundedRetry":
        kw.setdefault("max_retry_after", self.max_retry_after)
        return super().new(**kw)

    def get_retry_after(self, response: Any) -> float | None:
        retry_after = super().get_retry_after(response)
        if retry_after is None:
            return None
        return min(retry_after, self.max_retry_after)


class _BoundedRawReader:
    """Cap raw wire bytes read from a response stream before decompression."""

    def __init__(self, raw: Any, max_wire_bytes: int):
        self._raw = raw
        self._max_wire_bytes = max_wire_bytes
        self.bytes_read = 0

    def read(self, size: int = -1) -> bytes:
        remaining = self._max_wire_bytes - self.bytes_read + 1
        request_size = remaining if size < 0 else min(size, remaining)
        chunk = self._raw.read(request_size)
        self.bytes_read += len(chunk)
        if self.bytes_read > self._max_wire_bytes:
            raise RemoteLoadError("Remote compressed stream exceeds wire size limit")
        return chunk


@dataclass(frozen=True)
class RemoteMetadata:
    state: str = "network"
    etag: str | None = None
    last_modified: str | None = None
    content_length: int | None = None
    subscription_user_info: Mapping[str, int] | None = None


@dataclass(frozen=True)
class RemoteFetchResult:
    content: bytes
    metadata: RemoteMetadata


def default_cache_dir() -> Path:
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Caches" / "subio"
    if os.name == "nt":
        return Path(
            os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local")
        ) / "subio"
    return Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "subio"


def _header(headers: Mapping[str, Any], name: str) -> str | None:
    wanted = name.casefold()
    for key, value in headers.items():
        if str(key).casefold() == wanted:
            return str(value)
    return None


def _parse_subscription_user_info(value: str | None) -> dict[str, int] | None:
    if not value or len(value) > 1024:
        return None
    result: dict[str, int] = {}
    seen: set[str] = set()
    for item in value.replace(",", ";").split(";"):
        key, _, raw = item.partition("=")
        key = key.strip().casefold()
        if key not in _USAGE_FIELDS:
            continue
        if key in seen:
            result.pop(key, None)
            continue
        seen.add(key)
        raw = raw.strip()
        match = _USAGE_NUMBER.fullmatch(raw) if len(raw) <= 64 else None
        if not match:
            continue
        whole, fraction, exponent = match.groups(default="")
        digits = (whole + fraction).lstrip("0")
        if not digits:
            result[key] = 0
            continue
        significant = digits.rstrip("0")
        scale = int(exponent or "0") - len(fraction) + len(digits) - len(significant)
        if 0 <= scale <= 19 - len(significant):
            number = int(significant) * 10**scale
            if number <= _MAX_USAGE:
                result[key] = number
    return result or None


class RunRemoteLoader:
    def __init__(
        self,
        *,
        timeout: int = 10,
        max_bytes: int = 16 * 1024 * 1024,
        cache_enabled: bool = False,
        cache_ttl: int = 21600,
        stale_if_error: bool = False,
        cache_dir: Path | None = None,
    ) -> None:
        self.timeout = timeout
        self.max_bytes = max_bytes
        self.cache_enabled = cache_enabled
        self.cache_ttl = cache_ttl
        self.stale_if_error = stale_if_error
        self.cache_dir = cache_dir or default_cache_dir()
        self._cache: dict[tuple[str, tuple[tuple[str, str], ...]], RemoteFetchResult] = {}
        self.last_result: RemoteFetchResult | None = None
        self._session = requests.Session()
        adapter = HTTPAdapter(max_retries=_BoundedRetry(
            total=3,
            connect=3,
            read=3,
            status_forcelist=[429, 500, 502, 503, 504],
            backoff_factor=1,
            raise_on_status=False,
            max_retry_after=min(float(timeout), _BoundedRetry.DEFAULT_MAX_RETRY_AFTER),
        ))
        self._session.mount("http://", adapter)
        self._session.mount("https://", adapter)

    def fetch(self, url: str, *, headers: Mapping[str, str] | None = None) -> bytes:
        return self.fetch_result(url, headers=headers).content

    def fetch_result(
        self, url: str, *, headers: Mapping[str, str] | None = None
    ) -> RemoteFetchResult:
        request_headers = dict(headers or {})
        if not any(key.casefold() == "accept-encoding" for key in request_headers):
            request_headers["Accept-Encoding"] = "gzip, deflate, zstd"
        cache_key = (url, tuple(sorted(request_headers.items())))
        cached = self._cache.get(cache_key)
        if cached is not None:
            result = replace(cached, metadata=replace(cached.metadata, state="memory"))
            self.last_result = result
            return result

        disk = self._read_disk(cache_key) if self.cache_enabled else None
        now = time.time()
        if disk is not None and now - disk[1] < self.cache_ttl:
            result = replace(
                disk[0], metadata=replace(disk[0].metadata, state="cache")
            )
            self._cache[cache_key] = result
            self.last_result = result
            return result

        if disk is not None:
            if disk[0].metadata.etag:
                request_headers["If-None-Match"] = disk[0].metadata.etag
            if disk[0].metadata.last_modified:
                request_headers["If-Modified-Since"] = disk[0].metadata.last_modified

        response = None
        try:
            cookies = getattr(self._session, "cookies", None)
            if cookies is not None:
                cookies.clear()
            response = self._session.get(url, headers=request_headers, timeout=self.timeout, stream=True)
            status_code = getattr(response, "status_code", 200)
            if status_code == 304 and disk is not None:
                headers = getattr(response, "headers", {}) or {}
                previous = disk[0].metadata
                etag = _header(headers, "etag")
                modified = _header(headers, "last-modified")
                usage = _header(headers, "subscription-userinfo")
                result = replace(
                    disk[0], metadata=replace(
                        previous, state="not-modified",
                        etag=previous.etag if etag is None else etag,
                        last_modified=previous.last_modified if modified is None else modified,
                        subscription_user_info=(previous.subscription_user_info if usage is None
                                                else _parse_subscription_user_info(usage)),
                    )
                )
                self._cache[cache_key] = result
                self._persist(cache_key, result)
                self.last_result = result
                return result
            response.raise_for_status()
            content = self._read_response_content(response)
            response_headers = getattr(response, "headers", {}) or {}
            metadata = RemoteMetadata(
                state="network",
                etag=_header(response_headers, "etag"),
                last_modified=_header(response_headers, "last-modified"),
                content_length=len(content),
                subscription_user_info=_parse_subscription_user_info(
                    _header(response_headers, "subscription-userinfo")
                ),
            )
            result = RemoteFetchResult(content, metadata)
            self._cache[cache_key] = result
            if self.cache_enabled:
                self._persist(cache_key, result)
            self.last_result = result
            return result
        except Exception as exc:
            if disk is not None and self.stale_if_error:
                logger.warning(
                    "Using stale cached remote resource after the request failed"
                )
                result = replace(
                    disk[0], metadata=replace(disk[0].metadata, state="stale")
                )
                self._cache[cache_key] = result
                self.last_result = result
                return result
            if isinstance(exc, RemoteLoadError):
                raise
            raise RemoteLoadError(
                f"Failed to fetch remote resource: {type(exc).__name__}"
            ) from exc
        finally:
            if response is not None:
                response.close()

    def _persist(self, cache_key: tuple, result: RemoteFetchResult) -> None:
        try:
            self._write_disk(cache_key, result)
        except OSError:
            logger.warning("Could not persist remote resource cache")

    def close(self) -> None:
        session = self._session
        self._session = None
        close = getattr(session, "close", None)
        if callable(close):
            close()

    def _read_response_content(self, response: Any) -> bytes:
        raw = response.raw
        raw.decode_content = False
        encoding = (_header(response.headers, "Content-Encoding") or "identity").strip().lower()
        if encoding not in {"identity", "gzip", "deflate", "zstd"}:
            raise RemoteLoadError("Unsupported remote content encoding")
        chunks: list[bytes] = []
        total = 0

        def append(chunk: bytes) -> None:
            nonlocal total
            total += len(chunk)
            if total > self.max_bytes:
                raise RemoteLoadError("Remote response exceeds configured size limit")
            if chunk:
                chunks.append(chunk)

        def budget() -> int:
            return min(64 * 1024, self.max_bytes - total + 1)

        max_wire_bytes = max(self.max_bytes * 2, 1024 * 1024)
        bounded_raw = _BoundedRawReader(raw, max_wire_bytes)

        if encoding == "zstd":
            with zstandard.ZstdDecompressor(max_window_size=8 * 1024 * 1024).stream_reader(
                bounded_raw,
                read_size=min(64 * 1024, self.max_bytes + 1), read_across_frames=True,
                closefd=False,
            ) as reader:
                while chunk := reader.read(budget()):
                    append(chunk)
            if not bounded_raw.bytes_read:
                raise RemoteLoadError("Empty zstd remote response")
        elif encoding in {"gzip", "deflate"}:
            data = bounded_raw.read(64 * 1024)
            window = 16 + zlib.MAX_WBITS if encoding == "gzip" else zlib.MAX_WBITS
            decoder = zlib.decompressobj(window)
            try_raw = encoding == "deflate"
            while data:
                if decoder.eof:
                    if encoding != "gzip":
                        raise RemoteLoadError("Unexpected data after compressed response")
                    decoder = zlib.decompressobj(window)
                try:
                    decoded = decoder.decompress(data, budget())
                except zlib.error:
                    if not try_raw:
                        raise
                    decoder = zlib.decompressobj(-zlib.MAX_WBITS)
                    decoded = decoder.decompress(data, budget())
                try_raw = False
                append(decoded)
                data = decoder.unconsumed_tail or decoder.unused_data
                if not data:
                    data = bounded_raw.read(64 * 1024)
            if not decoder.eof:
                raise RemoteLoadError("Incomplete compressed remote response")
        else:
            while chunk := raw.read(budget()):
                append(chunk)
        return b"".join(chunks)

    def _cache_key(self, cache_key: tuple[str, tuple[tuple[str, str], ...]]) -> str:
        encoded = json.dumps(cache_key, ensure_ascii=True, separators=(",", ":"))
        return hashlib.sha256(encoded.encode("utf-8")).hexdigest()

    def _read_disk(
        self, cache_key: tuple[str, tuple[tuple[str, str], ...]]
    ) -> tuple[RemoteFetchResult, float] | None:
        target = self.cache_dir / f"{self._cache_key(cache_key)}.json"
        if target.is_symlink():
            return None
        record_limit = 4 * ((self.max_bytes + 2) // 3) + 64 * 1024
        try:
            with target.open("rb") as source:
                data = source.read(record_limit + 1)
            if len(data) > record_limit:
                return None
            record = json.loads(data)
            if not isinstance(record, dict):
                return None
            version = record.get("version")
            encoded = record.get("content")
            if type(version) is not int or version != 1 or not isinstance(encoded, str):
                return None
            content = base64.b64decode(encoded, validate=True)
            if len(content) > self.max_bytes:
                return None
            saved_at = record.get("saved_at")
            if type(saved_at) not in {int, float} or not math.isfinite(saved_at):
                return None
            etag, last_modified = record.get("etag"), record.get("last_modified")
            if any(value is not None and not isinstance(value, str) for value in (etag, last_modified)):
                return None
            usage = record.get("subscription_user_info", {})
            if not isinstance(usage, dict) or any(
                key not in _USAGE_FIELDS
                or type(value) is not int or not 0 <= value <= _MAX_USAGE
                for key, value in usage.items()
            ):
                return None
            metadata = RemoteMetadata(
                etag=etag, last_modified=last_modified,
                content_length=len(content), subscription_user_info=usage or None,
            )
            return RemoteFetchResult(content, metadata), float(saved_at)
        except (OSError, ValueError, OverflowError, RecursionError):
            return None

    def _write_disk(
        self, cache_key: tuple[str, tuple[tuple[str, str], ...]], result: RemoteFetchResult
    ) -> None:
        self.cache_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.cache_dir, 0o700)
        target = self.cache_dir / f"{self._cache_key(cache_key)}.json"
        record = {
            "version": 1,
            "content": base64.b64encode(result.content).decode("ascii"),
            "saved_at": time.time(),
            "etag": result.metadata.etag,
            "last_modified": result.metadata.last_modified,
            "content_length": len(result.content),
            "subscription_user_info": dict(result.metadata.subscription_user_info or {}),
        }
        payload = json.dumps(record, sort_keys=True).encode("utf-8")
        atomic_write_bytes(target, payload, prefix=".subio-cache-", suffix="")
