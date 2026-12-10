"""Run-scoped HTTP loading with bounded, opt-in persistent caching."""

from __future__ import annotations

import base64
from contextlib import closing
import hashlib
import json
import os
import sys
import time
from collections.abc import Mapping
from dataclasses import dataclass, replace
from decimal import Decimal, InvalidOperation
from pathlib import Path
from types import MappingProxyType
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StrictInt, StrictStr, ValidationError
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from subio_v2.infrastructure.files import atomic_write_bytes
from subio_v2.infrastructure.logging import logger

_USAGE_FIELDS = {"upload", "download", "total", "expire"}
_MAX_USAGE = 2**63 - 1
REMOTE_STATE_LABELS = MappingProxyType({
    "memory": "reused",
    "cache": "cached",
    "not-modified": "cached (304)",
    "stale": "stale cache",
})


class RemoteLoadError(RuntimeError):
    """Sanitized remote resource failure."""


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
        return Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local")) / "subio"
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
        key, sep, raw = item.partition("=")
        key = key.strip().casefold()
        if key not in _USAGE_FIELDS:
            continue
        if key in seen:
            result.pop(key, None)
            continue
        seen.add(key)
        raw = raw.strip()
        if not sep or not raw or "_" in raw or len(raw) > 64:
            continue
        try:
            num = Decimal(raw)
        except InvalidOperation:
            continue
        if num.is_finite() and 0 <= num <= _MAX_USAGE and num == int(num):
            result[key] = int(num)
    return result or None


class _DiskCacheRecord(BaseModel):
    model_config = ConfigDict(extra="ignore")

    version: Literal[1]
    content: StrictStr
    saved_at: Annotated[float, Field(allow_inf_nan=False)]
    etag: StrictStr | None = None
    last_modified: StrictStr | None = None
    subscription_user_info: dict[str, StrictInt] | None = None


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
        adapter = HTTPAdapter(
            max_retries=Retry(
                total=3,
                connect=3,
                read=3,
                status_forcelist=[429, 500, 502, 503, 504],
                backoff_factor=1,
                raise_on_status=False,
            )
        )
        self._session.mount("http://", adapter)
        self._session.mount("https://", adapter)

    def fetch(self, url: str, *, headers: Mapping[str, str] | None = None) -> bytes:
        return self.fetch_result(url, headers=headers).content

    def _finish(
        self, cache_key: tuple[str, tuple[tuple[str, str], ...]], result: RemoteFetchResult, *, persist: bool = False
    ) -> RemoteFetchResult:
        self._cache[cache_key] = result
        if persist and self.cache_enabled:
            self._persist(cache_key, result)
        self.last_result = result
        return result

    def fetch_result(
        self, url: str, *, headers: Mapping[str, str] | None = None
    ) -> RemoteFetchResult:
        request_headers = dict(headers or {})
        cache_key = (url, tuple(sorted(request_headers.items())))
        if (cached := self._cache.get(cache_key)) is not None:
            result = replace(cached, metadata=replace(cached.metadata, state="memory"))
            self.last_result = result
            return result

        disk = self._read_disk(cache_key) if self.cache_enabled else None
        if disk is not None and time.time() - disk[1] < self.cache_ttl:
            return self._finish(cache_key, replace(disk[0], metadata=replace(disk[0].metadata, state="cache")))

        if disk is not None:
            if disk[0].metadata.etag:
                request_headers["If-None-Match"] = disk[0].metadata.etag
            if disk[0].metadata.last_modified:
                request_headers["If-Modified-Since"] = disk[0].metadata.last_modified

        try:
            if (cookies := getattr(self._session, "cookies", None)) is not None:
                cookies.clear()
            with closing(self._session.get(url, headers=request_headers, timeout=self.timeout, stream=True)) as response:
                if getattr(response, "status_code", 200) == 304 and disk is not None:
                    resp_headers = getattr(response, "headers", {}) or {}
                    previous = disk[0].metadata
                    etag = _header(resp_headers, "etag")
                    modified = _header(resp_headers, "last-modified")
                    usage = _header(resp_headers, "subscription-userinfo")
                    result = replace(
                        disk[0],
                        metadata=replace(
                            previous,
                            state="not-modified",
                            etag=previous.etag if etag is None else etag,
                            last_modified=previous.last_modified if modified is None else modified,
                            subscription_user_info=(
                                previous.subscription_user_info
                                if usage is None
                                else _parse_subscription_user_info(usage)
                            ),
                        ),
                    )
                    return self._finish(cache_key, result, persist=True)
                response.raise_for_status()
                content = self._read_response_content(response)
                resp_headers = getattr(response, "headers", {}) or {}
                metadata = RemoteMetadata(
                    state="network",
                    etag=_header(resp_headers, "etag"),
                    last_modified=_header(resp_headers, "last-modified"),
                    content_length=len(content),
                    subscription_user_info=_parse_subscription_user_info(
                        _header(resp_headers, "subscription-userinfo")
                    ),
                )
                return self._finish(cache_key, RemoteFetchResult(content, metadata), persist=True)
        except Exception as exc:
            if disk is not None and self.stale_if_error:
                logger.warning("Request failed; falling back to stale cache")
                return self._finish(cache_key, replace(disk[0], metadata=replace(disk[0].metadata, state="stale")))
            if isinstance(exc, RemoteLoadError):
                raise
            raise RemoteLoadError(f"Failed to fetch remote resource: {type(exc).__name__}") from exc

    def _persist(self, cache_key: tuple, result: RemoteFetchResult) -> None:
        try:
            self._write_disk(cache_key, result)
        except OSError:
            logger.warning("Failed to write remote cache")

    def close(self) -> None:
        session, self._session = self._session, None
        if callable(close := getattr(session, "close", None)):
            close()

    def _read_response_content(self, response: Any) -> bytes:
        chunks: list[bytes] = []
        total = 0
        for chunk in response.iter_content(chunk_size=64 * 1024):
            if not chunk:
                continue
            total += len(chunk)
            if total > self.max_bytes:
                raise RemoteLoadError("Remote response exceeds configured size limit")
            chunks.append(chunk)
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
            record = _DiskCacheRecord.model_validate_json(data)
            content = base64.b64decode(record.content, validate=True)
            if len(content) > self.max_bytes:
                return None
            metadata = RemoteMetadata(
                etag=record.etag,
                last_modified=record.last_modified,
                content_length=len(content),
                subscription_user_info=record.subscription_user_info or None,
            )
            return RemoteFetchResult(content, metadata), record.saved_at
        except (OSError, ValidationError, ValueError, TypeError, OverflowError, RecursionError):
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
