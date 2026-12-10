"""Optional, prepare-only HTTP transport. Imported only by the serve command."""

from __future__ import annotations

import asyncio
import logging
import os
import re
import secrets
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from dataclasses import dataclass
from types import MappingProxyType
from urllib.parse import quote, unquote_to_bytes

import uvicorn
from starlette.applications import Starlette
from starlette.responses import JSONResponse, Response

from subio_v2.core.errors import ArtifactGenerationError, ConfigParseError, TemplateRenderError
from subio_v2.core.parameters import MissingParameterError
from subio_v2.core.results import IssueSeverity
from subio_v2.infrastructure.files import validate_safe_filename
from subio_v2.infrastructure.logging import (
    LOG_LEVELS,
    Logger,
    exception_location,
    iter_exception_chain,
    logger,
)
from subio_v2.infrastructure.remote import RemoteLoadError
from subio_v2.workflow.config import ConfigLoader
from subio_v2.workflow.parameters import (
    BAD_PERCENT_ESCAPE_BYTES_RE,
    MAX_RENDER_PARAMETERS,
    MAX_RENDER_REQUEST_BYTES,
    RENDER_TOKEN_PATTERN,
    ParameterError,
    ParameterLimitError,
    normalize_parameters,
)
from subio_v2.workflow.rendering import (
    PreparationFailure,
    PreparedArtifact,
    PreparedRound,
    prepare_resources,
    service_error_detail,
)


_HEADERS = {
    "Cache-Control": "no-store, private",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}
_ERRORS = {
    400: "invalid_request",
    401: "unauthorized",
    404: "not_found",
    405: "method_not_allowed",
    413: "request_too_large",
    422: "conversion_rejected",
    500: "internal_error",
    502: "upstream_error",
    503: "busy",
}
# Service diagnostics never enable source content or framework access logging.
_service_logger = Logger(timestamps=True)


class ServerConfigurationError(ValueError):
    pass


class ServerPreparationError(RuntimeError):
    pass


@dataclass(frozen=True)
class _Snapshot:
    artifact: PreparedArtifact
    acquired_at: float


def _validate_freshness(refresh_interval: int, max_snapshot_age: int) -> None:
    if any(type(value) is not int or value <= 0 for value in (refresh_interval, max_snapshot_age)):
        raise ServerConfigurationError("Refresh interval and maximum snapshot age must be positive integers")
    if max_snapshot_age < refresh_interval:
        raise ServerConfigurationError("Maximum snapshot age must be at least the refresh interval")


def _error(status: int, *, code: str | None = None) -> Response:
    return JSONResponse({"error": code if code is not None else _ERRORS[status]},
                        status_code=status, headers=_HEADERS)


def _decode(value: bytes, *, form: bool = False) -> str:
    if BAD_PERCENT_ESCAPE_BYTES_RE.search(value):
        raise ParameterError("Invalid request encoding")
    if form:
        value = value.replace(b"+", b" ")
    try:
        return unquote_to_bytes(value).decode("utf-8", errors="strict")
    except UnicodeError:
        raise ParameterError("Invalid request encoding") from None


def _request_parts(scope) -> tuple[str | None, list[tuple[str, str]]]:
    raw_path = scope.get("raw_path")
    if raw_path is None:
        raw_path = scope["path"].encode("utf-8")
    query = scope.get("query_string", b"")
    if len(raw_path) + len(query) > MAX_RENDER_REQUEST_BYTES:
        raise ParameterLimitError("Request exceeds size limit")
    fields = query.split(b"&") if query else []
    if len(fields) > MAX_RENDER_PARAMETERS + 1:
        raise ParameterLimitError("Request exceeds field limit")
    prefix = b"/subscription/"
    if raw_path.startswith(prefix):
        segment = _decode(raw_path[len(prefix) :])
        path: str | None = None if "/" in segment else "/subscription/" + segment
    else:
        _decode(raw_path)
        path = None
    pairs = []
    for field in fields:
        name, _, value = field.partition(b"=")
        pairs.append((_decode(name, form=True), _decode(value, form=True)))
    return path, pairs


def _failure_status(exc: Exception) -> int:
    for cause in iter_exception_chain(exc):
        if isinstance(cause, MissingParameterError):
            return 400
        if isinstance(cause, RemoteLoadError):
            return 502
    if not isinstance(exc, TemplateRenderError) and isinstance(exc, ArtifactGenerationError):
        if any(issue.severity == IssueSeverity.ERROR for issue in exc.issues):
            return 422
    return 500


class _RenderService:
    def __init__(self, config_path: str, refresh_interval: int, max_snapshot_age: int):
        token = os.environ.get("SUBIO_RENDER_TOKEN", "")
        if not RENDER_TOKEN_PATTERN.fullmatch(token):
            raise ServerConfigurationError("SUBIO_RENDER_TOKEN is missing or invalid")
        _validate_freshness(refresh_interval, max_snapshot_age)
        self._token = token.encode("ascii")
        self.config_path = config_path
        self.config = ConfigLoader.load(config_path)
        from subio_v2.adapters.catalog import get_emitter

        self.routes = {}
        for item in self.config.artifacts:
            if get_emitter(item.artifact_type) is None:
                raise ServerConfigurationError(
                    f"Artifact {item.name!r} has unsupported output type"
                )
            for file_name, _ in item.output_names():
                try:
                    validate_safe_filename(file_name, allow_control=True)
                except ValueError:
                    raise ServerConfigurationError("Subscription names must be filenames") from None
                route = "/subscription/" + file_name
                self.routes[route] = item
        self._slots = threading.BoundedSemaphore(4)
        self._executor = None
        self._refresh_executor = None
        self._snapshots: dict[str, _Snapshot] = {}
        self._failures = {}
        self._refresh_interval = refresh_interval
        self._max_snapshot_age = max_snapshot_age
        self._stop = None
        self._refresh_task = None
        self.startup_failure = None

    @asynccontextmanager
    async def lifespan(self, app):
        # _quiet is global: one service-lifetime context must outlive every worker.
        with logger.silenced():
            self._executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="subio-render")
            self._refresh_executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="subio-refresh")
            self._stop = asyncio.Event()
            try:
                await self._refresh()
                now = time.monotonic()
                if not any(now - snapshot.acquired_at < self._max_snapshot_age
                           for snapshot in self._snapshots.values()):
                    diagnostics = sorted({
                        f"{failure.phase}: {failure.detail or failure.category}"
                        for failure in self._failures.values()
                    })
                    self.startup_failure = (
                        "Render service resource preparation failed ("
                        + "; ".join(diagnostics[:3] or ["no outputs ready"])
                        + "); check configured sources and templates"
                    )
                    if self._snapshots:
                        self.startup_failure = (
                            "Render service snapshots expired during preparation; "
                            "check preparation time and maximum snapshot age"
                        )
                    raise ServerPreparationError(self.startup_failure)
                self._refresh_task = asyncio.create_task(self._refresh_loop())
                yield
            finally:
                _service_logger.info("Stopping render service; waiting for active work")
                self._stop.set()
                # Stop admission before waiting for the actual, uncancellable threads.
                render_executor = self._executor
                self._executor = None
                cleanup = asyncio.create_task(self._shutdown(render_executor))
                cancellation = None
                while True:
                    try:
                        await asyncio.shield(cleanup)
                        break
                    except asyncio.CancelledError as exc:
                        cancellation = exc
                        if cleanup.done():
                            break
                if cancellation is not None:
                    raise cancellation

    async def _shutdown(self, render_executor):
        try:
            if self._refresh_task is not None:
                await self._refresh_task
        finally:
            try:
                await asyncio.to_thread(self._refresh_executor.shutdown, wait=True)
            finally:
                try:
                    await asyncio.to_thread(render_executor.shutdown, wait=True)
                finally:
                    self._refresh_task = None
                    self._refresh_executor = None
                    self._snapshots.clear()
                    _service_logger.info("Render service stopped")

    def _prepare_attempt(self):
        acquired_at = time.monotonic()
        try:
            prepared = prepare_resources(self.config_path, self.config, _service_logger)
        except Exception as exc:
            detail = service_error_detail(exc)
            _service_logger.error(f"Resource preparation failed: {detail}")
            prepared = PreparedRound(
                MappingProxyType({}),
                MappingProxyType({
                    path.removeprefix("/subscription/"): PreparationFailure("resources", detail=detail)
                    for path in self.routes
                }),
            )
        return acquired_at, prepared

    async def _refresh(self):
        _service_logger.info("Preparing subscription resources...")
        acquired_at, prepared = await asyncio.shield(
            asyncio.get_running_loop().run_in_executor(
                self._refresh_executor, self._prepare_attempt
            )
        )
        # Publication and request capture run on the event loop without an await.
        self._snapshots.update({
            name: _Snapshot(artifact, acquired_at)
            for name, artifact in prepared.candidates.items()
        })
        self._failures = prepared.failures
        now = time.monotonic()
        ready = sum(
            now - snapshot.acquired_at < self._max_snapshot_age
            for snapshot in self._snapshots.values()
        )
        total = len(self.routes)
        message = (
            f"Resource preparation complete: updated {len(prepared.candidates)}/{total}, "
            f"ready {ready}/{total} ({now - acquired_at:.2f}s); "
            f"next refresh in {self._refresh_interval}s"
        )
        if prepared.failures or ready < total:
            phases = ", ".join(sorted({failure.phase for failure in prepared.failures.values()}))
            _service_logger.warning(
                message + f"; failed {len(prepared.failures)}/{total}"
                + (f" ({phases})" if phases else "")
            )
        else:
            _service_logger.info(message)

    async def _refresh_loop(self):
        while not self._stop.is_set():
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=self._refresh_interval)
            except TimeoutError:
                if not self._stop.is_set():
                    try:
                        await self._refresh()
                    except Exception as exc:
                        _service_logger.error(
                            f"Background refresh failed unexpectedly: {type(exc).__name__}"
                        )

    def _render(self, file_name, artifact, parameters, snapshot) -> Response:
        try:
            result = snapshot.artifact.render(file_name, parameters).artifact_result
            drafts = result.drafts
            if len(drafts) != 1:
                return _error(500)
            counts = Counter(
                issue.code for issue in result.issues if issue.severity == IssueSeverity.ERROR
            )
            if counts:
                summary = ", ".join(f"{code}={count}" for code, count in sorted(counts.items()))
                _service_logger.warning(
                    f"Render completed with conversion errors (200), artifact {artifact.name!r}: "
                    f"{summary}; allow_conversion_errors=true"
                )
            # Keep legacy filename readers usable; filename* preserves the exact UTF-8 name.
            fallback_name = re.sub(r"[^A-Za-z0-9._ -]", "_", file_name)
            disposition = (
                f'inline; filename="{fallback_name}"; '
                f"filename*=UTF-8''{quote(file_name, safe='')}"
            )
            headers = {**_HEADERS, "Content-Disposition": disposition}
            info = snapshot.artifact.subscription_user_info
            if info:
                headers["Subscription-Userinfo"] = "; ".join(
                    f"{key}={info[key]}"
                    for key in ("upload", "download", "total", "expire") if key in info
                )
            return Response(drafts[0].content, media_type="text/plain",
                            headers=headers)
        except Exception as exc:
            status = _failure_status(exc)
            context = f"artifact {artifact.name!r}"
            if artifact.template:
                context += f", template {artifact.template!r}"
            if status == 422:
                counts = Counter(
                    issue.code for issue in exc.issues if issue.severity == IssueSeverity.ERROR
                )
                summary = ", ".join(f"{code}={count}" for code, count in sorted(counts.items()))
                _service_logger.warning(f"Render rejected (422), {context}: {summary}")
            elif status == 400:
                _service_logger.warning(f"Render rejected (400), {context}: missing_parameter")
            else:
                _service_logger.error(
                    f"Render failed ({status}), {context}: {service_error_detail(exc)}"
                )
            return _error(status)
        finally:
            # A disconnected/cancelled awaiter cannot release a still-running render.
            self._slots.release()

    async def __call__(self, scope, receive, send):
        started = time.monotonic()
        status = "cancelled"
        _service_logger.debug("HTTP request started")
        try:
            try:
                response = await self._response(scope)
            except Exception as exc:
                _service_logger.error(f"HTTP request failed: {type(exc).__name__}")
                response = _error(500)
            status = response.status_code
            if scope["method"] == "HEAD":
                # Keep the GET representation's headers, including Content-Length.
                response.body = b""
            try:
                await response(scope, receive, send)
            except Exception as exc:
                _service_logger.warning(f"HTTP response delivery failed: {type(exc).__name__}")
                raise
        finally:
            _service_logger.info(
                f"HTTP request complete: status={status} ({time.monotonic() - started:.3f}s)"
            )

    async def _response(self, scope) -> Response:
        try:
            path, pairs = _request_parts(scope)
        except ParameterLimitError:
            return _error(413)
        except ParameterError:
            return _error(400)
        tokens = [value for name, value in pairs if name == "token"]
        if len(tokens) != 1 or not tokens[0]:
            return _error(401)
        try:
            authenticated = secrets.compare_digest(tokens[0].encode("ascii"), self._token)
        except UnicodeEncodeError:
            authenticated = False
        if not authenticated:
            return _error(401)
        artifact = self.routes.get(path) if path is not None else None
        if artifact is None:
            return _error(404)
        _service_logger.debug(f"Selected artifact {artifact.name!r}")
        if scope["method"] not in {"GET", "HEAD"}:
            return _error(405)
        try:
            parameters = normalize_parameters(
                artifact.params, ((name, value) for name, value in pairs if name != "token")
            )
        except ParameterLimitError:
            return _error(413)
        except ParameterError:
            return _error(400)
        if self._executor is None or (self._stop is not None and self._stop.is_set()):
            return _error(503, code="not_ready")
        file_name = path.removeprefix("/subscription/")
        snapshot = self._snapshots.get(file_name)
        if snapshot is None:
            _service_logger.warning(f"Request rejected (503), artifact {artifact.name!r}: not_ready")
            return _error(503, code="not_ready")
        if time.monotonic() - snapshot.acquired_at >= self._max_snapshot_age:
            _service_logger.warning(f"Request rejected (503), artifact {artifact.name!r}: snapshot_expired")
            return _error(503, code="snapshot_expired")
        if not self._slots.acquire(blocking=False):
            _service_logger.warning(f"Request rejected (503), artifact {artifact.name!r}: busy")
            return _error(503)
        try:
            future = asyncio.get_running_loop().run_in_executor(
                self._executor, self._render, file_name, artifact, parameters, snapshot
            )
        except BaseException:
            self._slots.release()
            raise
        return await asyncio.shield(future)


class _RenderHTTP:
    def __init__(self, app, *, service):
        self.app = app
        self.service = service

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            await self.service(scope, receive, send)
        else:
            await self.app(scope, receive, send)


class _RenderServer(uvicorn.Server):
    async def startup(self, sockets=None):
        await super().startup(sockets=sockets)
        if self.started:
            for listener in self.servers:
                for sock in listener.sockets:
                    host, port = sock.getsockname()[:2]
                    address = f"[{host}]" if ":" in host else host
                    _service_logger.success(
                        f"Ready to accept GET requests at http://{address}:{port}"
                    )


def create_app(
    config_path: str, *, refresh_interval: int = 300, max_snapshot_age: int = 900
) -> Starlette:
    with logger.silenced():
        service = _RenderService(config_path, refresh_interval, max_snapshot_age)
    app = Starlette(debug=False, lifespan=service.lifespan)
    # Run the raw boundary before routing, including unusual decoded path characters.
    app.add_middleware(_RenderHTTP, service=service)
    app.router.redirect_slashes = False
    app.state.render_service = service
    return app


def serve(
    config_path: str, *, host: str = "127.0.0.1", port: int = 8000,
    refresh_interval: int = 300, max_snapshot_age: int = 900, log_level: str = "info",
) -> int:
    if log_level not in LOG_LEVELS:
        logger.error("Render service log level is invalid")
        return 1
    framework_logs = [logging.getLogger(name) for name in ("uvicorn", "uvicorn.error", "uvicorn.access", "starlette")]
    previous = [item.disabled for item in framework_logs]
    app = None
    with logger.silenced(), _service_logger.at_level(log_level):
        try:
            for item in framework_logs:
                item.disabled = True
            _service_logger.info("Starting render service...")
            app = create_app(config_path, refresh_interval=refresh_interval,
                             max_snapshot_age=max_snapshot_age)
            service = app.state.render_service
            _service_logger.debug(
                f"Configuration loaded: providers={len(service.config.providers)}, "
                f"artifacts={len(service.config.artifacts)}, outputs={len(service.routes)}; "
                f"refresh_interval={refresh_interval}s, max_snapshot_age={max_snapshot_age}s"
            )
            config = uvicorn.Config(app, host=host, port=port, access_log=False,
                                    log_config=None, log_level="critical", server_header=False,
                                    proxy_headers=False)
            http_server = _RenderServer(config)
            try:
                http_server.run()
            except KeyboardInterrupt:
                pass
            if app.state.render_service.startup_failure:
                raise ServerPreparationError(app.state.render_service.startup_failure)
            if not http_server.started:
                raise SystemExit(1)
        except ServerConfigurationError as exc:
            failure = str(exc)
        except ServerPreparationError as exc:
            failure = str(exc)
        except ConfigParseError as exc:
            failure = "Render service configuration has invalid syntax"
            line, column = exception_location(exc)
            if line is not None:
                failure += f" at line {line}" + (f", column {column}" if column is not None else "")
            failure += f"; check configuration syntax: {exc}"
        except SystemExit as exc:
            if app is not None and app.state.render_service.startup_failure:
                failure = app.state.render_service.startup_failure
            elif exc.code is None or exc.code == 0:
                return 0
            else:
                failure = f"Render service startup failed on port {port}; check port availability and server environment"
        except Exception as exc:
            failure = "Render service configuration or startup failed: " + service_error_detail(exc)
        else:
            return 0
        finally:
            for item, disabled in zip(framework_logs, previous):
                item.disabled = disabled
        _service_logger.error(failure)
        return 1
