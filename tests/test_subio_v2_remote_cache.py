import gzip
import json
import os
import stat
import struct
import threading
import zlib
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import BytesIO
from pathlib import Path

import pytest
import requests
import urllib3.connection
import urllib3.response
import zstandard
from urllib3.exceptions import NewConnectionError

from subio_v2.core.errors import ConfigError, ProviderLoadError
from subio_v2.infrastructure.remote import (
    RemoteFetchResult,
    RemoteLoadError,
    RemoteMetadata,
    RunRemoteLoader,
)
from subio_v2.rules.runtime import load_remote_resource
from subio_v2.workflow.config import ConfigLoader, ProviderConfig, RunConfig
from subio_v2.workflow.engine import WorkflowEngine
from subio_v2.workflow.providers import ProviderLoaderService, ProviderLoadResult
from subio_v2.workflow.report import build_report, render_report


class Response:
    def __init__(self, status_code=200, content=b"payload", headers=None):
        self.status_code = status_code
        self.content = content
        self.raw = BytesIO(content)
        self.closed = False
        self.headers = headers or {}

    def raise_for_status(self):
        return None

    def close(self):
        self.closed = True
        self.raw.close()


class Session:
    def __init__(self, responses):
        self.responses = iter(responses)
        self.calls = []
        self.kwargs = []
        self.closed = False

    def mount(self, *args, **kwargs):
        return None

    def get(self, url, headers=None, timeout=None, **kwargs):
        self.calls.append((url, headers, timeout))
        self.kwargs.append(kwargs)
        result = next(self.responses)
        if isinstance(result, BaseException):
            raise result
        return result

    def close(self):
        self.closed = True


def _write(tmp_path: Path, name: str, content: str) -> Path:
    path = tmp_path / name
    path.write_text(content)
    return path


@pytest.fixture
def http_source():
    routes, seen = {}, []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append((self.path, self.headers))
            status, headers, body = routes[self.path]
            if callable(status):
                status = status()
            self.send_response(status)
            for key, value in headers.items():
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def log_message(self, *_):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    worker = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    worker.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", routes, seen
    finally:
        server.shutdown()
        server.server_close()
        worker.join()


def test_remote_loader_reuses_session_and_parses_metadata(monkeypatch):
    session = Session(
        [
            Response(
                headers={
                    "ETag": "etag-1",
                    "Last-Modified": "yesterday",
                    "Subscription-UserInfo": "upload=1; download=2; total=3; expire=4",
                }
            )
        ]
    )
    monkeypatch.setattr("subio_v2.infrastructure.remote.requests.Session", lambda: session)

    loader = RunRemoteLoader(timeout=7)
    result = loader.fetch_result("https://example.test/sub")

    assert result.content == b"payload"
    assert result.metadata.state == "network"
    assert result.metadata.etag == "etag-1"
    assert result.metadata.subscription_user_info == {
        "upload": 1,
        "download": 2,
        "total": 3,
        "expire": 4,
    }
    assert len(session.calls) == 1
    assert session.calls[0][2] == 7
    loader.close()
    assert session.closed


def test_direct_ruleset_loader_closes_owned_session(monkeypatch):
    session = Session([Response()])
    monkeypatch.setattr("subio_v2.infrastructure.remote.requests.Session", lambda: session)

    assert load_remote_resource("https://example.test/rules") == b"payload"
    assert session.closed


def test_remote_loader_enforces_response_limit(monkeypatch):
    session = Session([Response(content=b"12345")])
    monkeypatch.setattr("subio_v2.infrastructure.remote.requests.Session", lambda: session)

    with pytest.raises(RemoteLoadError, match="size limit"):
        RunRemoteLoader(max_bytes=4).fetch("https://example.test/large")


def test_remote_loader_disk_cache_uses_conditional_request(tmp_path, monkeypatch):
    sessions = [
        Session([Response(headers={"ETag": "etag-1"})]),
        Session([Response(status_code=304)]),
    ]
    monkeypatch.setattr(
        "subio_v2.infrastructure.remote.requests.Session",
        lambda: sessions.pop(0),
    )

    first = RunRemoteLoader(cache_enabled=True, cache_dir=tmp_path)
    assert first.fetch("https://example.test/data") == b"payload"
    second = RunRemoteLoader(cache_enabled=True, cache_ttl=0, cache_dir=tmp_path)
    result = second.fetch_result("https://example.test/data")

    assert result.content == b"payload"
    assert result.metadata.state == "not-modified"
    assert second.last_result is result
    assert second._session.calls[0][1]["If-None-Match"] == "etag-1"
    files = list(tmp_path.iterdir())
    assert files
    assert all(stat.S_IMODE(path.stat().st_mode) == 0o600 for path in files)
    assert stat.S_IMODE(tmp_path.stat().st_mode) == 0o700


def test_remote_loader_can_explicitly_use_stale_cache_on_error(tmp_path, monkeypatch):
    sessions = [Session([Response()]), Session([RuntimeError("network")])]
    warnings = []
    monkeypatch.setattr(
        "subio_v2.infrastructure.remote.logger.warning", warnings.append
    )
    monkeypatch.setattr(
        "subio_v2.infrastructure.remote.requests.Session",
        lambda: sessions.pop(0),
    )

    RunRemoteLoader(cache_enabled=True, cache_dir=tmp_path).fetch(
        "https://example.test/data"
    )
    stale = RunRemoteLoader(
        cache_enabled=True,
        cache_ttl=0,
        stale_if_error=True,
        cache_dir=tmp_path,
    ).fetch_result("https://example.test/data")

    assert stale.content == b"payload"
    assert stale.metadata.state == "stale"
    assert warnings == [
        "Request failed; falling back to stale cache"
    ]


def test_remote_config_validates_limits_and_cache_flags():
    with pytest.raises(ConfigError, match="max_bytes"):
        RunConfig.from_mapping({"remote": {"max_bytes": 0}})
    with pytest.raises(ConfigError, match="stale_if_error"):
        RunConfig.from_mapping(
            {"remote": {"cache": {"stale_if_error": "yes"}}}
        )


def test_provider_metadata_is_reported_without_source_content():
    report = build_report(
        ProviderLoadResult(
            {"remote": []},
            {},
            {
                "remote": RemoteMetadata(
                    state="network",
                    subscription_user_info={"total": 100, "expire": 200},
                )
            },
        )
    )

    assert report["providers"][0]["remote"]["subscription_user_info"] == {
        "total": 100,
        "expire": 200,
    }
    assert "content" not in report["providers"][0]["remote"]


def test_stale_ruleset_metadata_is_visible_in_report():
    report = build_report(
        ruleset_metadata={"rules": RemoteMetadata(state="stale")}
    )

    assert report["rulesets"] == [
        {
            "name": "rules",
            "state": "stale",
            "etag": False,
            "last_modified": False,
            "content_length": None,
        }
    ]
    assert [issue["code"] for issue in report["issues"]] == [
        "remote.stale-cache"
    ]
    assert "ruleset rules: remote=stale" in render_report(report, "text")


def test_remote_loader_limits_gzip_wire_bytes_not_member_count():
    empty = gzip.compress(b"")
    headers = {"Content-Encoding": "gzip"}
    loader = RunRemoteLoader(max_bytes=64)
    try:
        response = Response(content=empty * 1100 + gzip.compress(b"ok"), headers=headers)
        assert loader._read_response_content(response) == b"ok"
        response = Response(content=empty * (1024 * 1024 // len(empty) + 1), headers=headers)
        with pytest.raises(RemoteLoadError, match="wire size limit"):
            loader._read_response_content(response)
    finally:
        loader.close()


def test_symlinked_cache_directory_works_but_symlinked_entry_is_ignored(tmp_path, monkeypatch):
    volume = tmp_path / "volume"
    volume.mkdir()
    cache_dir = tmp_path / "cache"
    cache_dir.symlink_to(volume, target_is_directory=True)
    session = Session([Response(), Response(content=b"fresh")])
    monkeypatch.setattr("subio_v2.infrastructure.remote.requests.Session", lambda: session)
    first, second, third = [RunRemoteLoader(cache_enabled=True, cache_dir=cache_dir) for _ in range(3)]
    url = "https://example.test/sub"
    try:
        assert first.fetch(url) == b"payload"
        target, = volume.glob("*.json")
        assert stat.S_IMODE(volume.stat().st_mode) == 0o700
        assert stat.S_IMODE(target.stat().st_mode) == 0o600
        assert second.fetch_result(url).metadata.state == "cache"
        secret = tmp_path / "outside.json"
        original = target.read_bytes()
        target.rename(secret)
        target.symlink_to(secret)
        assert third.fetch(url) == b"fresh"
        assert not target.is_symlink()
        assert secret.read_bytes() == original
    finally:
        for loader in (first, second, third):
            loader.close()


def test_fetch_content_file_relative_to_config_and_provider_dir(tmp_path):
    cfg_dir = tmp_path / "conf"
    prov_dir = cfg_dir / "provider"
    prov_dir.mkdir(parents=True)
    cfg = _write(cfg_dir, "config.toml", "a = 1")

    f1 = _write(cfg_dir, "nodes.json5", "{a:1}")
    _write(prov_dir, "nodes.json5", "{b:2}")

    service = ProviderLoaderService(str(cfg))
    conf = ProviderConfig(name="file", provider_type="subio", file="nodes.json5")

    c1 = service._fetch_content(conf, RunRemoteLoader())
    assert b"a:1" in c1 or b"a: 1" in c1 or b'"a": 1' in c1

    f1.unlink()
    c2 = service._fetch_content(conf, RunRemoteLoader())
    assert b"b:2" in c2 or b"b: 2" in c2 or b'"b": 2' in c2


def test_fetch_content_url_errors_and_headers(tmp_path, monkeypatch):
    cfg = _write(tmp_path, "config.toml", "a = 1")
    service = ProviderLoaderService(str(cfg))
    ok_session = Session([Response(content=b"hello")])
    fail_session = Session([RuntimeError("network fail")])
    sessions = iter([ok_session, fail_session])
    monkeypatch.setattr(
        "subio_v2.infrastructure.remote.requests.Session", lambda: next(sessions)
    )

    content = service._fetch_content(
        ProviderConfig(
            name="remote", provider_type="mihomo", url="http://ok", user_agent="UA"
        ),
        RunRemoteLoader(),
    )
    assert content == b"hello"
    assert ok_session.calls[0][1]["User-Agent"] == "UA"
    assert ok_session.kwargs[0]["stream"] is True

    with pytest.raises(ProviderLoadError, match="Failed to fetch provider"):
        service._fetch_content(
            ProviderConfig(name="remote", provider_type="mihomo", url="http://fail"),
            RunRemoteLoader(),
        )


def test_run_remote_loader_caches_by_url_and_headers_only_within_one_instance(
    monkeypatch,
):
    first_session = Session([Response(), Response()])
    second_session = Session([Response()])
    sessions = iter([first_session, second_session])
    monkeypatch.setattr(
        "subio_v2.infrastructure.remote.requests.Session", lambda: next(sessions)
    )

    first_run = RunRemoteLoader()
    assert first_run.fetch("https://example.test/data") == b"payload"
    assert first_run.fetch("https://example.test/data") == b"payload"
    assert (
        first_run.fetch("https://example.test/data", headers={"User-Agent": "ua"})
        == b"payload"
    )
    second_run = RunRemoteLoader()
    assert second_run.fetch("https://example.test/data") == b"payload"

    assert len(first_session.calls) + len(second_session.calls) == 3


def test_run_remote_loader_sanitizes_transport_errors(monkeypatch):
    session = Session([RuntimeError("secret URL: https://secret.example/path")])
    monkeypatch.setattr(
        "subio_v2.infrastructure.remote.requests.Session", lambda: session
    )

    with pytest.raises(RemoteLoadError) as exc_info:
        RunRemoteLoader().fetch("https://secret.example/path")

    assert "secret.example" not in str(exc_info.value)


def test_workflow_reloads_remote_rulesets_for_each_run(tmp_path, monkeypatch):
    (tmp_path / "template").mkdir()
    _write(
        tmp_path,
        "nodes.yaml",
        "proxies:\n  - {name: direct, type: direct}\n",
    )
    _write(tmp_path / "template", "rules.j2", '{{ remote_dynamic("Proxy") }}')
    cfg = _write(
        tmp_path,
        "config.toml",
        """
[[provider]]
name = "local"
type = "mihomo"
file = "nodes.yaml"

[[ruleset]]
name = "dynamic"
url = "https://example.test/rules"

[[artifact]]
name = "out.yaml"
type = "mihomo"
providers = ["local"]
template = "rules.j2"
""",
    )
    responses = iter([b"DOMAIN,first.example", b"DOMAIN,second.example"])
    calls = 0

    def fetch(self, url, *, headers=None):
        nonlocal calls
        calls += 1
        return next(responses)

    monkeypatch.setattr(RunRemoteLoader, "fetch", fetch)
    engine = WorkflowEngine(str(cfg), dry_run=True)
    assert calls == 0
    monkeypatch.chdir(tmp_path)

    engine.run()
    first = (tmp_path / "dist" / "out.yaml").read_text()
    engine.run()
    second = (tmp_path / "dist" / "out.yaml").read_text()

    assert "first.example" in first
    assert "second.example" in second
    assert "first.example" not in second
    assert calls == 2


def test_provider_decode_accepts_utf8_bom_and_rejects_invalid_utf8(tmp_path):
    cfg = _write(tmp_path, "config.toml", "a = 1")
    service = ProviderLoaderService(str(cfg))

    assert (
        service._decode_content(
            b"\xef\xbb\xbfproxies: []",
            ProviderConfig(name="bom", provider_type="mihomo"),
        )
        == "proxies: []"
    )
    with pytest.raises(ProviderLoadError, match="not valid UTF-8"):
        service._decode_content(
            b"\xff", ProviderConfig(name="invalid", provider_type="mihomo")
        )


@pytest.mark.parametrize("parameterized", [False, True])
def test_repeated_load_is_fresh_and_does_not_change_prepared_snapshot(
    tmp_path, parameterized
):
    cfg = _write(
        tmp_path,
        "config.toml",
        f"""
[[provider]]
name = "source"
type = "mihomo"
file = "nodes.yaml"
parameterized = {str(parameterized).lower()}
[provider.rename]
add_prefix = "prefix-"
[[artifact]]
name = "out.yaml"
type = "mihomo"
providers = ["source"]
""",
    )
    config = ConfigLoader.load(str(cfg))
    path = _write(tmp_path, "nodes.yaml", "proxies: [{name: first, type: direct}]")
    service = ProviderLoaderService(str(cfg))
    loader = RunRemoteLoader()
    try:
        prepared = service.prepare(config.providers[0], loader)
        first = service.load(config, loader, parameters={})
        path.write_text("proxies: [{name: second, type: direct}]")
        second = service.load(config, loader, parameters={})
        assert first.providers["source"][0].name == "prefix-first"
        assert second.providers["source"][0].name == "prefix-second"
        assert second.known_node_names["source"] == frozenset({"prefix-second"})
        assert (
            first.summaries["source"].content_sha256
            != second.summaries["source"].content_sha256
        )
        bound = prepared.bind({})
        bound.providers["source"][0].name = "changed"
        assert prepared.bind({}).providers["source"][0].name == "prefix-first"
    finally:
        loader.close()


@pytest.mark.parametrize(
    "encoding,compress",
    [
        ("identity", lambda data: data),
        ("gzip", gzip.compress),
        ("deflate", zlib.compress),
        ("zstd", zstandard.ZstdCompressor().compress),
        ("deflate", lambda data: zlib.compress(data)[2:-4]),
    ],
)
def test_real_http_decoders_obey_budget_and_close(
    http_source, monkeypatch, encoding, compress
):
    root, routes, _ = http_source
    routes["/large"] = (200, {"Content-Encoding": encoding}, compress(b"x" * 200_000))
    routes["/small"] = (200, {"Content-Encoding": encoding}, compress(b"ok"))
    reads, outputs, responses = [], [], []
    original_read = urllib3.response.HTTPResponse.read
    original_decoder = zlib.decompressobj
    original_get = requests.Session.get

    def read(raw, amt=None, *args, **kwargs):
        assert amt is not None, "unbounded raw read"
        data = original_read(raw, amt, *args, **kwargs)
        reads.append((amt, len(data)))
        return data

    class Decoder:
        def __init__(self, *args, **kwargs):
            self.inner = original_decoder(*args, **kwargs)

        def __getattr__(self, key):
            return getattr(self.inner, key)

        def decompress(self, data, max_length=0):
            assert 0 < max_length <= 65
            output = self.inner.decompress(data, max_length)
            outputs.append(len(output))
            return output

    def get(session, *args, **kwargs):
        assert kwargs["stream"] is True
        result = original_get(session, *args, **kwargs)
        responses.append(result)
        return result

    monkeypatch.setattr(urllib3.response.HTTPResponse, "read", read)
    monkeypatch.setattr(zlib, "decompressobj", Decoder)
    monkeypatch.setattr(requests.Session, "get", get)
    loader = RunRemoteLoader(max_bytes=64)
    try:
        with pytest.raises(RemoteLoadError, match="size limit"):
            loader.fetch(root + "/large")
        read_limit = 65 if encoding in {"identity", "zstd"} else 64 * 1024
        assert sum(size for _, size in reads) <= read_limit
        assert all(0 < amt <= read_limit for amt, _ in reads)
        assert all(size <= 65 for size in outputs)
        assert responses[-1].raw.closed
        assert loader.fetch(root + "/small") == b"ok"
        assert responses[-1].raw.closed
    finally:
        loader.close()


def test_redirect_cookies_do_not_leak_between_fetches(http_source):
    root, routes, seen = http_source
    routes["/start"] = (302, {"Location": "/ok", "Set-Cookie": "test=yes"}, b"")
    routes["/ok"] = (200, {}, b"ok")
    loader = RunRemoteLoader()
    try:
        assert loader.fetch(root + "/start") == b"ok"
        assert loader.fetch(root + "/ok") == b"ok"
        assert [headers.get("Cookie") for _, headers in seen] == [
            None,
            "test=yes",
            None,
        ]
    finally:
        loader.close()


@pytest.mark.parametrize("timeout,cap", [(2, 2), (30, 10)])
def test_status_retry_caps_retry_after(http_source, monkeypatch, timeout, cap):
    root, routes, seen = http_source
    statuses = iter([429, 200])
    routes["/retry"] = (lambda: next(statuses), {"Retry-After": "86400"}, b"ok")
    sleeps = []
    monkeypatch.setattr("urllib3.util.retry.time.sleep", sleeps.append)
    loader = RunRemoteLoader(timeout=timeout)
    try:
        assert loader.fetch(root + "/retry") == b"ok"
        assert [path for path, _ in seen] == ["/retry", "/retry"]
        assert sleeps == [cap]
    finally:
        loader.close()


def test_retry_exhaustion_and_redirect_limit(http_source, monkeypatch):
    root, routes, seen = http_source
    routes["/retry"] = (503, {}, b"x" * 200_000)
    routes["/loop"] = (302, {"Location": "/loop"}, b"x" * 200_000)
    monkeypatch.setattr("urllib3.util.retry.Retry.sleep", lambda *_: None)
    loader = RunRemoteLoader(max_bytes=4)
    loader._session.max_redirects = 2
    try:
        with pytest.raises(RemoteLoadError, match="HTTPError"):
            loader.fetch(root + "/retry")
        assert len(seen) == 4
        with pytest.raises(RemoteLoadError, match="TooManyRedirects"):
            loader.fetch(root + "/loop")
        assert len(seen) == 7
    finally:
        loader.close()


def test_redirect_strips_cross_origin_authorization(http_source):
    root, routes, seen = http_source
    routes["/start"] = (
        302,
        {"Location": root.replace("127.0.0.1", "localhost") + "/ok"},
        b"x" * 200_000,
    )
    routes["/ok"] = (200, {}, b"ok")
    loader = RunRemoteLoader(max_bytes=4)
    try:
        assert (
            loader.fetch(root + "/start", headers={"Authorization": "Bearer synthetic"})
            == b"ok"
        )
        assert seen[0][1]["Authorization"] == "Bearer synthetic"
        assert seen[1][1]["Authorization"] is None
    finally:
        loader.close()


@pytest.mark.parametrize("body", [b"bad gzip", gzip.compress(b"ok")[:-1]])
def test_decode_error_closes_response(http_source, monkeypatch, body):
    root, routes, _ = http_source
    routes["/bad"] = (200, {"Content-Encoding": "gzip"}, body)
    original = requests.Session.get
    responses = []

    def get(*args, **kwargs):
        response = original(*args, **kwargs)
        responses.append(response)
        return response

    monkeypatch.setattr(requests.Session, "get", get)
    loader = RunRemoteLoader()
    try:
        with pytest.raises(RemoteLoadError):
            loader.fetch(root + "/bad")
        assert responses[0].raw.closed
    finally:
        loader.close()


@pytest.mark.parametrize("encoding", ["br", "gzip, deflate", "unknown"])
def test_unsupported_content_encoding_fails_closed(http_source, encoding):
    root, routes, _ = http_source
    routes["/data"] = (200, {"Content-Encoding": encoding}, b"synthetic")
    loader = RunRemoteLoader()
    try:
        with pytest.raises(RemoteLoadError, match="encoding"):
            loader.fetch(root + "/data")
    finally:
        loader.close()


def test_cache_atomic_record_and_write_failure_does_not_change_network_result(
    tmp_path, monkeypatch
):
    session = Session(
        [
            Response(content=b"A", headers={"ETag": "A"}),
            Response(content=b"B", headers={"ETag": "B"}),
        ]
    )
    monkeypatch.setattr(
        "subio_v2.infrastructure.remote.requests.Session", lambda: session
    )
    first = RunRemoteLoader(cache_enabled=True, cache_dir=tmp_path)
    url = "https://synthetic.test/token"
    assert first.fetch(url) == b"A"
    old = next(tmp_path.glob("*.json")).read_bytes()
    loader = RunRemoteLoader(
        cache_enabled=True, cache_ttl=0, cache_dir=tmp_path, stale_if_error=True
    )
    monkeypatch.setattr(
        "subio_v2.infrastructure.remote.os.replace",
        lambda *_: (_ for _ in ()).throw(OSError("synthetic")),
    )
    assert loader.fetch(url) == loader.fetch(url) == b"B"
    assert next(tmp_path.glob("*.json")).read_bytes() == old
    cached = first._read_disk((url, (("Accept-Encoding", "gzip, deflate, zstd"),)))
    assert (cached[0].content, cached[0].metadata.etag) == (b"A", "A")
    assert b"token" not in old and b"https://" not in old


@pytest.mark.parametrize(
    "record",
    [
        [],
        None,
        {},
        {"version": 1, "content": []},
        {"version": 1, "content": "eA==", "saved_at": 10**1000},
    ],
)
def test_corrupt_or_legacy_cache_is_a_miss(tmp_path, record):
    loader = RunRemoteLoader(cache_enabled=True, cache_dir=tmp_path, max_bytes=4)
    key = ("url", ())
    (tmp_path / f"{loader._cache_key(key)}.json").write_text(json.dumps(record))
    assert loader._read_disk(key) is None
    loader.close()


def test_cache_read_rejects_oversized_record(tmp_path):
    loader = RunRemoteLoader(cache_dir=tmp_path, max_bytes=4)
    key = ("url", ())
    (tmp_path / f"{loader._cache_key(key)}.json").write_bytes(b"x" * 70_000)
    assert loader._read_disk(key) is None
    loader.close()


@pytest.mark.parametrize("after_replace", [False, True])
def test_cache_interrupt_has_one_complete_version(tmp_path, monkeypatch, after_replace):
    loader = RunRemoteLoader(cache_dir=tmp_path)
    key = ("url", ())
    loader._write_disk(key, RemoteFetchResult(b"A", RemoteMetadata(etag="A")))
    original = os.replace

    def replace(*args):
        if after_replace:
            original(*args)
        raise KeyboardInterrupt()

    monkeypatch.setattr("subio_v2.infrastructure.remote.os.replace", replace)
    with pytest.raises(KeyboardInterrupt):
        loader._write_disk(key, RemoteFetchResult(b"B", RemoteMetadata(etag="B")))
    cached = loader._read_disk(key)[0]
    assert (cached.content, cached.metadata.etag) == (
        (b"B", "B") if after_replace else (b"A", "A")
    )
    loader.close()


def test_304_success_survives_cache_write_failure(tmp_path, monkeypatch):
    session = Session([Response(headers={"ETag": "A"}), Response(status_code=304)])
    monkeypatch.setattr(
        "subio_v2.infrastructure.remote.requests.Session", lambda: session
    )
    url = "https://synthetic.test/data"
    RunRemoteLoader(cache_enabled=True, cache_dir=tmp_path).fetch(url)
    loader = RunRemoteLoader(cache_enabled=True, cache_ttl=0, cache_dir=tmp_path)
    monkeypatch.setattr(
        loader, "_write_disk", lambda *_: (_ for _ in ()).throw(OSError("failure"))
    )
    result = loader.fetch_result(url)
    assert result.content == loader.fetch(url) == b"payload"
    assert result.metadata.state == "not-modified"
    assert session.responses is not None


@pytest.mark.parametrize("body", [b"", b"not zstd"])
def test_zstd_rejects_empty_or_invalid_input(http_source, body):
    root, routes, _ = http_source
    frame = zstandard.ZstdCompressor(write_checksum=True).compress(b"ok")
    routes["/bad"] = (200, {"Content-Encoding": "zstd"}, body)
    routes["/good"] = (200, {"Content-Encoding": "zstd"}, frame + frame)
    loader = RunRemoteLoader()
    try:
        with pytest.raises(RemoteLoadError, match="Empty zstd|ZstdError"):
            loader.fetch(root + "/bad")
        assert loader.fetch(root + "/good") == b"okok"
    finally:
        loader.close()


def test_ambiguous_raw_deflate_keeps_bounded_fallback(http_source):
    root, routes, _ = http_source
    body = b"\x78\x9c\x00\x63\xff" + b"x" * 156 + b"\x01\x00\x00\xff\xff"
    assert zlib.decompress(body, -zlib.MAX_WBITS) == b"x" * 156
    routes["/raw"] = (200, {"Content-Encoding": "deflate"}, body)
    loader = RunRemoteLoader(max_bytes=200)
    try:
        assert loader.fetch(root + "/raw") == b"x" * 156
    finally:
        loader.close()


def test_nested_json_cache_miss_reaches_real_fetch(tmp_path, monkeypatch):
    session = Session([Response()])
    monkeypatch.setattr(
        "subio_v2.infrastructure.remote.requests.Session", lambda: session
    )
    loader = RunRemoteLoader(cache_enabled=True, cache_dir=tmp_path)
    url = "https://synthetic.test/data"
    key = (url, (("Accept-Encoding", "gzip, deflate, zstd"),))
    target = tmp_path / (loader._cache_key(key) + ".json")
    target.write_text("[" * 2000 + "0" + "]" * 2000)
    assert loader.fetch(url) == b"payload"
    assert len(session.calls) == 1


@pytest.mark.parametrize("failure_attempts", [{1, 2, 3}, {2, 3}])
def test_connection_and_status_failures_share_retry_budget(
    http_source, monkeypatch, failure_attempts
):
    root, routes, seen = http_source
    routes["/retry"] = (503, {}, b"ignored")
    original = urllib3.connection.HTTPConnection._new_conn
    attempts = []

    def connect(connection):
        attempts.append(1)
        if len(attempts) in failure_attempts:
            raise NewConnectionError(connection, "synthetic connection failure")
        return original(connection)

    monkeypatch.setattr(urllib3.connection.HTTPConnection, "_new_conn", connect)
    monkeypatch.setattr("urllib3.util.retry.Retry.sleep", lambda *_: None)
    loader = RunRemoteLoader()
    try:
        with pytest.raises(RemoteLoadError, match="HTTPError"):
            loader.fetch(root + "/retry")
        assert len(attempts) == 4
        assert len(seen) == (1 if 1 in failure_attempts else 2)
    finally:
        loader.close()


def test_status_retry_after_redirect_uses_final_url(http_source, monkeypatch):
    root, routes, seen = http_source
    routes["/start"] = (302, {"Location": "/retry"}, b"x" * 200_000)
    statuses = iter([503, 200])
    routes["/retry"] = (lambda: next(statuses), {}, b"ok")
    monkeypatch.setattr("urllib3.util.retry.Retry.sleep", lambda *_: None)
    loader = RunRemoteLoader(max_bytes=4)
    try:
        assert loader.fetch(root + "/start") == b"ok"
        assert [path for path, _ in seen] == ["/start", "/retry", "/retry"]
    finally:
        loader.close()


@pytest.mark.parametrize("content_size", [False, True])
def test_zstd_accepts_skippable_frames_and_enforces_wire_limit(
    monkeypatch, content_size
):
    frame = zstandard.ZstdCompressor(
        write_checksum=True, write_content_size=content_size
    ).compress(b"payload")
    bodies = [
        struct.pack("<II", 0x184D2A50, size) + b"x" * size + frame
        for size in (128 * 1024, 1024 * 1024)
    ]
    session = Session(
        [Response(content=body, headers={"Content-Encoding": "zstd"}) for body in bodies]
    )
    monkeypatch.setattr(
        "subio_v2.infrastructure.remote.requests.Session", lambda: session
    )
    loader = RunRemoteLoader(max_bytes=64)
    try:
        assert loader.fetch("https://synthetic.test/valid") == b"payload"
        with pytest.raises(RemoteLoadError, match="wire size limit"):
            loader.fetch("https://synthetic.test/oversized")
    finally:
        loader.close()


@pytest.mark.parametrize(
    "headers,expected",
    [
        (
            {
                "ETag": "new",
                "Last-Modified": "today",
                "Subscription-Userinfo": "download=50",
            },
            ("new", "today", {"download": 50}),
        ),
        ({}, ("old", "yesterday", {"download": 1})),
        ({"ETag": "", "Subscription-Userinfo": "invalid"}, ("", "yesterday", None)),
    ],
)
def test_not_modified_metadata_is_merged_and_persisted(
    tmp_path, monkeypatch, headers, expected
):
    sessions = iter(
        [
            Session(
                [
                    Response(
                        content=b"original",
                        headers={
                            "ETag": "old",
                            "Last-Modified": "yesterday",
                            "Subscription-Userinfo": "download=1",
                        },
                    )
                ]
            ),
            Session([Response(status_code=304, content=b"", headers=headers)]),
            Session([]),
        ]
    )
    monkeypatch.setattr(
        "subio_v2.infrastructure.remote.requests.Session", lambda: next(sessions)
    )
    url = "https://example.test/data"
    with closing(RunRemoteLoader(cache_enabled=True, cache_dir=tmp_path)) as loader:
        loader.fetch_result(url)
    with closing(
        RunRemoteLoader(cache_enabled=True, cache_dir=tmp_path, cache_ttl=0)
    ) as loader:
        result = loader.fetch_result(url)
        assert result.content == b"original"
        assert result.metadata.content_length == len(b"original")
        assert (
            result.metadata.etag,
            result.metadata.last_modified,
            result.metadata.subscription_user_info,
        ) == expected
    with closing(RunRemoteLoader(cache_enabled=True, cache_dir=tmp_path)) as loader:
        persisted = loader.fetch_result(url)
        assert persisted.content == result.content
        assert (
            persisted.metadata.etag,
            persisted.metadata.last_modified,
            persisted.metadata.subscription_user_info,
        ) == expected
