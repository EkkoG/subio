"""HTTP lifecycle contracts use synthetic resources, event barriers and a fake clock."""

import asyncio
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from http.client import HTTPConnection
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlencode
from urllib.request import urlopen

import pytest
import yaml

pytest.importorskip("starlette")
pytest.importorskip("uvicorn")
pytest.importorskip("httpx")
from starlette.testclient import TestClient

from subio_v2 import server
from subio_v2.adapters.clash_family.parser import ClashParser
from subio_v2.adapters.subio.parser import SubioParser
from subio_v2.infrastructure import age
from subio_v2.infrastructure.remote import RemoteLoadError, RunRemoteLoader
from subio_v2.workflow.providers import ProviderLoaderService
from subio_v2.workflow.rendering import PreparedArtifact
from tests.test_subio_v2_remote_cache import Response, Session
from tests.test_subio_v2_server import SECRET, TOKEN, _fixture, _headers, _query, _raw_request, _save, _service


NODE_CONTENT = (
    b"proxies:\n- name: upstream\n  type: socks5\n"
    b"  server: example.test\n  port: 1080\n"
)


@pytest.fixture(autouse=True)
def token(monkeypatch):
    monkeypatch.setenv("SUBIO_RENDER_TOKEN", TOKEN)


@pytest.mark.parametrize("interval,age", [
    (0, 900), (-1, 900), (1.0, 900), (True, 900), (300, 0),
    (300, "900"), (300, False), (301, 300),
])
def test_app_validates_freshness_before_config_io(tmp_path, monkeypatch, interval, age):
    monkeypatch.setattr(server.ConfigLoader, "load", lambda *_: pytest.fail("Loaded invalid service options"))
    with pytest.raises(server.ServerConfigurationError):
        server.create_app(str(tmp_path / "missing"), refresh_interval=interval, max_snapshot_age=age)


@pytest.mark.parametrize("host,client_host", [("0.0.0.0", "127.0.0.1"), ("::", "::1")])
def test_ready_log_follows_preparation_and_real_socket_bind(tmp_path, monkeypatch, capsys, host, client_host):
    if host == "::":
        try:
            with socket.socket(socket.AF_INET6) as probe:
                probe.bind(("::1", 0))
        except OSError:
            pytest.skip("IPv6 loopback is unavailable")
    path, _ = _static(tmp_path)
    app = server.create_app(str(path))
    running = server._RenderServer(server.uvicorn.Config(
        app, host=host, port=0, access_log=False, log_config=None,
        log_level="critical", proxy_headers=False,
    ))
    ready = threading.Event()
    success = server._service_logger.success
    bound = {}

    def observe_ready(message):
        assert running.started and _service(app)._snapshots
        address = running.servers[0].sockets[0].getsockname()
        bound["port"] = address[1]
        success(message)
        ready.set()

    monkeypatch.setattr(server._service_logger, "success", observe_ready)
    thread = threading.Thread(target=running.run, daemon=True)
    thread.start()
    try:
        assert ready.wait(timeout=10)
        with closing(HTTPConnection(client_host, bound["port"], timeout=5)) as connection:
            connection.request("GET", "/subscription/out.yaml?" + _query(credential=SECRET))
            response = connection.getresponse()
            assert response.status == 200
            response.read()
    finally:
        running.should_exit = True
        thread.join(timeout=10)
    assert not thread.is_alive()
    captured = capsys.readouterr()
    output = " ".join((captured.out + captured.err).split())
    address = "[::]" if host == "::" else host
    assert f"Ready to accept GET requests at http://{address}:{bound['port']}" in output
    assert output.index("Resource preparation complete") < output.index("Ready to accept GET requests")
    assert all(value not in output for value in (TOKEN, SECRET, str(tmp_path)))


def _clock(monkeypatch):
    clock = SimpleNamespace(now=0.0)
    monkeypatch.setattr(server, "time", SimpleNamespace(monotonic=lambda: clock.now))
    return clock


def _static(tmp_path, family="mihomo"):
    path, data = _fixture(tmp_path, family)
    data["provider"][0]["parameterized"] = False
    _save(path, data)
    _source(tmp_path, family)
    return path, data


def _source(tmp_path, family="mihomo", *, name="first", invalid=False, fatal=False):
    node = {"name": name, "type": "socks5", "server": "example.test", "port": 0 if invalid else 1080}
    document = {"version": 2, "nodes": [node]} if family == "subio" else {"proxies": [node]}
    if fatal:
        document = {"version": 1, "nodes": []}
    (tmp_path / "nodes.yaml").write_text(yaml.safe_dump(document))


def test_usage_summary_changes_disappears_and_expires_with_real_snapshot(tmp_path, monkeypatch):
    path, data = _static(tmp_path)
    data["provider"][0].pop("file")
    data["provider"][0]["url"] = "https://example.test/subscription"
    _save(path, data)
    content = (tmp_path / "nodes.yaml").read_bytes()
    sessions = [
        Session([Response(content=content, headers={"Subscription-Userinfo": "upload=1;download=2;total=10;expire=5"})]),
        Session([Response(content=content.replace(b"first", b"second"), headers={"Subscription-Userinfo": "upload=3;download=4;total=20;expire=7"})]),
        Session([Response(content=b"", headers={"Subscription-Userinfo": "upload=999;download=999;total=999"})]),
        Session([Response(content=content.replace(b"first", b"without-usage"))]),
    ]
    remaining = iter(sessions)
    monkeypatch.setattr("subio_v2.infrastructure.remote.requests.Session", lambda: next(remaining))
    clock = _clock(monkeypatch)
    app = server.create_app(str(path), refresh_interval=10, max_snapshot_age=30)
    service = _service(app)
    with TestClient(app) as client:
        initial = service._snapshots["out.yaml"]
        assert initial.acquired_at == 0
        assert initial.artifact.subscription_user_info == {"upload": 1, "download": 2, "total": 10, "expire": 5}
        first_response = client.get("/subscription/out.yaml?" + _query())
        assert "first" in first_response.text
        assert first_response.headers["subscription-userinfo"] == "upload=1; download=2; total=10; expire=5"

        clock.now = 10
        client.portal.call(service._refresh)
        changed = service._snapshots["out.yaml"]
        assert changed is not initial and changed.acquired_at == 10
        assert changed.artifact.subscription_user_info == {"upload": 3, "download": 4, "total": 20, "expire": 7}
        second_response = client.get("/subscription/out.yaml?" + _query())
        assert "second" in second_response.text
        assert second_response.headers["subscription-userinfo"] == "upload=3; download=4; total=20; expire=7"
        assert initial.artifact.subscription_user_info["upload"] == 1

        clock.now = 20
        client.portal.call(service._refresh)
        assert service._snapshots["out.yaml"] is changed
        assert changed.artifact.subscription_user_info["upload"] == 3
        retained = client.head("/subscription/out.yaml?" + _query())
        assert retained.status_code == 200 and retained.content == b""
        assert retained.headers["subscription-userinfo"] == second_response.headers["subscription-userinfo"]
        clock.now = 40
        expired = client.get("/subscription/out.yaml?" + _query())
        assert expired.status_code == 503 and expired.json() == {"error": "snapshot_expired"}
        assert "subscription-userinfo" not in expired.headers
        assert service._snapshots["out.yaml"] is changed

        clock.now = 45
        client.portal.call(service._refresh)
        without_usage = service._snapshots["out.yaml"]
        assert without_usage is not changed and without_usage.acquired_at == 45
        assert without_usage.artifact.subscription_user_info == {}
        recovered = client.get("/subscription/out.yaml?" + _query())
        assert "without-usage" in recovered.text
        assert "subscription-userinfo" not in recovered.headers
        assert "subscription-userinfo" not in client.head("/subscription/out.yaml?" + _query()).headers
    assert all(session.closed for session in sessions)
    assert all(len(session.calls) == 1 for session in sessions)


@pytest.mark.parametrize("family,invalid_kind", [("mihomo", "node"), ("subio", "node"), ("subio", "fatal")])
@pytest.mark.parametrize("warm_invalid", [False, True])
def test_acquisition_age_and_complete_error_transition_matrix(
    tmp_path, monkeypatch, family, invalid_kind, warm_invalid
):
    path, _ = _static(tmp_path, family)
    clock = _clock(monkeypatch)
    if warm_invalid:
        _source(tmp_path, family, invalid=True, fatal=invalid_kind == "fatal")
    app = server.create_app(str(path), refresh_interval=10, max_snapshot_age=30)
    service = _service(app)
    with TestClient(app) as client:
        def status():
            response = client.get("/subscription/out.yaml?" + _query())
            _headers(response)
            return response.status_code

        assert status() == (422 if warm_invalid else 200)
        initial = service._snapshots["out.yaml"]
        assert initial.acquired_at == 0
        clock.now = 10
        _source(tmp_path, family, invalid=True, fatal=invalid_kind == "fatal")
        client.portal.call(service._refresh)
        invalid = service._snapshots["out.yaml"]
        assert invalid is not initial and invalid.acquired_at == 10
        assert status() == 422
        clock.now = 25
        client.portal.call(service._refresh)
        repeated = service._snapshots["out.yaml"]
        assert repeated is not invalid and repeated.acquired_at == 25
        assert status() == 422
        (tmp_path / "nodes.yaml").unlink()
        clock.now = 40
        client.portal.call(service._refresh)
        assert service._snapshots["out.yaml"] is repeated
        assert status() == 422
        clock.now = 54.999
        assert status() == 422
        clock.now = 55
        assert status() == 503
        clock.now = 60
        _source(tmp_path, family, name="recovered")
        client.portal.call(service._refresh)
        assert service._snapshots["out.yaml"].acquired_at == 60
        assert status() == 200
        assert yaml.safe_load(client.get("/subscription/out.yaml?" + _query()).text)["proxies"][0]["name"] == "recovered"


@pytest.mark.parametrize("failure", ["empty", "utf8", "serialization", "decrypt", "acquisition"])
def test_failed_preparation_never_reages_a_previous_snapshot(tmp_path, monkeypatch, failure):
    path, data = _static(tmp_path)
    if failure == "decrypt":
        from subio_v2.infrastructure import age
        secret, public = age.generate_x25519_keypair()
        data["age_secret_key"] = secret
        _save(path, data)
        (tmp_path / "nodes.yaml").write_bytes(age.encrypt_bytes((tmp_path / "nodes.yaml").read_bytes(), public))
    clock = _clock(monkeypatch)
    app = server.create_app(str(path), refresh_interval=10, max_snapshot_age=30)
    service = _service(app)
    with TestClient(app) as client:
        snapshot = service._snapshots["out.yaml"]
        clock.now = 15
        source = tmp_path / "nodes.yaml"
        if failure == "acquisition":
            source.unlink()
        else:
            source.write_bytes({"empty": b"", "utf8": b"\xff", "serialization": b"proxies: [", "decrypt": b"age-encryption.org/v1\nbroken"}[failure])
        client.portal.call(service._refresh)
        assert service._snapshots["out.yaml"] is snapshot
        assert service._failures["out.yaml"].phase == "provider"
        assert client.get("/subscription/out.yaml?" + _query()).status_code == 200
        clock.now = 30
        expired = client.get("/subscription/out.yaml?" + _query())
        assert expired.status_code == 503 and expired.json() == {"error": "snapshot_expired"}
        _headers(expired)


def test_partial_readiness_batch_identity_and_independent_refresh(tmp_path, monkeypatch):
    path, data = _static(tmp_path)
    data["artifact"][0].update(name="user-{user}.yaml", users=["alice", "bob"])
    data["provider"].append({"name": "missing", "type": "mihomo", "file": "missing.yaml"})
    data["artifact"].append({"name": "other.yaml", "type": "mihomo", "providers": ["missing"]})
    _save(path, data)
    clock = _clock(monkeypatch)
    app = server.create_app(str(path), refresh_interval=10, max_snapshot_age=30)
    service = _service(app)
    with TestClient(app) as client:
        alice = service._snapshots["user-alice.yaml"]
        bob = service._snapshots["user-bob.yaml"]
        assert alice.artifact is bob.artifact
        assert client.get("/subscription/user-alice.yaml?" + _query()).status_code == 200
        missing = client.get("/subscription/other.yaml?" + _query())
        assert missing.status_code == 503 and missing.json() == {"error": "not_ready"}
        _headers(missing)
        unauthorized = client.get("/subscription/other.yaml")
        assert unauthorized.status_code == 401 and unauthorized.json() == {"error": "unauthorized"}
        clock.now = 10
        (tmp_path / "missing.yaml").write_text((tmp_path / "nodes.yaml").read_text())
        (tmp_path / "nodes.yaml").unlink()
        client.portal.call(service._refresh)
        assert service._snapshots["user-alice.yaml"] is alice
        assert service._snapshots["other.yaml"].acquired_at == 10
        clock.now = 30
        expired = client.get("/subscription/user-bob.yaml?" + _query())
        assert expired.status_code == 503 and expired.json() == {"error": "snapshot_expired"}
        _headers(expired)
        unauthorized = client.get("/subscription/user-bob.yaml")
        assert unauthorized.status_code == 401 and unauthorized.json() == {"error": "unauthorized"}
        assert client.get("/subscription/other.yaml?" + _query()).status_code == 200


def test_broken_template_blocks_only_its_route_and_recovers_on_refresh(tmp_path):
    path, data = _static(tmp_path)
    data["artifact"].append({
        "name": "other.yaml", "type": "mihomo", "providers": ["source"], "template": "broken.j2"
    })
    _save(path, data)
    (tmp_path / "broken.j2").write_text("{% broken syntax")
    app = server.create_app(str(path))
    with TestClient(app) as client:
        assert client.get("/subscription/out.yaml?" + _query()).status_code == 200
        assert client.get("/subscription/other.yaml?" + _query()).status_code == 503
        (tmp_path / "broken.j2").write_text("{{ nodes.render() }}")
        client.portal.call(_service(app)._refresh)
        assert client.get("/subscription/other.yaml?" + _query()).status_code == 200


@pytest.mark.parametrize("outcome", ["success", "partial", "all_unready", "shared_ruleset"])
def test_every_warmup_round_closes_real_loader_sessions(tmp_path, monkeypatch, outcome):
    path, data = _static(tmp_path)
    data["provider"][0].pop("file")
    data["provider"][0]["url"] = "https://synthetic.test/nodes"
    data["remote"] = {"cache": {"enabled": True, "stale_if_error": True}}
    if outcome in {"partial", "all_unready"}:
        data["provider"].append({"name": "missing", "type": "mihomo", "url": "https://synthetic.test/missing"})
        if outcome == "partial":
            data["artifact"].append({"name": "missing.yaml", "type": "mihomo", "providers": ["missing"]})
        else:
            data["artifact"][0]["providers"].append("missing")
    if outcome == "shared_ruleset":
        data["ruleset"] = [{"name": "shared", "url": "https://synthetic.test/missing"}]
    _save(path, data)
    loaders, sessions, closed = [], [], []
    initialize = RunRemoteLoader.__init__

    def init(loader, **kwargs):
        assert kwargs["cache_enabled"] is False and kwargs["stale_if_error"] is False
        initialize(loader, **kwargs)
        loaders.append(loader)
        session = loader._session
        sessions.append(session)
        close = session.close

        def tracked_close():
            closed.append(session)
            close()

        monkeypatch.setattr(session, "close", tracked_close)

    def get(session, url, **kwargs):
        if url.endswith("missing"):
            raise RuntimeError("synthetic_secret_not_for_diagnostics")
        return SimpleNamespace(status_code=200, headers={}, raise_for_status=lambda: None,
                               iter_content=lambda chunk_size=65536: [(tmp_path / "nodes.yaml").read_bytes()], close=lambda: None)

    monkeypatch.setattr(RunRemoteLoader, "__init__", init)
    monkeypatch.setattr("requests.Session.get", get)
    app = server.create_app(str(path))
    if outcome in {"all_unready", "shared_ruleset"}:
        with pytest.raises(server.ServerPreparationError):
            with TestClient(app):
                pytest.fail("Started without a candidate")
    else:
        with TestClient(app) as client:
            assert client.get("/subscription/out.yaml?" + _query()).status_code == 200
            assert all(loader._session is None for loader in loaders)
            client.portal.call(_service(app)._refresh)
            assert len(loaders) == 2
    assert loaders and all(loader._session is None for loader in loaders)
    assert closed == sessions


def test_inflight_request_captures_complete_nodes_rules_and_template_version(tmp_path, monkeypatch):
    path, _ = _static(tmp_path)
    snippets = tmp_path / "snippet"
    snippets.mkdir()
    (snippets / "shared").write_text("policy\nDOMAIN,first.test")
    template = tmp_path / "client.j2"
    template.write_text('first|{{ nodes.render() }}|{{ shared("DIRECT") }}')
    app = server.create_app(str(path))
    service = _service(app)
    entered, release = threading.Event(), threading.Event()
    render = PreparedArtifact.render

    def blocked(candidate, *args):
        if threading.current_thread().name.startswith("subio-render") and not release.is_set():
            entered.set()
            assert release.wait(5)
        return render(candidate, *args)

    monkeypatch.setattr(PreparedArtifact, "render", blocked)
    with TestClient(app) as client, ThreadPoolExecutor(max_workers=1) as pool:
        old = pool.submit(client.get, "/subscription/out.yaml?" + _query())
        try:
            assert entered.wait(5)
            original = service._snapshots["out.yaml"]
            _source(tmp_path, name="second")
            (snippets / "shared").write_text("policy\nDOMAIN,second.test")
            template.write_text('second|{{ nodes.render() }}|{{ shared("DIRECT") }}')
            # Local edits are invisible until this explicit refresh completes.
            assert service._snapshots["out.yaml"] is original
            client.portal.call(service._refresh)
            assert service._snapshots["out.yaml"] is not original
        finally:
            release.set()
        first = old.result(5)
        second = client.get("/subscription/out.yaml?" + _query())
        assert first.status_code == second.status_code == 200
        assert first.text.startswith("first|") and "first.test" in first.text and "name: first" in first.text
        assert "second" not in first.text
        assert second.text.startswith("second|") and "second.test" in second.text and "name: second" in second.text


def test_sequential_timer_slow_refresh_expiry_and_active_shutdown(tmp_path, monkeypatch):
    path, _ = _static(tmp_path)
    clock = _clock(monkeypatch)
    app = server.create_app(str(path), refresh_interval=10, max_snapshot_age=30)
    service = _service(app)
    prepare = server.prepare_resources
    started, release = threading.Event(), threading.Event()
    attempts = []
    active = 0
    maximum = 0

    def slow(*args):
        nonlocal active, maximum
        active += 1
        maximum = max(maximum, active)
        attempts.append((clock.now, threading.current_thread().name))
        try:
            if len(attempts) > 1:
                started.set()
                assert release.wait(10)
            return prepare(*args)
        finally:
            active -= 1

    monkeypatch.setattr(server, "prepare_resources", slow)
    ticks = asyncio.Queue()
    waits = asyncio.Queue()
    real_asyncio = SimpleNamespace(**{name: getattr(asyncio, name) for name in dir(asyncio)})

    async def wait_for_refresh(awaitable, timeout):
        assert timeout == 10
        awaitable.close()
        waits.put_nowait(clock.now)
        await ticks.get()
        if not service._stop.is_set():
            raise TimeoutError
        return True

    real_asyncio.wait_for = wait_for_refresh
    monkeypatch.setattr(server, "asyncio", real_asyncio)

    async def exercise():
        lifecycle = app.router.lifespan_context(app)
        await lifecycle.__aenter__()
        assert await waits.get() == 0
        clock.now = 10
        ticks.put_nowait(None)
        assert await asyncio.to_thread(started.wait, 5)
        assert active == 1 and len(attempts) == 2 and waits.empty()
        # All four rendering slots stay available during refresh.
        for _ in range(4):
            assert service._slots.acquire(blocking=False)
        for _ in range(4):
            service._slots.release()
        assert (await asyncio.wait_for(_raw_request(app, query=_query().encode()), 2)).status_code == 200
        clock.now = 30
        assert (await asyncio.wait_for(_raw_request(app, query=_query().encode()), 2)).status_code == 503
        release.set()
        assert await asyncio.wait_for(waits.get(), 5) == 30
        assert service._snapshots["out.yaml"].acquired_at == 10
        assert (await _raw_request(app, query=_query().encode())).status_code == 200
        # A new interval starts after completion, with no queued catch-up round.
        assert len(attempts) == 2 and maximum == 1
        started.clear()
        release.clear()
        clock.now = 40
        ticks.put_nowait(None)
        assert await asyncio.to_thread(started.wait, 5)
        shutdown = asyncio.create_task(lifecycle.__aexit__(None, None, None))
        await asyncio.sleep(0)
        assert service._stop.is_set() and not shutdown.done()
        release.set()
        await asyncio.wait_for(shutdown, 5)
        assert len(attempts) == 3 and maximum == 1
        assert service._executor is None and service._refresh_executor is None

    try:
        asyncio.run(exercise())
    finally:
        release.set()


def test_cancelled_warmup_waits_for_actual_preparation_and_session_cleanup(tmp_path, monkeypatch):
    path, _ = _static(tmp_path)
    app = server.create_app(str(path))
    entered, release, closed = threading.Event(), threading.Event(), threading.Event()
    prepare = ProviderLoaderService.prepare
    close = RunRemoteLoader.close

    def blocked(*args):
        entered.set()
        assert release.wait(10)
        return prepare(*args)

    def tracked_close(loader):
        close(loader)
        closed.set()

    monkeypatch.setattr(ProviderLoaderService, "prepare", blocked)
    monkeypatch.setattr(RunRemoteLoader, "close", tracked_close)

    async def exercise():
        async def startup():
            async with app.router.lifespan_context(app):
                pytest.fail("Cancelled warmup yielded")

        task = asyncio.create_task(startup())
        assert await asyncio.to_thread(entered.wait, 5)
        assert (await asyncio.wait_for(_raw_request(app, query=b"token=wrong"), 2)).status_code == 401
        task.cancel()
        await asyncio.sleep(0)
        assert not task.done() and not closed.is_set()
        release.set()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, 5)
        assert closed.is_set()
        assert _service(app)._executor is None and _service(app)._refresh_executor is None

    try:
        asyncio.run(exercise())
    finally:
        release.set()


def test_shutdown_waits_for_cancelled_real_render_work(tmp_path, monkeypatch):
    path, _ = _static(tmp_path)
    app = server.create_app(str(path))
    entered, release, finished = threading.Event(), threading.Event(), threading.Event()
    render = PreparedArtifact.render

    def blocked(*args):
        entered.set()
        assert release.wait(10)
        try:
            return render(*args)
        finally:
            finished.set()

    monkeypatch.setattr(PreparedArtifact, "render", blocked)

    async def exercise():
        lifecycle = app.router.lifespan_context(app)
        await lifecycle.__aenter__()
        request = asyncio.create_task(_raw_request(app, query=_query().encode()))
        assert await asyncio.to_thread(entered.wait, 5)
        request.cancel()
        with pytest.raises(asyncio.CancelledError):
            await request
        shutdown = asyncio.create_task(lifecycle.__aexit__(None, None, None))
        await asyncio.sleep(0)
        assert not shutdown.done() and not finished.is_set()
        assert _service(app)._slots.acquire(blocking=False)
        _service(app)._slots.release()
        release.set()
        await asyncio.wait_for(shutdown, 5)
        assert finished.is_set()
        assert _service(app)._executor is None

    try:
        asyncio.run(exercise())
    finally:
        release.set()


def test_real_warm_http_has_no_source_io_decode_static_parse_or_workflow(tmp_path, monkeypatch):
    path, data = _static(tmp_path)
    dynamic = tmp_path / "dynamic"
    dynamic.mkdir()
    _, dynamic_data = _fixture(dynamic, "subio")
    data["provider"].extend([{**dynamic_data["provider"][0], "name": "dynamic", "file": "dynamic/nodes.yaml"}])
    data["artifact"].append({**dynamic_data["artifact"][0], "name": "dynamic.yaml", "providers": ["dynamic"]})
    data["ruleset"] = [{"name": "shared", "url": "https://synthetic.test/rules"}]
    _save(path, data)
    monkeypatch.setattr(RunRemoteLoader, "fetch", lambda *_args, **_kwargs: b"DOMAIN,example.test")

    def denied(*args, **kwargs):
        pytest.fail("HTTP reached resource loading, decoding, static parsing or WorkflowEngine")

    for target in (
        "subio_v2.workflow.engine.WorkflowEngine.__init__", "subio_v2.workflow.engine.WorkflowEngine.prepare",
        "subio_v2.workflow.publish.ArtifactPublisher.__init__",
        "subio_v2.workflow.uploader.GistBatchUploader.__init__",
    ):
        monkeypatch.setattr(target, denied)
    app = server.create_app(str(path))
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    running = server.uvicorn.Server(server.uvicorn.Config(
        app, host="127.0.0.1", port=port, access_log=False, log_config=None, log_level="critical"
    ))
    thread = threading.Thread(target=running.run, kwargs={"sockets": [listener]}, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 5
        while not running.started and thread.is_alive() and time.monotonic() < deadline:
            time.sleep(0.01)
        assert running.started

        with monkeypatch.context() as warmed:
            warmed.setattr(ProviderLoaderService, "_fetch_content", denied)
            warmed.setattr(ProviderLoaderService, "_decode_content", denied)
            warmed.setattr(ClashParser, "decode_source", denied)
            warmed.setattr(ClashParser, "parse_result", denied)
            warmed.setattr(SubioParser, "decode_source", denied)
            warmed.setattr(RunRemoteLoader, "__init__", denied)
            warmed.setattr(Path, "read_bytes", denied)
            warmed.setattr("builtins.open", denied)
            for target in (
                "subio_v2.workflow.rendering.prepare_resources", "subio_v2.rules.runtime.load_snippets",
                "subio_v2.rules.runtime.load_rulesets", "subio_v2.rules.parser.ClassicalRuleParser.parse_headless",
                "subio_v2.rules.parser.ClassicalRuleParser.parse_snippet",
                "jinja2.FileSystemLoader.get_source", "jinja2.FileSystemLoader.list_templates",
            ):
                warmed.setattr(target, denied)
            for route in ("out.yaml", "dynamic.yaml"):
                for credential in ("first", "second"):
                    query = urlencode({"token": TOKEN, "credential": credential, "url": "https://ignored.test"})
                    with urlopen(f"http://127.0.0.1:{port}/subscription/{route}?{query}", timeout=3) as response:
                        output = yaml.safe_load(response.read())
                    assert output["values"]["credential"] == credential
                    with closing(HTTPConnection("127.0.0.1", port, timeout=3)) as connection:
                        connection.request("HEAD", f"/subscription/{route}?{query}")
                        response = connection.getresponse()
                        assert response.status == 200 and response.read() == b""
                        assert int(response.getheader("Content-Length")) > 0
    finally:
        running.should_exit = True
        thread.join(10)
        listener.close()
    assert not thread.is_alive()


# --- Subscription usage & GET/HEAD representation parity ---


def _remote_fixture(tmp_path, monkeypatch, *, target="mihomo", info="upload=1;download=2;total=10;expire=0"):
    path, data = _fixture(tmp_path)
    data["provider"] = [{"name": "source", "type": "mihomo", "url": "https://example.test/source", "user_agent": "configured-agent"}]
    data["artifact"][0].update(type=target, on_duplicate_name="keep_first")
    if target == "sing-box":
        (tmp_path / "client.j2").write_text('{"outbounds": {{ nodes.outbounds() }}}')
    else:
        data["artifact"][0].pop("template")
    headers = {} if info is None else {"Subscription-Userinfo": info}
    headers.update({"ETag": "raw-header-canary", "Set-Cookie": "raw-header-canary", "Location": "https://example.test/raw-header-canary"})
    session = Session([Response(content=NODE_CONTENT, headers=headers)])
    monkeypatch.setattr("subio_v2.infrastructure.remote.requests.Session", lambda: session)
    return path, data, session


@pytest.mark.parametrize("target", ["mihomo", "sing-box"])
def test_actual_provider_aggregate_reaches_get_and_head_for_every_target(tmp_path, monkeypatch, target):
    path, data, session = _remote_fixture(tmp_path, monkeypatch, target=target)
    session.responses = iter([
        Response(content=NODE_CONTENT, headers={"Subscription-Userinfo": " upload=1.0; download=2e1; total=100; expire=0; unknown=raw-header-canary"}),
        Response(content=NODE_CONTENT, headers={"Subscription-Userinfo": "upload=3;download=4;total=0;expire=1700000000"}),
    ])
    data["provider"].extend([
        {**data["provider"][0], "name": "alias"},
        {"name": "second", "type": "mihomo", "url": "https://example.test/second"},
    ])
    data["artifact"][0]["providers"] = ["source", "alias", "second"]
    _save(path, data)
    app = server.create_app(str(path))
    with TestClient(app) as client:
        get = client.portal.call(_raw_request, app, b"/subscription/out.yaml", _query().encode())
        head = client.portal.call(_raw_request, app, b"/subscription/out.yaml", _query().encode(), "HEAD")
        assert get.status_code == head.status_code == 200
        assert get.content and head.content == b""
        assert head.headers == get.headers
        _headers(get)
        assert get.headers["subscription-userinfo"] == "upload=4; download=24; total=0; expire=1700000000"
        assert int(get.headers["content-length"]) == len(get.content)
        expected = _service(app)._snapshots["out.yaml"].artifact.render("out.yaml", {}).artifact_result.drafts[0].content
        assert get.content.decode() == expected
        assert "raw-header-canary" not in repr(get.headers)
        assert len(session.calls) == 2
    assert session.closed


@pytest.mark.parametrize("info,expected", [
    (None, None), ("unknown=raw-header-canary;upload=-1", None),
    ("upload=1;total=10;expire=0", "expire=0"),
    ("expire=1700000000", "expire=1700000000"),
])
def test_success_omits_unknown_usage_and_preserves_independent_expiry(tmp_path, monkeypatch, info, expected):
    path, data, _ = _remote_fixture(tmp_path, monkeypatch, info=info)
    _save(path, data)
    app = server.create_app(str(path))
    with TestClient(app) as client:
        for method in ("GET", "HEAD"):
            response = client.portal.call(_raw_request, app, b"/subscription/out.yaml", _query().encode(), method)
            assert response.status_code == 200
            assert response.headers.get("subscription-userinfo") == expected
            assert "raw-header-canary" not in repr(response.headers)
            assert "set-cookie" not in response.headers
            if method == "HEAD":
                assert response.content == b""
            else:
                assert response.content


def test_age_get_decrypts_and_head_keeps_usage_and_representation_length(tmp_path, monkeypatch):
    path, data, _ = _remote_fixture(tmp_path, monkeypatch)
    secret, public = age.generate_x25519_keypair()
    data["artifact"][0]["age_public_key"] = public
    _save(path, data)
    encrypt = age.encrypt_bytes
    ciphertexts = []

    def capture(*args, **kwargs):
        ciphertext = encrypt(*args, **kwargs)
        ciphertexts.append(ciphertext)
        return ciphertext

    monkeypatch.setattr(age, "encrypt_bytes", capture)
    app = server.create_app(str(path))
    with TestClient(app) as client:
        get = client.portal.call(_raw_request, app, b"/subscription/out.yaml", _query().encode())
        head = client.portal.call(_raw_request, app, b"/subscription/out.yaml", _query().encode(), "HEAD")
        assert get.status_code == head.status_code == 200
        assert get.content.startswith(b"-----BEGIN AGE ENCRYPTED FILE-----")
        assert head.content == b""
        assert {key: value for key, value in head.headers.items() if key != "content-length"} == {
            key: value for key, value in get.headers.items() if key != "content-length"
        }
        assert get.headers["subscription-userinfo"] == "upload=1; download=2; total=10; expire=0"
        assert len(ciphertexts) == 2
        assert int(get.headers["content-length"]) == len(ciphertexts[0]) == len(get.content)
        assert int(head.headers["content-length"]) == len(ciphertexts[1])
        decrypted = age.decrypt_bytes(get.content, secret)
        assert yaml.safe_load(decrypted)["proxies"][0]["name"] == "upstream"
        # Age padding can change length; freeze real ciphertext for fixture parity.
        monkeypatch.setattr(age, "encrypt_bytes", lambda *_args, **_kwargs: get.content)
        frozen_head = client.portal.call(_raw_request, app, b"/subscription/out.yaml", _query().encode(), "HEAD")
        assert frozen_head.content == b"" and frozen_head.headers == get.headers


@pytest.mark.parametrize("case,status", [
    ("encoding", 400), ("oversized", 413), ("token", 401), ("route", 404),
    ("parameter", 400), ("missing", 400), ("conversion", 422),
    ("not_ready", 503), ("expired", 503), ("busy", 503),
    ("template", 500), ("upstream", 502),
])
def test_raw_head_error_has_get_status_headers_and_zero_sent_bytes(tmp_path, monkeypatch, case, status):
    path, data = _fixture(tmp_path)
    data["provider"].extend([
        {"name": "usage", "type": "mihomo", "url": "https://example.test/usage"},
        {"name": "unready", "type": "mihomo", "file": "absent.yaml"},
    ])
    data["artifact"][0]["providers"].append("usage")
    data["artifact"].append({"name": "unready.yaml", "type": "mihomo", "providers": ["unready"]})
    if case == "conversion":
        data["artifact"][0]["params"]["port"]["min"] = 0
    if case == "template":
        (tmp_path / "client.j2").write_text("{{ unknown_callable() }}")
    _save(path, data)
    session = Session([Response(content=NODE_CONTENT, headers={"Subscription-Userinfo": "upload=1;download=2;total=10"})])
    monkeypatch.setattr("subio_v2.infrastructure.remote.requests.Session", lambda: session)
    clock = _clock(monkeypatch)
    app = server.create_app(str(path), refresh_interval=10, max_snapshot_age=30)
    with TestClient(app) as client:
        service = _service(app)
        route, query = b"/subscription/out.yaml", _query().encode()
        if case == "encoding":
            query = b"%"
        elif case == "oversized":
            query = b"x" * 8193
        elif case == "token":
            query = b""
        elif case == "route":
            route = b"/subscription/unknown"
        elif case == "parameter":
            query = _query(port="bad").encode()
        elif case == "missing":
            query = ("token=" + TOKEN).encode()
        elif case == "conversion":
            query = _query(port="0").encode()
        elif case == "not_ready":
            route = b"/subscription/unready.yaml"
        elif case == "expired":
            clock.now = 30
        elif case == "busy":
            for _ in range(4):
                assert service._slots.acquire(blocking=False)
        elif case == "upstream":
            def fail(*args):
                raise RemoteLoadError("upstream-exception-canary")
            monkeypatch.setattr(PreparedArtifact, "render", fail)
        try:
            get = client.portal.call(_raw_request, app, route, query)
            head = client.portal.call(_raw_request, app, route, query, "HEAD")
            assert get.status_code == head.status_code == status
            assert head.content == b"" and get.content
            assert head.headers == get.headers
            assert int(head.headers["content-length"]) == len(get.content)
            assert "subscription-userinfo" not in get.headers
            assert "upstream-exception-canary" not in get.content.decode()
            _headers(head)
        finally:
            if case == "busy":
                for _ in range(4):
                    service._slots.release()


# --- Refresh task teardown & initial snapshot expiry ---


@pytest.mark.parametrize("failure", ["cancelled", "failed", "shutdown-cancelled"])
@pytest.mark.parametrize("worker_kind", ["render", "refresh"])
def test_failed_refresh_task_still_drains_workers_and_clears_state(tmp_path, monkeypatch, failure, worker_kind):
    path, _ = _static(tmp_path)
    app = server.create_app(str(path))
    service = _service(app)
    release = threading.Event()
    started = threading.Event()
    finished = threading.Event()

    def work():
        started.set()
        assert release.wait(timeout=5)
        finished.set()

    async def exercise():
        lifecycle = service.lifespan(app)
        await lifecycle.__aenter__()
        render, refresh = service._executor, service._refresh_executor
        (render if worker_kind == "render" else refresh).submit(work)
        while not started.is_set():
            await asyncio.sleep(0)
        service._refresh_task.cancel()
        try:
            await service._refresh_task
        except asyncio.CancelledError:
            pass
        if failure == "failed":
            async def failed():
                raise ValueError("synthetic failure")
            service._refresh_task = asyncio.create_task(failed())
            await asyncio.sleep(0)
        exiting = asyncio.create_task(lifecycle.__aexit__(None, None, None))
        try:
            # Let cleanup reach the worker wait before releasing the barrier.
            for _ in range(20):
                await asyncio.sleep(0)
            assert not exiting.done()
            if failure == "shutdown-cancelled":
                exiting.cancel()
                for _ in range(20):
                    await asyncio.sleep(0)
                assert not exiting.done()
            release.set()
            expected = ValueError if failure == "failed" else asyncio.CancelledError
            with pytest.raises(expected):
                await asyncio.wait_for(exiting, timeout=5)
            assert finished.is_set()
            assert render._shutdown and refresh._shutdown
            assert service._executor is None and service._refresh_executor is None
            assert not service._snapshots
        finally:
            release.set()
            render.shutdown(wait=True)
            refresh.shutdown(wait=True)
            if exiting.done():
                try:
                    exiting.result()
                except BaseException:
                    pass

    asyncio.run(exercise())


def test_expired_initial_snapshot_cannot_start_service(tmp_path, monkeypatch):
    path, _ = _static(tmp_path)
    app = server.create_app(str(path), refresh_interval=1, max_snapshot_age=1)
    service = _service(app)
    prepare = service._prepare_attempt

    def expired():
        _, prepared = prepare()
        return time.monotonic() - 2, prepared

    monkeypatch.setattr(service, "_prepare_attempt", expired)

    async def exercise():
        async with service.lifespan(app):
            pytest.fail("Expired initial snapshots started the service")

    with pytest.raises(server.ServerPreparationError):
        asyncio.run(exercise())
    assert service._executor is None and service._refresh_executor is None
    assert not service._snapshots
