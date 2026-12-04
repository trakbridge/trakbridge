# ABOUTME: Regression tests for cleanup_spec 2.4/2.5: bounded drop-oldest RX
# ABOUTME: routing pool, and a TTL + invalidation cache for stream lookups.
"""cleanup_spec.md 2.4 and 2.5 — RX routing under load.

2.4: ``_rx_worker`` spawned one unreferenced ``asyncio.create_task`` per
received CoT message. Nothing bounded how many could be in flight (each
can take up to the 10s plugin timeout), and unreferenced tasks can be
garbage-collected before they finish. Routing now runs on a fixed pool
of workers fed by a bounded per-connection buffer; when the buffer is
full the *oldest* waiting message is dropped and counted, because for
live positions the newest data matters most.

2.5: ``_route_cot_to_plugins`` ran a synchronous ``Stream`` query on the
event loop for every received message. Stream lookups are now cached
per TAK server: cleared by ``invalidate_plugin_cache`` (called on stream
create/update/delete) and expired after a short TTL as a safety net.

The RX tests drive ``_rx_worker`` with a real ``asyncio.StreamReader``.
The cache tests use real Stream/TakServer rows and count real SQL
statements with a SQLAlchemy engine event.
"""

import asyncio
import logging
from unittest.mock import patch

import pytest
from sqlalchemy import event

import services.cot_service_integration as csi
from services.cot_service import reset_cot_service
from services.cot_service_integration import QueuedCOTService


def _cot(i: int) -> bytes:
    return (
        f'<event uid="rx-{i}" type="a-f-G"><point lat="1" lon="2"/></event>'
    ).encode()


async def _wait_until(predicate, timeout: float = 3.0):
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while not predicate():
        if loop.time() >= deadline:
            raise AssertionError("condition not met in time")
        await asyncio.sleep(0.01)


def _pool_tasks():
    return [
        t for t in asyncio.all_tasks()
        if t.get_name().startswith("rx-route-") and not t.done()
    ]


@pytest.fixture(autouse=True)
def _reset_singleton():
    reset_cot_service()
    yield
    reset_cot_service()


@pytest.fixture
def service():
    with (
        patch("services.cot_service_integration.get_queue_manager"),
        patch("services.cot_service_integration.get_queue_monitoring_service"),
    ):
        svc = QueuedCOTService(_bypass_singleton_check=True)
    svc._running = True
    return svc


@pytest.fixture
def small_pool(monkeypatch):
    monkeypatch.setattr(csi, "RX_ROUTING_WORKERS", 2)
    monkeypatch.setattr(csi, "RX_ROUTING_BUFFER_SIZE", 3)
    monkeypatch.setattr(csi, "RX_ROUTING_DRAIN_SECONDS", 2.0)


# ===========================================================================
# 2.4 bounded routing pool
# ===========================================================================


class TestRxRoutingPool:
    async def test_bounded_workers_and_drop_oldest(
        self, service, small_pool, caplog
    ):
        release = asyncio.Event()
        in_flight = 0
        max_in_flight = 0
        routed = []

        async def blocking_route(cot_xml, tak_server_id):
            nonlocal in_flight, max_in_flight
            in_flight += 1
            max_in_flight = max(max_in_flight, in_flight)
            await release.wait()
            routed.append(cot_xml)
            in_flight -= 1

        service._route_cot_to_plugins = blocking_route
        reader = asyncio.StreamReader()
        rx = asyncio.create_task(service._rx_worker(1, reader))

        # Two messages occupy both workers
        reader.feed_data(_cot(0) + _cot(1))
        await _wait_until(lambda: in_flight == 2)

        # Five more: three fill the buffer, the last two push out the
        # two oldest waiting messages (2 and 3).
        with caplog.at_level(logging.WARNING):
            reader.feed_data(b"".join(_cot(i) for i in range(2, 7)))
            await _wait_until(lambda: service._rx_dropped.get(1) == 2)

        assert max_in_flight == 2
        assert service.get_worker_status(1)["rx_messages_dropped"] == 2
        assert "dropped" in caplog.text and "TAK server 1" in caplog.text

        release.set()
        reader.feed_eof()
        await asyncio.wait_for(rx, timeout=5)

        assert max_in_flight == 2
        assert sorted(routed) == sorted(
            [_cot(0), _cot(1), _cot(4), _cot(5), _cot(6)]
        )
        assert _pool_tasks() == []

    async def test_clean_close_drains_buffered_messages(
        self, service, small_pool
    ):
        routed = []

        async def route(cot_xml, tak_server_id):
            await asyncio.sleep(0.01)
            routed.append(cot_xml)

        service._route_cot_to_plugins = route
        reader = asyncio.StreamReader()
        # One read delivers the whole burst before any worker runs, so it
        # must fit in the (test-sized) buffer of 3 to avoid drop-oldest.
        reader.feed_data(b"".join(_cot(i) for i in range(3)))
        reader.feed_eof()

        await asyncio.wait_for(service._rx_worker(1, reader), timeout=5)

        assert sorted(routed) == sorted(_cot(i) for i in range(3))
        assert service._rx_dropped.get(1, 0) == 0
        assert _pool_tasks() == []

    async def test_cancel_stops_pool_without_waiting_to_drain(
        self, service, small_pool
    ):
        started = asyncio.Event()

        async def stuck_route(cot_xml, tak_server_id):
            started.set()
            await asyncio.sleep(60)

        service._route_cot_to_plugins = stuck_route
        reader = asyncio.StreamReader()
        rx = asyncio.create_task(service._rx_worker(1, reader))
        reader.feed_data(_cot(0) + _cot(1) + _cot(2))
        await asyncio.wait_for(started.wait(), timeout=2)

        rx.cancel()
        # Well under the 2s drain window: cancellation must not wait
        await asyncio.wait_for(
            asyncio.gather(rx, return_exceptions=True), timeout=0.5
        )
        assert _pool_tasks() == []

    async def test_routing_error_does_not_kill_worker(
        self, service, small_pool, caplog
    ):
        routed = []

        async def flaky_route(cot_xml, tak_server_id):
            if cot_xml == _cot(0):
                raise RuntimeError("plugin exploded")
            routed.append(cot_xml)

        service._route_cot_to_plugins = flaky_route
        reader = asyncio.StreamReader()
        reader.feed_data(b"".join(_cot(i) for i in range(3)))
        reader.feed_eof()

        with caplog.at_level(logging.ERROR):
            await asyncio.wait_for(service._rx_worker(1, reader), timeout=5)

        assert sorted(routed) == sorted([_cot(1), _cot(2)])
        assert "plugin exploded" in caplog.text


# ===========================================================================
# 2.5 stream lookup cache
# ===========================================================================


@pytest.fixture
def routing_db(app, db_session, monkeypatch):
    """Real TAK server + streams, visible to the service's app context."""
    import app as flask_app_module
    from models.stream import Stream
    from models.tak_server import TakServer

    monkeypatch.setattr(flask_app_module, "app", app)

    server = TakServer(
        name="Routing TAK", host="tak.example.com", port=8089, protocol="tls"
    )
    db_session.add(server)
    db_session.commit()

    legacy = Stream(
        name="Legacy FK stream", plugin_type="garmin",
        tak_server_id=server.id, is_active=True,
    )
    junction = Stream(
        name="Junction stream", plugin_type="spot", is_active=True,
    )
    junction.tak_servers.append(server)
    other = Stream(name="Unrelated stream", plugin_type="garmin")
    db_session.add_all([legacy, junction, other])
    db_session.commit()
    return {"server": server, "legacy": legacy, "junction": junction}


@pytest.fixture
def stream_queries(app):
    """Count SELECTs against the streams table."""
    from database import db

    with app.app_context():
        engine = db.engine
    count = {"n": 0}

    def _before(conn, cursor, statement, params, context, executemany):
        if statement.lstrip().upper().startswith("SELECT") and (
            "FROM streams" in statement
        ):
            count["n"] += 1

    event.listen(engine, "before_cursor_execute", _before)
    yield count
    event.remove(engine, "before_cursor_execute", _before)


class TestStreamRouteCache:
    async def test_lookup_finds_legacy_and_junction_streams(
        self, service, routing_db
    ):
        routes = await service._get_stream_routes(routing_db["server"].id)
        names = {r.name for r in routes}
        assert names == {"Legacy FK stream", "Junction stream"}

    async def test_second_lookup_within_ttl_hits_cache(
        self, service, routing_db, stream_queries
    ):
        server_id = routing_db["server"].id
        await service._get_stream_routes(server_id)
        first = stream_queries["n"]
        assert first >= 1

        for _ in range(5):
            await service._get_stream_routes(server_id)
        assert stream_queries["n"] == first

    async def test_invalidation_forces_fresh_lookup(
        self, service, routing_db, db_session, stream_queries
    ):
        server_id = routing_db["server"].id
        routes = await service._get_stream_routes(server_id)
        assert all(r.is_active for r in routes)

        routing_db["legacy"].is_active = False
        db_session.commit()
        await service.invalidate_plugin_cache(routing_db["legacy"].id)

        before = stream_queries["n"]
        routes = await service._get_stream_routes(server_id)
        assert stream_queries["n"] > before
        by_name = {r.name: r for r in routes}
        assert by_name["Legacy FK stream"].is_active is False

    async def test_ttl_expiry_forces_fresh_lookup(
        self, service, routing_db, stream_queries, monkeypatch
    ):
        monkeypatch.setattr(csi, "STREAM_ROUTE_CACHE_TTL_SECONDS", 0.05)
        server_id = routing_db["server"].id
        await service._get_stream_routes(server_id)
        before = stream_queries["n"]

        await asyncio.sleep(0.1)
        await service._get_stream_routes(server_id)
        assert stream_queries["n"] > before

    def test_sync_invalidation_without_loop_clears_cache(self, service):
        """The no-event-loop fallback must also drop cached lookups."""
        service.loop = None
        service._stream_route_cache[1] = (0.0, [])
        service.invalidate_plugin_cache_sync(stream_id=42)
        assert service._stream_route_cache == {}


# ===========================================================================
# Plugin creation under concurrent routing workers
# ===========================================================================


class TestConcurrentPluginCreation:
    async def test_plugin_created_and_started_once_before_use(self, service):
        from unittest.mock import Mock

        from plugins.base_plugin import BaseOutputPlugin

        start_gate = asyncio.Event()
        events = []

        plugin = Mock(spec=BaseOutputPlugin)

        async def slow_start():
            events.append("start-begin")
            await start_gate.wait()
            events.append("start-end")

        async def handle(cot_xml, tak_server_id):
            events.append("handle")

        plugin.start = slow_start
        plugin.handle_cot_message = handle

        stream = Mock()
        stream.id = 7
        stream.name = "concurrent"
        stream.plugin_type = "mqtt_output"
        stream.is_active = True

        with (
            patch("models.stream.Stream") as stream_cls,
            patch("sqlalchemy.or_"),
            patch("plugins.plugin_manager.get_plugin_manager") as pm,
        ):
            stream_cls.query.filter.return_value.all.return_value = [stream]
            stream_cls.query.filter_by.return_value.first.return_value = stream
            pm.return_value.get_plugin.return_value = plugin

            first = asyncio.create_task(
                service._route_cot_to_plugins(_cot(0), 1)
            )
            second = asyncio.create_task(
                service._route_cot_to_plugins(_cot(1), 1)
            )
            await _wait_until(lambda: "start-begin" in events)
            await asyncio.sleep(0.05)  # second worker is now waiting
            assert "handle" not in events

            start_gate.set()
            await asyncio.wait_for(asyncio.gather(first, second), timeout=5)

        assert pm.return_value.get_plugin.call_count == 1
        assert events == ["start-begin", "start-end", "handle", "handle"]
        assert service._output_plugin_cache[7] is plugin
