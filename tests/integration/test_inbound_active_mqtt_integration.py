# ABOUTME: Integration test for InboundActive's MQTT transport against real mosquitto.
# ABOUTME: Verifies connect, subscribe, and message receipt through paho callbacks.
import asyncio
import json
import logging

import pytest

from plugins.inbound_active import InboundActive
from tests.integration.test_outbound_mqtt_integration import (  # noqa: F401
    mqtt_broker,
)

TOPIC = "trakbridge/inbound/integration"


async def _wait_until(predicate, timeout: float = 5.0):
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while not predicate():
        if loop.time() >= deadline:
            return False
        await asyncio.sleep(0.05)
    return True


def _publish(port: int, payload: dict):
    import paho.mqtt.client as paho_mqtt
    import paho.mqtt.publish as publish

    publish.single(
        TOPIC,
        json.dumps(payload),
        hostname="127.0.0.1",
        port=port,
        client_id="inbound-integration-publisher",
        protocol=paho_mqtt.MQTTv311,
    )


@pytest.mark.asyncio
async def test_receives_message_from_real_broker(mqtt_broker, caplog):  # noqa: F811
    plugin = InboundActive({
        "transport": "mqtt",
        "source_url": f"mqtt://127.0.0.1:{mqtt_broker.port}",
        "mqtt_client_id": "inbound-integration",
        "mqtt_subscribe_topic": TOPIC,
        "lat_field": "lat",
        "lon_field": "lon",
        "uid_field": "uid",
        "callsign_field": "callsign",
        "cot_type": "a-f-G-U-C",
        "cot_stale_time": 300,
    })
    try:
        await plugin.start()
        assert await _wait_until(lambda: plugin._mqtt_connected), (
            "plugin never reported a successful CONNACK"
        )
        # Give the SUBSCRIBE sent from on_connect time to reach the broker
        await asyncio.sleep(0.3)

        with caplog.at_level(logging.WARNING):
            await asyncio.to_thread(
                _publish,
                mqtt_broker.port,
                {"lat": 38.897, "lon": -77.036, "uid": "INBOUND-1",
                 "callsign": "IN-1"},
            )
            assert await _wait_until(
                lambda: plugin._messages_received == 1
            ), "message published to the broker never reached the plugin"

        assert plugin._messages_failed == 0
        # No stream is attached in this test, so the plugin is expected
        # to stop after parsing and say so.
        assert "no stream context" in caplog.text
    finally:
        await plugin.cleanup()
    assert plugin._mqtt_connected is False
