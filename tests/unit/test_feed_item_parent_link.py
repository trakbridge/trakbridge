"""
ABOUTME: Feed item CoT tests for issue #37
ABOUTME: Feed items carry no takv element and link to the bridge identity with p-p
"""

import platform
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest
from lxml import etree

from services.cot_service_integration import QueuedCOTService


def _server(**overrides):
    values = dict(
        id=1,
        name="Test Server",
        identity_enabled=True,
        identity_callsign="TrakBridge-Test",
        identity_location_mgrs=None,
        identity_uid_suffix="123456",
    )
    values.update(overrides)
    return SimpleNamespace(**values)


async def _feed_event():
    locations = [
        {
            "uid": "deepstate-14839c820ae6ff1a",
            "name": "110th Separate Motorized Rifle Brigade",
            "lat": 48.3419824,
            "lon": 37.3788825,
            "description": "Source: Deepstate OSINT",
            "timestamp": datetime(2026, 12, 1, 9, 58, 12, tzinfo=timezone.utc),
        }
    ]
    return await QueuedCOTService._create_pytak_events(locations, "a-h-G-U-C-I-M", 300)


@pytest.mark.asyncio
async def test_feed_item_has_no_takv():
    events = await _feed_event()
    root = etree.fromstring(events[0])
    assert root.find("detail/takv") is None


@pytest.mark.asyncio
async def test_parent_link_points_to_identity():
    events = await _feed_event()
    linked = QueuedCOTService.add_parent_link(events, _server())
    root = etree.fromstring(linked[0])
    link = root.find("detail/link")
    assert link is not None
    assert link.get("relation") == "p-p"
    assert link.get("uid") == "trakbridge-Test-Server-123456"
    assert link.get("parent_callsign") == "TrakBridge-Test"
    assert link.get("type") == "b-t-c-v"
    assert link.get("production_time") == root.get("time")
    # the rest of the item is untouched
    assert root.find("detail/contact").get("callsign").startswith("110th")


@pytest.mark.asyncio
async def test_parent_link_type_follows_identity_location():
    events = await _feed_event()
    linked = QueuedCOTService.add_parent_link(
        events, _server(identity_location_mgrs="38SMB4484")
    )
    link = etree.fromstring(linked[0]).find("detail/link")
    assert link.get("type") == "a-f-G-U-C"


@pytest.mark.asyncio
async def test_no_link_when_identity_disabled_or_without_callsign():
    events = await _feed_event()
    assert (
        QueuedCOTService.add_parent_link(events, _server(identity_enabled=False))
        == events
    )
    assert (
        QueuedCOTService.add_parent_link(events, _server(identity_callsign=""))
        == events
    )


@pytest.mark.asyncio
async def test_existing_p_p_link_is_kept():
    events = await _feed_event()
    root = etree.fromstring(events[0])
    existing = etree.Element("link", uid="other", relation="p-p")
    root.find("detail").insert(0, existing)
    event = etree.tostring(root)
    linked = QueuedCOTService.add_parent_link([event], _server())
    assert linked == [event]


def test_identity_heartbeat_reports_real_os():
    xml = QueuedCOTService._generate_trakbridge_identity_cot(_server())
    takv = etree.fromstring(xml).find("detail/takv")
    assert takv is not None
    assert takv.get("os") == (platform.system() or "Linux")
    assert takv.get("os") != "34"
