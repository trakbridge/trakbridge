# ABOUTME: Regression tests for cleanup_spec 3.6: custom CoT attribute values
# ABOUTME: and names from plugin data are length-limited before reaching XML.
"""cleanup_spec.md 3.6 — custom CoT attribute length limits.

Plugins can attach ``custom_cot_attrib`` to a location; some (e.g.
liveuamap) build it from external API data. Text, attribute values and
element/attribute names were copied into the CoT XML with no length
limit. Oversized values are now dropped (not truncated: a cut-off icon
path or symbol code would be silently wrong) with a warning, and the
rest of the event is still produced.

Tests go through the real ``_create_pytak_events`` path.
"""

import logging

import pytest
from lxml import etree

import services.cot_service_integration as csi
from services.cot_service_integration import QueuedCOTService

LIMIT = csi.MAX_COT_ATTRIB_LENGTH
NAME_LIMIT = csi.MAX_COT_ATTRIB_NAME_LENGTH
BIG = "A" * (LIMIT + 1)


async def _event(custom):
    locations = [{
        "name": "Limit Test", "lat": 1.0, "lon": 2.0, "uid": "LIMIT-1",
        "custom_cot_attrib": custom,
    }]
    events = await QueuedCOTService._create_pytak_events(
        locations, "a-f-G", 300, "stream"
    )
    assert len(events) == 1
    return etree.fromstring(events[0])


def _warnings(caplog):
    return [
        r.getMessage() for r in caplog.records
        if r.levelno == logging.WARNING and "exceeds" in r.getMessage()
    ]


class TestValueLimits:
    async def test_oversized_text_dropped_rest_kept(self, caplog):
        with caplog.at_level(logging.WARNING):
            root = await _event({"detail": {
                "__milsym": {"_text": BIG},
                "usericon": {"_attributes": {"iconsetpath": "ok/icon.png"}},
            }})
        detail = root.find("detail")
        assert detail.find("__milsym").text is None
        assert detail.find("usericon").get("iconsetpath") == "ok/icon.png"
        assert root.find("point") is not None
        assert any("__milsym" in m for m in _warnings(caplog))

    async def test_oversized_attribute_value_dropped(self, caplog):
        with caplog.at_level(logging.WARNING):
            root = await _event({"detail": {"usericon": {"_attributes": {
                "iconsetpath": BIG, "color": "-1",
            }}}})
        icon = root.find("detail").find("usericon")
        assert icon.get("iconsetpath") is None
        assert icon.get("color") == "-1"
        assert any("iconsetpath" in m for m in _warnings(caplog))

    async def test_oversized_event_attribute_dropped(self, caplog):
        with caplog.at_level(logging.WARNING):
            root = await _event({"event": {"_attributes": {
                "access": BIG, "qos": "1-r-c",
            }}})
        assert root.get("access") is None
        assert root.get("qos") == "1-r-c"
        assert any("access" in m for m in _warnings(caplog))

    async def test_oversized_subelement_values_dropped(self, caplog):
        with caplog.at_level(logging.WARNING):
            root = await _event({"detail": {"link": {
                "plain": BIG,
                "wrapped": {"_text": BIG},
                "fine": "small",
            }}})
        link = root.find("detail").find("link")
        assert link.find("plain").text is None
        assert link.find("wrapped").text is None
        assert link.find("fine").text == "small"
        assert len(_warnings(caplog)) == 2

    async def test_oversized_string_element_dropped(self, caplog):
        with caplog.at_level(logging.WARNING):
            root = await _event({"detail": {"note": BIG}})
        assert root.find("detail").find("note").text is None
        assert len(_warnings(caplog)) == 1

    async def test_value_at_limit_is_kept(self, caplog):
        exact = "B" * LIMIT
        with caplog.at_level(logging.WARNING):
            root = await _event({"detail": {"__milsym": {"_text": exact}}})
        assert root.find("detail").find("__milsym").text == exact
        assert _warnings(caplog) == []


class TestNameLimits:
    async def test_oversized_element_name_rejected(self, caplog):
        long_name = "x" * (NAME_LIMIT + 1)
        with caplog.at_level(logging.WARNING):
            root = await _event({"detail": {
                long_name: {"_text": "v"}, "kept": {"_text": "v"},
            }})
        detail = root.find("detail")
        assert detail.find(long_name) is None
        assert detail.find("kept").text == "v"

    async def test_oversized_attribute_name_rejected(self):
        long_name = "a" * (NAME_LIMIT + 1)
        root = await _event({"detail": {"usericon": {"_attributes": {
            long_name: "v", "color": "-1",
        }}}})
        icon = root.find("detail").find("usericon")
        assert icon.get(long_name) is None
        assert icon.get("color") == "-1"

    async def test_oversized_event_attribute_name_rejected(self):
        long_name = "e" * (NAME_LIMIT + 1)
        root = await _event({"event": {"_attributes": {
            long_name: "v", "qos": "1-r-c",
        }}})
        assert root.get(long_name) is None
        assert root.get("qos") == "1-r-c"
