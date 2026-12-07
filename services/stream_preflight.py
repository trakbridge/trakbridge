# ABOUTME: Checks whether a stream's plugin can be created before it starts,
# ABOUTME: and records the reason on the stream when it can't.
"""Stream preflight checks.

A stream whose plugin can't be created (the plugin was refused at load
time, isn't installed, or rejects the stored config) fails deep inside
the stream worker, where only a log line records why. These helpers
find the reason up front, so Start, Restart and startup can show it.
"""

import logging
from typing import Optional

from database import db
from models.stream import Stream
from utils.app_helpers import get_plugin_manager

logger = logging.getLogger(__name__)


def plugin_failure_reason(stream: Stream) -> Optional[str]:
    """Return why this stream's plugin can't be created, or None if it can."""
    return get_plugin_manager().describe_plugin_failure(
        stream.plugin_type, stream.get_plugin_config()
    )


def record_start_failure(stream: Stream, reason: str) -> None:
    """Log a stream that can't start and store the reason in last_error."""
    logger.warning(f"Stream {stream.id} ({stream.name}) cannot start: {reason}")
    stream.last_error = reason
    db.session.commit()


def audit_stream_plugins() -> int:
    """
    Check every stream's plugin and config, active or not.

    Each stream that can't start is logged and gets the reason in
    last_error. Returns the number of streams flagged.
    """
    flagged = 0
    for stream in Stream.query.order_by(Stream.id).all():
        reason = plugin_failure_reason(stream)
        if reason:
            record_start_failure(stream, reason)
            flagged += 1
    if flagged:
        logger.warning(
            f"{flagged} stream(s) cannot start; see the reasons above or "
            "each stream's Last Error"
        )
    return flagged
