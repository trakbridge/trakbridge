"""
ABOUTME: Integration layer for COT service to use the new queue management system
ABOUTME: providing optimized performance while maintaining backward compatibility

File: services/cot_service_integration.py

Description:
    Integration layer that updates the COT service to use the new dedicated
    queue management and monitoring services. This provides better separation
    of concerns, improved performance monitoring, and enhanced queue operations
    while maintaining full backward compatibility.

Key features:
    - Integration with dedicated QueueManager service
    - Enhanced monitoring through QueueMonitoringService
    - Optimized batch transmission using queue manager
    - Configuration change detection and handling
    - Performance optimization while maintaining test compliance
    - Comprehensive logging and metrics collection

Author: TrakBridge Development Team
Created: 2025-09-17
"""

import asyncio
import logging
import math
import os
import platform as _platform
import re
import secrets
import ssl
import tempfile
import time
import yaml
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional, Tuple
from defusedxml import ElementTree as DefusedET
from lxml import etree
from services.circuit_breaker import CircuitOpenError
from services.logging_service import get_module_logger
from services.queue_manager import get_queue_manager, reset_queue_manager
from services.queue_monitoring import get_queue_monitoring_service
from services.device_state_manager import DeviceStateManager

# Cryptography imports for P12 certificate handling
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs12


class _StreamRoute:
    """
    Plain-value snapshot of a stream that receives CoT from a TAK server.

    Cached per TAK server so the RX path does not query the database for
    every received message. Holds no ORM state, so it is safe to keep
    across app contexts and sessions.
    """

    __slots__ = ("id", "name", "plugin_type", "is_active")

    def __init__(self, id: int, name: str, plugin_type: str, is_active: bool):
        self.id = id
        self.name = name
        self.plugin_type = plugin_type
        self.is_active = is_active


class _TxSummary:
    """
    Rolling per-TAK-server TX stats at two cadences.

    The TX loop calls record() for every forwarded event (cheap), then
    should_flush() each iteration. When true, render() produces a one-line
    summary suitable for DEBUG and reset() folds the window into the rollup
    accumulators and rearms the window. should_flush_rollup()/render_rollup()
    provide the lower-frequency INFO summary so steady-state transmission
    does not produce a log line every window. record() also flags
    resumed_after_silence when transmission restarts after a quiet period
    of at least the rollup interval.
    """

    _CALLSIGN_DISPLAY_CAP = 8

    def __init__(
        self,
        interval_seconds: float = 30.0,
        max_events: int = 100,
        rollup_interval_seconds: float = 600.0,
        now=None,
    ):
        import time as _time

        self._now = now or _time.monotonic
        self._interval = interval_seconds
        self._max_events = max_events
        self._window_start = self._now()
        self.event_count = 0
        self.callsigns: set = set()
        self._rollup_interval = rollup_interval_seconds
        self._rollup_start = self._now()
        self.rollup_event_count = 0
        self.rollup_callsigns: set = set()
        self._last_record: Optional[float] = None
        self.resumed_after_silence = False

    def record(self, callsign: str) -> None:
        now = self._now()
        if (
            self._last_record is not None
            and (now - self._last_record) >= self._rollup_interval
        ):
            self.resumed_after_silence = True
        self._last_record = now
        self.event_count += 1
        if callsign:
            self.callsigns.add(callsign)

    def should_flush(self) -> bool:
        if self.event_count == 0:
            return False
        if self.event_count >= self._max_events:
            return True
        return (self._now() - self._window_start) >= self._interval

    @classmethod
    def _format_callsigns(cls, callsigns: set) -> str:
        callsigns_sorted = sorted(callsigns)
        if len(callsigns_sorted) <= cls._CALLSIGN_DISPLAY_CAP:
            return ", ".join(callsigns_sorted)
        head = ", ".join(callsigns_sorted[: cls._CALLSIGN_DISPLAY_CAP])
        remaining = len(callsigns_sorted) - cls._CALLSIGN_DISPLAY_CAP
        return f"{head} (+{remaining} more)"

    def render(self, duration_seconds: float) -> str:
        return (
            f"{self.event_count} events in {duration_seconds:.0f}s "
            f"from {len(self.callsigns)} unique "
            f"[{self._format_callsigns(self.callsigns)}]"
        )

    def window_seconds(self) -> float:
        return self._now() - self._window_start

    def reset(self) -> None:
        # Fold the window into the rollup so the periodic INFO summary
        # covers everything the DEBUG windows reported.
        self.rollup_event_count += self.event_count
        self.rollup_callsigns |= self.callsigns
        self.event_count = 0
        self.callsigns = set()
        self._window_start = self._now()

    def should_flush_rollup(self) -> bool:
        if self.rollup_event_count == 0:
            return False
        return (self._now() - self._rollup_start) >= self._rollup_interval

    def render_rollup(self) -> str:
        duration = self._now() - self._rollup_start
        return (
            f"{self.rollup_event_count} events "
            f"from {len(self.rollup_callsigns)} unique "
            f"in last {duration:.0f}s "
            f"[{self._format_callsigns(self.rollup_callsigns)}]"
        )

    def reset_rollup(self) -> None:
        self.rollup_event_count = 0
        self.rollup_callsigns = set()
        self._rollup_start = self._now()


def _extract_callsign(event: bytes) -> str:
    """Return the contact callsign (or uid fallback) from a CoT event, or ''."""
    try:
        from defusedxml import ElementTree as DefusedET

        root = DefusedET.fromstring(event)
    except Exception:
        return ""
    contact = root.find("./detail/contact")
    if contact is not None and contact.get("callsign"):
        return contact.get("callsign")
    return root.get("uid") or ""


def _summarise_cot_for_log(event: bytes) -> str:
    """
    Build a concise one-line summary of a CoT event for INFO-level logs.

    Format: "callsign (platform) @ ip" — falls back gracefully when fields
    are missing or the payload is malformed (logging must never raise).
    The full payload is intended to be logged separately at DEBUG.
    """
    try:
        from defusedxml import ElementTree as DefusedET

        root = DefusedET.fromstring(event)
    except Exception:
        return f"<unparseable {len(event)}B>"

    def _attr(xpath, name):
        node = root.find(xpath)
        return node.get(name) if node is not None else None

    callsign = _attr("./detail/contact", "callsign") or root.get("uid") or "?"
    platform = _attr("./detail/takv", "platform")
    endpoint = _attr("./detail/contact", "endpoint")

    # ATAK endpoint format is "ip:port:proto". TrakBridge's own identity CoT
    # uses "*:-1:stcp" which is a self-marker and not a real address.
    ip = None
    if endpoint and not endpoint.startswith("*:"):
        ip = endpoint.split(":", 1)[0]

    parts = [callsign]
    if platform:
        parts.append(f"({platform})")
    if ip:
        parts.append(f"@ {ip}")
    return " ".join(parts)


# PyTAK imports
try:
    import pytak

    PYTAK_AVAILABLE = True
except ImportError:
    PYTAK_AVAILABLE = False
    # Note: logger not yet initialized at module level

logger = get_module_logger(__name__)

# Health probes that exceed this many seconds log a WARNING with a
# per-phase breakdown (db/config/connect/cleanup) for field diagnosis.
SLOW_PROBE_WARN_SECONDS = 5.0

# RX routing: CoT received from a TAK server is routed to output plugins
# by a fixed pool of workers per connection, fed by a bounded buffer.
# When the buffer is full the oldest waiting message is dropped (newest
# positions matter most) and counted.
RX_ROUTING_WORKERS = 8
RX_ROUTING_BUFFER_SIZE = 1000
# On a clean connection close, how long buffered messages may take to
# finish routing before the pool is stopped.
RX_ROUTING_DRAIN_SECONDS = 5.0
# Minimum spacing between "dropped messages" warnings per connection.
RX_DROP_WARN_INTERVAL_SECONDS = 60.0

# Streams routed for each TAK server are cached for this long. Stream
# create/update/delete also clears the cache via invalidate_plugin_cache.
STREAM_ROUTE_CACHE_TTL_SECONDS = 10.0

# Custom CoT attributes come from plugin (sometimes external) data. Values
# and names longer than these are dropped, with a warning, rather than
# truncated: a cut-off icon path or symbol code would be silently wrong.
MAX_COT_ATTRIB_LENGTH = 1024
MAX_COT_ATTRIB_NAME_LENGTH = 64

# One complete <event>...</event> block in a received byte stream
_COT_EVENT_RE = re.compile(rb"<event\b[^>]*>.*?</event>", re.DOTALL)


class QueuedCOTService:
    """
    COT service with advanced queue management.

    This class provides all the functionality of the original COT service
    but uses the new QueueManager and QueueMonitoringService for improved
    performance, monitoring, and maintainability.
    """

    _instance = None
    _workers: Dict[int, asyncio.Task] = {}  # Class-level worker tracking
    _connections: Dict[int, Any] = {}  # Class-level connection tracking
    _identity_uid_suffixes: Dict[int, str] = (
        {}
    )  # Cached UID suffixes for identity heartbeats

    def __init__(
        self,
        queue_config: Optional[Dict[str, Any]] = None,
        _bypass_singleton_check: bool = False,
    ):
        """
        Initialize queued COT service with queue management integration.

        Args:
            queue_config: Queue configuration dictionary
            _bypass_singleton_check: Internal parameter to bypass singleton enforcement
        """
        if not _bypass_singleton_check and QueuedCOTService._instance is not None:
            error_msg = (
                f"QueuedCOTService is a singleton. Use get_cot_service() instead of direct instantiation. "
                f"Existing instance: {id(QueuedCOTService._instance)}, attempted at {datetime.now(timezone.utc)}"
            )
            logger.error(f"Singleton violation detected: {error_msg}")
            logger.debug(
                f"Singleton enforcement: existing_instance_id={id(QueuedCOTService._instance)}"
            )
            raise RuntimeError(error_msg)
        QueuedCOTService._instance = self

        # Use class-level attributes instead of instance attributes
        self.workers = QueuedCOTService._workers
        self.connections = QueuedCOTService._connections
        self.loop: Optional[asyncio.AbstractEventLoop] = None
        self._running = True

        # Device state managers for queue replacement functionality
        self.device_state_managers: Dict[int, DeviceStateManager] = {}

        # Per-TAK-server rolling TX stats; short windows flush to DEBUG and a
        # periodic rollup flushes to INFO, so steady-state transmission does
        # not write an INFO line every window.
        self._tx_summaries: Dict[int, "_TxSummary"] = {}

        # Per-TAK-server, per-UID written counter. Diagnostic only — compared
        # against the inbound plugin's per-UID forwarded counter to locate
        # silent drops in the queue / TX path. Soft cap at 256 unique UIDs.
        self._tx_written_by_uid: Dict[int, Dict[str, int]] = {}

        # Cache for output plugin instances (persistent connections)
        self._output_plugin_cache: Dict[int, Any] = {}  # stream_id -> plugin_instance

        # tak_server_id -> (fetched_at monotonic, streams routed for it).
        # Cleared by invalidate_plugin_cache; entries expire after
        # STREAM_ROUTE_CACHE_TTL_SECONDS.
        self._stream_route_cache: Dict[int, Tuple[float, List[_StreamRoute]]] = {}

        # Serialises first-time plugin creation per stream, so concurrent
        # RX routing workers do not each build and start their own instance.
        self._plugin_init_locks: Dict[int, asyncio.Lock] = {}

        # tak_server_id -> received CoT messages dropped because the RX
        # routing buffer was full (oldest dropped first).
        self._rx_dropped: Dict[int, int] = {}

        # In-memory stats tracking for output plugins (periodically flushed to DB)
        self._output_stats: Dict[int, int] = {}  # stream_id -> message_count
        self._stats_last_flush: Dict[int, datetime] = {}  # stream_id -> last_flush_time
        self._stats_flush_interval = 30  # Flush stats every 30 seconds
        self._stats_max_entries = 1000  # Prevent unbounded growth
        self._stats_cleanup_interval = 300  # 5 minutes
        self._last_stats_cleanup = datetime.now(timezone.utc)

        # Configuration tracking for change detection
        self.last_config_hash = None
        self.config_change_count = 0
        self.last_config_change_timestamp = None

        # Phase 1: Initialize performance configuration with defaults
        self.parallel_config = self._get_default_performance_config()
        self._load_performance_config()

        # Initialize queue management services after performance config is loaded
        # Extract queue configuration from performance config if not provided
        if queue_config is None:
            queue_config = self.parallel_config.get("queue", {})

            # Merge monitoring settings into queue config so the queue manager
            # picks up queue_warning_threshold from performance.yaml
            monitoring_config = self.parallel_config.get("monitoring", {})
            if "queue_warning_threshold" in monitoring_config:
                queue_config["queue_warning_threshold"] = monitoring_config[
                    "queue_warning_threshold"
                ]
            if "log_queue_stats" in monitoring_config:
                queue_config["log_queue_stats"] = monitoring_config["log_queue_stats"]

            # Merge transmission settings so batch_timeout_ms and
            # queue_check_interval_ms reach the queue manager
            transmission_config = self.parallel_config.get("transmission", {})
            for key in ("batch_timeout_ms", "queue_check_interval_ms"):
                if key in transmission_config:
                    queue_config[key] = transmission_config[key]

        # Log configuration for debugging
        logger.info(f"COT Service initialising with queue config: {queue_config}")
        logger.debug(f"Full parallel config: {self.parallel_config}")

        # Reset the queue manager singleton to ensure fresh configuration
        reset_queue_manager()
        logger.debug("Reset queue manager singleton for fresh configuration")

        self.queue_manager = get_queue_manager(queue_config)
        self.monitoring_service = get_queue_monitoring_service()

        # Validate configuration was applied correctly
        actual_batch_size = self.queue_manager.config.get("batch_size", "not set")
        logger.info(f"QueueManager created with batch_size: {actual_batch_size}")

        logger.debug(f"COT Service singleton instance created at {datetime.now(timezone.utc)}")
        logger.debug(
            f"Singleton instance tracking: _instance set to {id(self)} at {datetime.now(timezone.utc)}"
        )
        logger.info("COT Service initialised with queue management integration")

        # Initialize fallback tracking for TDD tests
        self._fallback_stats = {
            "total_fallbacks": 0,
            "fallback_reasons": {},
            "fallback_rate": 0.0,
        }
        self._parallel_health_failures = 0
        self._parallel_health_successes = 0

        # Circuit breaker state
        self._circuit_breaker_failures = 0
        self._circuit_breaker_open = False
        self._circuit_breaker_open_time = None

    @property
    def queues(self):
        """
        Backward compatibility property to access queues.

        Returns:
            Dict[int, asyncio.Queue]: Dictionary of TAK server ID to queue mappings
        """
        return self.queue_manager.queues

    # Phase 1: Configuration methods extracted from EnhancedCOTService

    def _get_default_performance_config(self) -> Dict[str, Any]:
        """Get default performance configuration values"""
        return {
            "enabled": True,
            "batch_size_threshold": 10,
            "max_concurrent_tasks": 50,
            "fallback_on_error": True,
            "processing_timeout": 30.0,
            "enable_performance_logging": True,
            "circuit_breaker": {
                "enabled": True,
                "failure_threshold": 3,
                "recovery_timeout": 60.0,
            },
            # Phase 2: Queue management defaults (should match performance.yaml)
            "queue": {
                "max_size": 600,
                "batch_size": 20,
                "overflow_strategy": "drop_oldest",
                "flush_on_config_change": True,
            },
            "transmission": {
                "batch_timeout_ms": 100,
                "queue_check_interval_ms": 100,
            },
            "monitoring": {
                "log_queue_stats": True,
                "queue_warning_threshold": 600,
            },
        }

    def get_config_file_search_paths(self) -> List[str]:
        """Get list of paths to search for configuration files"""
        return [
            "config/settings/performance.yaml",
            "/etc/trakbridge/performance.yaml",
            "~/.trakbridge/performance.yaml",
        ]

    def load_performance_config(
        self, config_path: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Load performance configuration from YAML file

        Args:
            config_path: Optional path to config file. If None, uses default paths.

        Returns:
            Configuration dictionary
        """
        if config_path:
            config_paths = [config_path]
        else:
            config_paths = self.get_config_file_search_paths()

        config = {}
        for path in config_paths:
            try:
                expanded_path = os.path.expanduser(path)
                if os.path.exists(expanded_path):
                    with open(expanded_path, "r") as f:
                        file_config = yaml.safe_load(f) or {}
                        if "parallel_processing" in file_config:
                            # Load the full configuration structure
                            config = file_config.copy()

                            logger.debug(
                                f"Loaded performance configuration from {expanded_path}"
                            )
                            break
                        elif (
                            file_config
                        ):  # File exists but no parallel_processing section
                            logger.warning(
                                f"Configuration file {expanded_path} missing 'parallel_processing' section"
                            )
            except Exception as e:
                logger.warning(f"Failed to load configuration from {path}: {e}")
                continue

        # If no config found, return the full structure expected by tests
        if not config:
            return {"parallel_processing": self._get_default_performance_config()}

        return config

    def load_performance_config_with_env_override(self) -> Dict[str, Any]:
        """Load configuration overrides from environment variables"""
        env_config = {}

        # Boolean environment variables
        if "TRAKBRIDGE_PARALLEL_ENABLED" in os.environ:
            env_config["enabled"] = (
                os.environ["TRAKBRIDGE_PARALLEL_ENABLED"].lower() == "true"
            )

        if "TRAKBRIDGE_FALLBACK_ON_ERROR" in os.environ:
            env_config["fallback_on_error"] = (
                os.environ["TRAKBRIDGE_FALLBACK_ON_ERROR"].lower() == "true"
            )

        # Numeric environment variables
        for env_var, config_key in [
            ("TRAKBRIDGE_BATCH_SIZE_THRESHOLD", "batch_size_threshold"),
            ("TRAKBRIDGE_MAX_CONCURRENT_TASKS", "max_concurrent_tasks"),
        ]:
            if env_var in os.environ:
                try:
                    env_config[config_key] = int(os.environ[env_var])
                except ValueError:
                    logger.warning(
                        f"Invalid value for {env_var}: {os.environ[env_var]}"
                    )

        # Phase 2: Queue configuration environment overrides
        queue_config = {}
        if "QUEUE_MAX_SIZE" in os.environ:
            try:
                queue_config["max_size"] = int(os.environ["QUEUE_MAX_SIZE"])
            except ValueError:
                logger.warning(
                    f"Invalid QUEUE_MAX_SIZE: {os.environ['QUEUE_MAX_SIZE']}"
                )

        if "QUEUE_BATCH_SIZE" in os.environ:
            try:
                queue_config["batch_size"] = int(os.environ["QUEUE_BATCH_SIZE"])
            except ValueError:
                logger.warning(
                    f"Invalid QUEUE_BATCH_SIZE: {os.environ['QUEUE_BATCH_SIZE']}"
                )

        if "QUEUE_OVERFLOW_STRATEGY" in os.environ:
            strategy = os.environ["QUEUE_OVERFLOW_STRATEGY"]
            if strategy in ["drop_oldest", "drop_newest", "block"]:
                queue_config["overflow_strategy"] = strategy
            else:
                logger.warning(f"Invalid QUEUE_OVERFLOW_STRATEGY: {strategy}")

        if "QUEUE_FLUSH_ON_CONFIG_CHANGE" in os.environ:
            queue_config["flush_on_config_change"] = (
                os.environ["QUEUE_FLUSH_ON_CONFIG_CHANGE"].lower() == "true"
            )

        if queue_config:
            env_config["queue"] = queue_config

        # Transmission configuration
        transmission_config = {}
        if "TRANSMISSION_BATCH_TIMEOUT_MS" in os.environ:
            try:
                transmission_config["batch_timeout_ms"] = int(
                    os.environ["TRANSMISSION_BATCH_TIMEOUT_MS"]
                )
            except ValueError:
                logger.warning(
                    f"Invalid TRANSMISSION_BATCH_TIMEOUT_MS: {os.environ['TRANSMISSION_BATCH_TIMEOUT_MS']}"
                )

        if "TRANSMISSION_QUEUE_CHECK_INTERVAL_MS" in os.environ:
            try:
                transmission_config["queue_check_interval_ms"] = int(
                    os.environ["TRANSMISSION_QUEUE_CHECK_INTERVAL_MS"]
                )
            except ValueError:
                logger.warning(
                    f"Invalid TRANSMISSION_QUEUE_CHECK_INTERVAL_MS: {os.environ['TRANSMISSION_QUEUE_CHECK_INTERVAL_MS']}"
                )

        if transmission_config:
            env_config["transmission"] = transmission_config

        # Monitoring configuration
        monitoring_config = {}
        if "MONITORING_LOG_QUEUE_STATS" in os.environ:
            monitoring_config["log_queue_stats"] = (
                os.environ["MONITORING_LOG_QUEUE_STATS"].lower() == "true"
            )

        if "MONITORING_QUEUE_WARNING_THRESHOLD" in os.environ:
            try:
                monitoring_config["queue_warning_threshold"] = int(
                    os.environ["MONITORING_QUEUE_WARNING_THRESHOLD"]
                )
            except ValueError:
                logger.warning(
                    f"Invalid MONITORING_QUEUE_WARNING_THRESHOLD: {os.environ['MONITORING_QUEUE_WARNING_THRESHOLD']}"
                )

        if monitoring_config:
            env_config["monitoring"] = monitoring_config

        return env_config

    def validate_performance_config(self, config: Dict[str, Any]) -> Dict[str, Any]:
        """
        Validate and sanitize performance configuration

        Args:
            config: Raw configuration dictionary

        Returns:
            Validated configuration with defaults for missing values
        """
        defaults = self._get_default_performance_config()
        validated = {}

        # Validate boolean values
        for key in ["enabled", "fallback_on_error", "enable_performance_logging"]:
            value = config.get(key, defaults[key])
            validated[key] = (
                bool(value) if isinstance(value, (bool, str)) else defaults[key]
            )

        # Validate positive integers
        for key in ["batch_size_threshold", "max_concurrent_tasks"]:
            value = config.get(key, defaults[key])
            if isinstance(value, (int, float)) and value > 0:
                validated[key] = int(value)
            else:
                validated[key] = defaults[key]
                logger.warning(f"Invalid {key}: {value}, using default {defaults[key]}")

        # Validate timeout (allow 0 for no timeout)
        timeout = config.get("processing_timeout", defaults["processing_timeout"])
        if isinstance(timeout, (int, float)) and timeout >= 0:
            validated["processing_timeout"] = float(timeout)
        else:
            validated["processing_timeout"] = defaults["processing_timeout"]

        # Validate circuit breaker config
        cb_config = config.get("circuit_breaker", defaults["circuit_breaker"])
        if isinstance(cb_config, dict):
            validated["circuit_breaker"] = {
                "enabled": bool(
                    cb_config.get("enabled", defaults["circuit_breaker"]["enabled"])
                ),
                "failure_threshold": max(
                    1,
                    int(
                        cb_config.get(
                            "failure_threshold",
                            defaults["circuit_breaker"]["failure_threshold"],
                        )
                    ),
                ),
                "recovery_timeout": max(
                    1.0,
                    float(
                        cb_config.get(
                            "recovery_timeout",
                            defaults["circuit_breaker"]["recovery_timeout"],
                        )
                    ),
                ),
            }
        else:
            validated["circuit_breaker"] = defaults["circuit_breaker"]

        # Phase 2: Validate queue configuration
        queue_config = config.get("queue", defaults["queue"])
        if isinstance(queue_config, dict):
            validated["queue"] = {}

            # Validate max_size (must be positive)
            max_size = queue_config.get("max_size", defaults["queue"]["max_size"])
            if isinstance(max_size, (int, float)) and max_size > 0:
                validated["queue"]["max_size"] = int(max_size)
            else:
                validated["queue"]["max_size"] = defaults["queue"]["max_size"]
                logger.warning(
                    f"Invalid queue max_size: {max_size}, using default {defaults['queue']['max_size']}"
                )

            # Validate batch_size (must be positive)
            batch_size = queue_config.get("batch_size", defaults["queue"]["batch_size"])
            if isinstance(batch_size, (int, float)) and batch_size > 0:
                validated["queue"]["batch_size"] = int(batch_size)
            else:
                validated["queue"]["batch_size"] = defaults["queue"]["batch_size"]
                logger.warning(
                    f"Invalid queue batch_size: {batch_size}, using default {defaults['queue']['batch_size']}"
                )

            # Validate overflow_strategy
            strategy = queue_config.get(
                "overflow_strategy", defaults["queue"]["overflow_strategy"]
            )
            if strategy in ["drop_oldest", "drop_newest", "block"]:
                validated["queue"]["overflow_strategy"] = strategy
            else:
                validated["queue"]["overflow_strategy"] = defaults["queue"][
                    "overflow_strategy"
                ]
                logger.warning(
                    f"Invalid overflow_strategy: {strategy}, using default {defaults['queue']['overflow_strategy']}"
                )

            # Validate flush_on_config_change
            flush_on_change = queue_config.get(
                "flush_on_config_change", defaults["queue"]["flush_on_config_change"]
            )
            validated["queue"]["flush_on_config_change"] = bool(flush_on_change)
        else:
            validated["queue"] = defaults["queue"]

        # Validate transmission configuration
        transmission_config = config.get("transmission", defaults["transmission"])
        if isinstance(transmission_config, dict):
            validated["transmission"] = {}

            # Validate timeouts (must be non-negative)
            for key in ["batch_timeout_ms", "queue_check_interval_ms"]:
                value = transmission_config.get(key, defaults["transmission"][key])
                if isinstance(value, (int, float)) and value >= 0:
                    validated["transmission"][key] = int(value)
                else:
                    validated["transmission"][key] = defaults["transmission"][key]
                    logger.warning(
                        f"Invalid transmission {key}: {value}, using default {defaults['transmission'][key]}"
                    )
        else:
            validated["transmission"] = defaults["transmission"]

        # Validate monitoring configuration
        monitoring_config = config.get("monitoring", defaults["monitoring"])
        if isinstance(monitoring_config, dict):
            validated["monitoring"] = {}

            # Validate log_queue_stats
            log_stats = monitoring_config.get(
                "log_queue_stats", defaults["monitoring"]["log_queue_stats"]
            )
            validated["monitoring"]["log_queue_stats"] = bool(log_stats)

            # Validate queue_warning_threshold (must be positive)
            threshold = monitoring_config.get(
                "queue_warning_threshold",
                defaults["monitoring"]["queue_warning_threshold"],
            )
            if isinstance(threshold, (int, float)) and threshold > 0:
                validated["monitoring"]["queue_warning_threshold"] = int(threshold)
            else:
                validated["monitoring"]["queue_warning_threshold"] = defaults[
                    "monitoring"
                ]["queue_warning_threshold"]
                logger.warning(
                    f"Invalid queue_warning_threshold: {threshold}, using default {defaults['monitoring']['queue_warning_threshold']}"
                )
        else:
            validated["monitoring"] = defaults["monitoring"]

        return validated

    def _deep_merge_config(
        self, base_config: Dict[str, Any], update_config: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Deep merge configuration dictionaries to handle nested structures properly"""
        result = base_config.copy()

        for key, value in update_config.items():
            if (
                key in result
                and isinstance(result[key], dict)
                and isinstance(value, dict)
            ):
                # Recursively merge nested dictionaries
                result[key] = self._deep_merge_config(result[key], value)
            else:
                # Override with new value
                result[key] = value

        return result

    def _load_performance_config(self):
        """Load and apply performance configuration with environment overrides"""
        # Load from file
        file_config = self.load_performance_config()

        # Apply file configuration over defaults with deep merge
        if file_config:
            self.parallel_config = self._deep_merge_config(
                self.parallel_config, file_config
            )

        # Apply environment variable overrides with deep merge
        env_config = self.load_performance_config_with_env_override()
        if env_config:
            self.parallel_config = self._deep_merge_config(
                self.parallel_config, env_config
            )

        # Validate configuration
        self.parallel_config = self.validate_performance_config(self.parallel_config)

    # Phase 1: Critical methods for plugins - extracted from EnhancedCOTService

    async def create_cot_events(
        self,
        locations: List[Dict[str, Any]],
        cot_type: str = "a-f-G-U-C",
        stale_time: int = 300,
        cot_type_mode: str = "stream",
    ) -> List[bytes]:
        """
        Create COT events from location data with parallel processing support

        Args:
            locations: List of location dictionaries
            cot_type: COT type identifier (used when cot_type_mode is "stream")
            stale_time: Time in seconds before event becomes stale
            cot_type_mode: "stream" or "per_point" to determine COT type source

        Returns:
            List of COT events as XML bytes
        """
        logger.debug(
            f"create_cot_events called with: cot_type_mode='{cot_type_mode}', cot_type='{cot_type}', locations={len(locations)}"
        )

        # Check if parallel processing is enabled
        if not self.parallel_config.get("enabled", True):
            logger.debug("Parallel processing disabled, using serial processing")
            if PYTAK_AVAILABLE:
                return await self._create_pytak_events(
                    locations, cot_type, stale_time, cot_type_mode
                )
            else:
                return await QueuedCOTService._create_custom_events(
                    locations, cot_type, stale_time, cot_type_mode
                )

        # Use parallel processing for larger datasets to improve performance
        threshold = self.parallel_config.get("batch_size_threshold", 10)
        fallback_on_error = self.parallel_config.get("fallback_on_error", True)

        if len(locations) >= threshold:
            # Check circuit breaker before attempting parallel processing
            if self.is_circuit_breaker_open():
                logger.debug(
                    f"Circuit breaker is open, skipping parallel processing for {len(locations)} locations"
                )
                if PYTAK_AVAILABLE:
                    return await self._create_pytak_events(
                        locations, cot_type, stale_time, cot_type_mode
                    )
                else:
                    return await QueuedCOTService._create_custom_events(
                        locations, cot_type, stale_time, cot_type_mode
                    )

            logger.debug(
                f"Using parallel processing for {len(locations)} locations (threshold: {threshold})"
            )
            if PYTAK_AVAILABLE:
                try:
                    return await self._create_parallel_pytak_events(
                        locations, cot_type, stale_time, cot_type_mode
                    )
                except Exception as e:
                    if fallback_on_error:
                        logger.warning(
                            f"Parallel processing failed, falling back to serial: {e}"
                        )
                        self._record_circuit_breaker_failure()
                        return await self._create_pytak_events(
                            locations, cot_type, stale_time, cot_type_mode
                        )
                    else:
                        self._record_circuit_breaker_failure()
                        raise
            else:
                return await QueuedCOTService._create_custom_events(
                    locations, cot_type, stale_time, cot_type_mode
                )
        else:
            logger.debug(
                f"Using serial processing for {len(locations)} locations (below threshold: {threshold})"
            )
            if PYTAK_AVAILABLE:
                return await self._create_pytak_events(
                    locations, cot_type, stale_time, cot_type_mode
                )
            else:
                return await QueuedCOTService._create_custom_events(
                    locations, cot_type, stale_time, cot_type_mode
                )

    async def send_to_tak_server(self, events: List[bytes], tak_server) -> bool:
        """
        Send COT events to TAK server using appropriate method

        Args:
            events: List of COT events as XML bytes
            tak_server: TAK server configuration

        Returns:
            bool: Success status
        """
        # Phase 1: Always use PyTAK (no fallback complexity)
        if PYTAK_AVAILABLE:
            return await self._send_with_pytak(events, tak_server)
        else:
            return await QueuedCOTService._send_with_custom(events, tak_server)

    @staticmethod
    async def _create_pytak_events(
        locations: List[Dict[str, Any]],
        cot_type: str,
        stale_time: int,
        cot_type_mode: str = "stream",
    ) -> List[bytes]:
        """Create COT events using PyTAK's XML generation"""
        events = []

        for location in locations:
            try:
                # Check for error responses from plugins
                if "_error" in location:
                    error_code = location.get("_error", "unknown")
                    error_message = location.get("_error_message", "Unknown error")
                    logger.warning(
                        f"Skipping error response from plugin: {error_code} - {error_message}"
                    )
                    continue

                # Validate and clean location data first
                cleaned_location = QueuedCOTService._validate_location_data(location)

                # Parse timestamp - always an aware UTC datetime
                event_time = QueuedCOTService._event_time_utc(
                    cleaned_location.get("timestamp")
                )

                # Determine COT type
                if cot_type_mode == "per_point":
                    point_cot_type = cleaned_location.get("cot_type", cot_type)
                else:
                    point_cot_type = cot_type

                # Handle field mapping - plugins use lat/lon/uid/name, not latitude/longitude/id/callsign
                uid_value = cleaned_location.get(
                    "uid", cleaned_location.get("id", "unknown")
                )
                lat_value = float(
                    cleaned_location.get("lat", cleaned_location.get("latitude", 0.0))
                )
                lon_value = float(
                    cleaned_location.get("lon", cleaned_location.get("longitude", 0.0))
                )
                # Plugins use 'name' field for callsign/device name
                callsign_value = cleaned_location.get(
                    "name", cleaned_location.get("callsign", "")
                )

                # Build event data for proper COT generation
                event_data = {
                    "uid": uid_value,
                    "type": point_cot_type,
                    "time": event_time,
                    "start": event_time,
                    "stale": event_time + timedelta(seconds=stale_time),
                    "how": "h-g-i-g-o",
                    "lat": lat_value,
                    "lon": lon_value,
                    "hae": float(
                        cleaned_location.get(
                            "altitude", cleaned_location.get("hae", 0.0)
                        )
                    ),
                    "ce": float(
                        cleaned_location.get(
                            "accuracy", cleaned_location.get("ce", 10.0)
                        )
                    ),
                    "le": float(
                        cleaned_location.get(
                            "linear_error", cleaned_location.get("le", 10.0)
                        )
                    ),
                    "callsign": callsign_value,
                }

                # Check for team member configuration in additional_data
                additional_data = cleaned_location.get("additional_data", {})
                if additional_data.get("team_member_enabled"):
                    # Override COT type for team members
                    event_data["type"] = "a-f-G-U-C"
                    event_data["how"] = "h-e"  # Team member how attribute

                    # Add team member metadata to event_data
                    event_data["team_member_enabled"] = True
                    # Handle None values - convert to empty string
                    event_data["team_role"] = additional_data.get("team_role") or ""
                    event_data["team_color"] = additional_data.get("team_color") or ""

                # Extract battery state if available from plugin data (numeric value)
                battery_state = additional_data.get("battery_state")
                if battery_state is not None:
                    try:
                        event_data["battery"] = int(battery_state)
                    except (ValueError, TypeError):
                        event_data["battery"] = 100  # Default on conversion error
                else:
                    event_data["battery"] = 100  # Default when no battery data

                # Add optional fields
                if "speed" in cleaned_location:
                    try:
                        event_data["speed"] = float(cleaned_location["speed"])
                    except (ValueError, TypeError):
                        pass

                if "course" in cleaned_location or "heading" in cleaned_location:
                    try:
                        course_val = cleaned_location.get(
                            "course", cleaned_location.get("heading")
                        )
                        if course_val is not None:
                            event_data["course"] = float(course_val)
                    except (ValueError, TypeError):
                        pass

                if "description" in cleaned_location:
                    event_data["remarks"] = str(cleaned_location["description"])

                # Extract custom CoT attributes if provided by plugin
                if "custom_cot_attrib" in cleaned_location:
                    event_data["custom_cot_attrib"] = cleaned_location[
                        "custom_cot_attrib"
                    ]

                # Generate complete COT XML using old logic
                event_xml = QueuedCOTService._generate_cot_xml(event_data)
                events.append(event_xml)

            except Exception as e:
                logger.error(f"Failed to create COT event for location {location}: {e}")
                continue

        logger.debug(
            f"Created {len(events)} COT events from {len(locations)} locations"
        )
        return events

    async def _create_parallel_pytak_events(
        self,
        locations: List[Dict[str, Any]],
        cot_type: str,
        stale_time: int,
        cot_type_mode: str = "stream",
    ) -> List[bytes]:
        """
        Create COT events using PyTAK with parallel processing for improved performance.

        This method processes locations concurrently to improve performance for large datasets
        while properly handling per-point CoT type mode functionality.
        """
        if not locations:
            return []

        try:
            # Get parallel processing configuration
            max_concurrent_tasks = self.parallel_config.get("max_concurrent_tasks", 50)
            processing_timeout = self.parallel_config.get("processing_timeout", 30.0)
            fallback_on_error = self.parallel_config.get("fallback_on_error", True)

            logger.debug(
                f"Parallel processing: {len(locations)} locations with "
                f"max_concurrent_tasks={max_concurrent_tasks}, "
                f"timeout={processing_timeout}s, fallback_enabled={fallback_on_error}"
            )

            # Split locations into chunks for concurrent processing
            chunk_size = max(1, math.ceil(len(locations) / max_concurrent_tasks))
            chunks = [
                locations[i : i + chunk_size]
                for i in range(0, len(locations), chunk_size)
            ]

            logger.debug(
                f"Split {len(locations)} locations into {len(chunks)} chunks of "
                f"~{chunk_size} each"
            )

            async def process_chunk(chunk: List[Dict[str, Any]]) -> List[bytes]:
                """Process a chunk of locations using the existing serial method"""
                try:
                    # Use the existing _create_pytak_events method for each chunk
                    # This ensures per-point CoT type logic is preserved
                    return await QueuedCOTService._create_pytak_events(
                        chunk, cot_type, stale_time, cot_type_mode
                    )
                except Exception as e:
                    logger.error(
                        f"Error processing chunk of {len(chunk)} locations: {e}"
                    )
                    if fallback_on_error:
                        logger.debug(
                            "Using fallback serial processing for failed chunk"
                        )
                        return await QueuedCOTService._create_pytak_events(
                            chunk, cot_type, stale_time, cot_type_mode
                        )
                    else:
                        raise

            # Process chunks concurrently with timeout
            try:
                if processing_timeout > 0:
                    chunk_tasks = [process_chunk(chunk) for chunk in chunks]
                    chunk_results = await asyncio.wait_for(
                        asyncio.gather(*chunk_tasks, return_exceptions=True),
                        timeout=processing_timeout,
                    )
                else:
                    chunk_results = await asyncio.gather(
                        *[process_chunk(chunk) for chunk in chunks],
                        return_exceptions=True,
                    )
            except asyncio.TimeoutError:
                logger.error(
                    f"Parallel processing timed out after {processing_timeout}s"
                )
                if fallback_on_error:
                    logger.info("Falling back to serial processing due to timeout")
                    return await self._create_pytak_events(
                        locations, cot_type, stale_time, cot_type_mode
                    )
                else:
                    raise

            # Combine results and handle any exceptions
            all_events = []
            failed_chunks = 0

            for i, result in enumerate(chunk_results):
                if isinstance(result, Exception):
                    failed_chunks += 1
                    logger.error(f"Chunk {i} processing failed: {result}")
                    if fallback_on_error:
                        logger.debug(
                            f"Processing failed chunk {i} with serial fallback"
                        )
                        try:
                            fallback_events = (
                                await QueuedCOTService._create_pytak_events(
                                    chunks[i], cot_type, stale_time, cot_type_mode
                                )
                            )
                            all_events.extend(fallback_events)
                        except Exception as fallback_error:
                            logger.error(
                                f"Fallback processing also failed for chunk {i}: {fallback_error}"
                            )
                    else:
                        raise result
                else:
                    all_events.extend(result)

            if failed_chunks > 0:
                logger.warning(
                    f"Parallel processing completed with "
                    f"{failed_chunks}/{len(chunks)} failed chunks"
                )
            else:
                logger.debug(
                    f"Parallel processing completed successfully: "
                    f"{len(all_events)} total events created"
                )

            # Record successful parallel processing for circuit breaker
            self._record_circuit_breaker_success()
            return all_events

        except Exception as e:
            logger.error(f"Parallel processing failed: {e}")
            self._record_circuit_breaker_failure()
            if fallback_on_error:
                logger.info(
                    "Falling back to serial processing due to parallel processing failure"
                )
                return await self._create_pytak_events(
                    locations, cot_type, stale_time, cot_type_mode
                )
            else:
                raise

    async def _send_with_pytak(self, events: List[bytes], tak_server) -> bool:
        """Send events using PyTAK"""
        try:
            # For now, delegate to the existing PyTAK transmission in the worker
            # This is a simplified implementation for Phase 1
            for event in events:
                await self.enqueue_event(event, tak_server.id)
            return True
        except Exception as e:
            logger.error(f"Failed to send events via PyTAK: {e}")
            return False

    async def start_worker(self, tak_server) -> bool:
        """
        Start a persistent PyTAK worker for a given TAK server.

        Args:
            tak_server: TAK server configuration object

        Returns:
            True if successful, False otherwise
        """
        tak_server_id = tak_server.id

        # Clean up any dead workers before checking status
        if tak_server_id in self.workers:
            task = self.workers[tak_server_id]
            if task.done() or task.cancelled():
                logger.info(
                    f"Cleaning up dead worker for TAK server {tak_server_id}: "
                    f"done={task.done()}, cancelled={task.cancelled()}"
                )
                del self.workers[tak_server_id]
                if tak_server_id in self.connections:
                    del self.connections[tak_server_id]
                # Reset circuit breaker so new worker gets a clean slate
                try:
                    circuit_breaker = self._get_tak_circuit_breaker(tak_server_id)
                    if circuit_breaker:
                        await circuit_breaker.manual_reset()
                        logger.info(
                            f"Circuit breaker reset for TAK server {tak_server_id} "
                            f"during dead worker cleanup"
                        )
                except Exception as e:
                    logger.debug(
                        f"Could not reset circuit breaker for TAK server {tak_server_id}: {e}"
                    )
            else:
                # Worker exists and is healthy
                logger.debug(
                    f"Healthy worker for TAK server {tak_server_id} already running - skipping creation"
                )
                return True

        try:
            # Capture the event loop for sync cleanup operations
            if self.loop is None:
                self.loop = asyncio.get_running_loop()
                logger.debug("Captured event loop for sync cleanup operations")

            logger.debug(
                f"Starting worker for TAK server {tak_server.name} (ID: {tak_server_id}) at {datetime.now(timezone.utc)}"
            )
            logger.debug(
                f"Worker creation context: total_existing_workers={len(self.workers)}, singleton_instance_id={id(self)}"
            )

            # Create queue through queue manager
            queue_created = await self.queue_manager.create_queue(tak_server_id)
            if not queue_created:
                logger.error(f"Failed to create queue for TAK server {tak_server_id}")
                return False

            # Create device state manager for this server
            self.device_state_managers[tak_server_id] = DeviceStateManager()

            # Start the transmission worker
            worker_task = asyncio.create_task(
                self._enhanced_transmission_worker(tak_server_id, tak_server)
            )
            self.workers[tak_server_id] = worker_task
            logger.debug(
                f"Worker-to-server mapping updated: TAK_server_{tak_server_id} -> worker_{id(worker_task)}"
            )
            logger.debug(
                f"Updated worker mappings: {[(k, id(v)) for k, v in self.workers.items()]}"
            )

            logger.debug(
                f"Worker registry state: {list(self.workers.keys())} active workers"
            )
            logger.debug(
                f"New worker task created: task_id={id(worker_task)}, task_name={worker_task.get_name()}, for_server={tak_server_id}"
            )
            logger.info(f"Started worker for TAK server {tak_server.name}")
            return True

        except Exception as e:
            logger.error(f"Failed to start worker for TAK server {tak_server_id}: {e}")
            logger.debug(
                f"Worker creation failure context: existing_workers={list(self.workers.keys())}, singleton_id={id(self)}"
            )
            return False

    async def _enhanced_transmission_worker(self, tak_server_id: int, tak_server):
        """
        Enhanced worker - runs TX always, RX conditionally based on tak_server.enable_rx.

        TAK server connections can be bidirectional:
        - TX: Send CoT events from input plugins (existing, always runs)
        - RX: Receive ALL CoT traffic from TAK server (new, controlled by enable_rx flag)

        RX worker does minimal filtering - only validates XML structure.
        Plugins decide what messages they care about.

        Includes automatic reconnection with exponential backoff when the
        connection is lost. Only exits on task cancellation (stream stop/edit).

        Args:
            tak_server_id: TAK server identifier
            tak_server: TAK server configuration object
        """
        RECONNECT_INITIAL = 5
        RECONNECT_MAX = 120
        RECONNECT_MULTIPLIER = 2

        reconnect_delay = RECONNECT_INITIAL

        while True:
            # Initialise the per-iteration connection to None so the finally
            # block below can safely reason about "did we successfully create
            # a connection this iteration" without an UnboundLocalError when
            # _create_pytak_connection raises before assigning it.
            connection = None
            # `tasks` must be visible to the except CancelledError handler so
            # it can cancel the inner tx/rx child tasks when the outer worker
            # is cancelled (e.g. by stop_worker during a stream save). Without
            # this hoist, an outer cancel just breaks and the child tasks
            # keep running against the now-stale writer/queue, spamming
            # get_batch errors and charging Connection-lost failures to the
            # shared circuit breaker for tak_server_id.
            tasks: List[asyncio.Task] = []
            try:
                logger.info(
                    f"Transmission worker started for TAK server {tak_server.name}"
                )
                logger.debug(
                    f"Worker thread started: server_id={tak_server_id}, server_name={tak_server.name}, timestamp={datetime.now(timezone.utc)}"
                )

                # Create PyTAK connection (reusing existing logic). The
                # circuit breaker gates this attempt; while it is OPEN the
                # call fast-fails to None and the backoff sleep below paces
                # retries until the breaker's recovery window admits one.
                # Operator-action resets live in stop_worker and
                # start_worker's dead-worker cleanup, NOT here.
                connection = await self._create_pytak_connection(tak_server)
                if not connection:
                    logger.warning(
                        f"Failed to create connection for TAK server {tak_server.name}, "
                        f"retrying in {reconnect_delay}s"
                    )
                    await asyncio.sleep(reconnect_delay)
                    reconnect_delay = min(
                        reconnect_delay * RECONNECT_MULTIPLIER, RECONNECT_MAX
                    )
                    continue

                self.connections[tak_server_id] = connection
                logger.debug(
                    f"Connection mapping established: TAK_server_{tak_server_id} -> connection_{id(connection)}"
                )

                # Reset backoff on successful connection
                reconnect_delay = RECONNECT_INITIAL

                # Extract reader and writer from connection
                reader, writer = connection

                # TX always runs. Append to the hoisted `tasks` list so the
                # outer except handler can cancel it if we're cancelled
                # before asyncio.wait() below.
                tx_task = asyncio.create_task(
                    self._tx_loop(tak_server_id, writer, tak_server)
                )
                tasks.append(tx_task)

                # RX only runs if enabled for this TAK server
                if getattr(tak_server, "enable_rx", True):  # Default True
                    rx_task = asyncio.create_task(
                        self._rx_worker(tak_server_id, reader)
                    )
                    tasks.append(rx_task)
                    logger.info(f"RX worker enabled for TAK server {tak_server_id}")
                else:
                    logger.info(f"RX worker disabled for TAK server {tak_server_id}")

                # Wait for any task to complete (connection failure)
                done, pending = await asyncio.wait(
                    tasks, return_when=asyncio.FIRST_COMPLETED
                )

                # Cancel remaining tasks
                for task in pending:
                    task.cancel()

                # Connection lost — will loop back to reconnect
                logger.warning(
                    f"Connection lost for TAK server {tak_server.name}, "
                    f"reconnecting in {reconnect_delay}s"
                )

            except asyncio.CancelledError:
                logger.info(
                    f"Transmission worker cancelled for TAK server {tak_server_id}"
                )
                # Cancel any child tasks that were still running. Without
                # this, the inner _tx_loop/_rx_worker keep executing against
                # the (now-orphaned) writer and queue for several seconds
                # after stop_worker returns, spamming get_batch errors and
                # charging Connection-lost failures to the shared circuit
                # breaker even after a new worker has taken over.
                for t in tasks:
                    if not t.done():
                        t.cancel()
                if tasks:
                    await asyncio.gather(*tasks, return_exceptions=True)
                break

            except Exception as e:
                logger.error(
                    f"Transmission worker error for TAK server {tak_server_id}: {e}"
                )
                # Same reasoning as the CancelledError handler: don't leave
                # orphaned child tasks running after this iteration exits.
                for t in tasks:
                    if not t.done():
                        t.cancel()
                if tasks:
                    await asyncio.gather(*tasks, return_exceptions=True)

            finally:
                # Cleanup only the connection *this iteration* created.
                # Reading self.connections[tak_server_id] here would risk
                # closing a connection installed by a subsequently-started
                # worker (restart_worker races with our late cancellation),
                # which trips the circuit breaker on a healthy fresh socket.
                # Similarly, only clear the dict entry if it still points at
                # our connection — otherwise we'd orphan the new worker.
                if connection is not None:
                    try:
                        await self._cleanup_connection(connection)
                    except Exception as e:
                        logger.error(
                            f"Failed to cleanup connection for {tak_server_id}: {e}"
                        )
                    if self.connections.get(tak_server_id) is connection:
                        del self.connections[tak_server_id]
                        logger.debug(
                            f"Connection cleanup completed for TAK server {tak_server_id}"
                        )
                    else:
                        logger.debug(
                            f"Skipping connection dict-entry removal for TAK "
                            f"server {tak_server_id}: entry now points at a "
                            f"newer worker's connection"
                        )

            # Wait before reconnecting (outside try so CancelledError during
            # sleep exits the while loop cleanly)
            try:
                await asyncio.sleep(reconnect_delay)
                reconnect_delay = min(
                    reconnect_delay * RECONNECT_MULTIPLIER, RECONNECT_MAX
                )
            except asyncio.CancelledError:
                logger.info(
                    f"Transmission worker cancelled during reconnect wait for TAK server {tak_server_id}"
                )
                break

    async def _send_identity_heartbeat(self, writer, tak_server, label: str) -> bool:
        """
        Send one TrakBridge identity CoT on the given writer.

        Returns True if a heartbeat was sent (or was disabled), False only if
        the send itself failed in a way the caller cares about. Raises
        ConnectionError/OSError/ssl.SSLError so the TX loop can break and
        trigger a reconnect.
        """
        try:
            identity_cot = self._generate_trakbridge_identity_cot(tak_server)
        except Exception as exc:
            logger.error(
                f"Error generating identity heartbeat for {tak_server.name}: " f"{exc}",
                exc_info=True,
            )
            return False

        if not identity_cot:
            logger.debug(
                f"Identity heartbeat disabled for {tak_server.name} "
                f"(no callsign configured)"
            )
            return True

        # Connect-time identity is a meaningful per-session event (logged INFO);
        # the 30s recurring heartbeat is a liveness ping (logged DEBUG).
        emit = logger.info if label == "identity" else logger.debug
        try:
            emit(
                f"TX {label} -> {tak_server.name} "
                f"({len(identity_cot)} bytes): "
                f"{_summarise_cot_for_log(identity_cot)}"
            )
            logger.debug(
                f"TX {label} payload -> {tak_server.name}: "
                f"{identity_cot.decode('utf-8', errors='replace')}"
            )
            writer.write(identity_cot)
            await writer.drain()
            return True
        except (ConnectionError, OSError, ssl.SSLError) as exc:
            logger.warning(
                f"Connection lost sending identity {label} to "
                f"{tak_server.name}: {exc}"
            )
            raise  # Propagate so the TX loop breaks and the worker reconnects
        except Exception as exc:
            logger.warning(
                f"Failed to send identity {label} to {tak_server.name}: {exc}"
            )
            return False

    _TX_UID_COUNTER_SOFT_CAP = 256

    def _bump_tx_written_uid(self, tak_server_id: int, event: bytes) -> None:
        """
        Increment per-(server, UID) written counter. Diagnostic only.

        Soft-capped at 256 unique UIDs per server to bound memory.
        Compared against the inbound plugin's _forwarded_by_uid to locate
        silent drops between enqueue and socket write.
        """
        try:
            from defusedxml import ElementTree as DefusedET

            root = DefusedET.fromstring(event)
        except Exception:
            return
        uid = root.get("uid") or ""
        if not uid:
            return
        counters = self._tx_written_by_uid.setdefault(tak_server_id, {})
        if uid in counters:
            counters[uid] += 1
            return
        if len(counters) >= self._TX_UID_COUNTER_SOFT_CAP:
            counters.pop(next(iter(counters)))
        counters[uid] = 1

    def _flush_tx_summary(self, tak_server_id: int, tak_server_name: str) -> None:
        """
        Flush TX stats for this server: the short window at DEBUG, the
        periodic rollup and resume-after-silence transitions at INFO.
        """
        summary = self._tx_summaries.get(tak_server_id)
        if summary is None:
            return
        if summary.resumed_after_silence:
            summary.resumed_after_silence = False
            logger.info(f"TX resumed -> {tak_server_name} after quiet period")
        if summary.should_flush():
            logger.debug(
                f"TX -> {tak_server_name}: "
                f"{summary.render(summary.window_seconds())}"
            )
            summary.reset()
        if summary.should_flush_rollup():
            logger.info(f"TX -> {tak_server_name}: {summary.render_rollup()}")
            summary.reset_rollup()

    async def _tx_loop(self, tak_server_id: int, writer, tak_server):
        """
        TX loop - send CoT events from queue to TAK server.

        The identity heartbeat is sent SYNCHRONOUSLY before any queued events
        are dequeued. This guarantees that on a freshly-opened TAK Server
        socket the first CoT byte carries TrakBridge's UID, so TAK Server
        stamps the subscription with TrakBridge's identity rather than the
        UID of whatever queued event happened to be at the head of the queue.

        Args:
            tak_server_id: TAK server identifier
            writer: StreamWriter for sending data
            tak_server: TAK server configuration object
        """
        batch_count = 0
        IDENTITY_INTERVAL_SECONDS = 30  # Send identity every 30 seconds

        # Connect-time identity: must be the first write on this socket so
        # TAK Server stamps the subscription with the right UID. If this
        # raises, the TX loop exits and the worker reconnects without ever
        # draining the queue onto a doomed socket.
        try:
            await self._send_identity_heartbeat(writer, tak_server, "identity")
        except (ConnectionError, OSError, ssl.SSLError) as exc:
            logger.error(
                f"Connection lost during initial identity send for "
                f"{tak_server.name}: {exc}"
            )
            return
        last_identity_send = datetime.now(timezone.utc)

        while self._running:
            try:
                # Periodic identity heartbeat keeps the subscription alive
                # but is NOT what stamps it (the connect-time send above is).
                if (
                    datetime.now(timezone.utc) - last_identity_send
                ).total_seconds() >= IDENTITY_INTERVAL_SECONDS:
                    await self._send_identity_heartbeat(writer, tak_server, "heartbeat")
                    last_identity_send = datetime.now(timezone.utc)

                # Flush any pending TX summary (so low-rate streams still get
                # periodic visibility instead of holding stats forever).
                self._flush_tx_summary(tak_server_id, tak_server.name)

                # Get batch of events from queue manager
                batch = await self.queue_manager.get_batch(tak_server_id)

                if not batch:
                    # No events to process, longer sleep to reduce CPU usage
                    # Use the configured queue_check_interval from performance.yaml
                    check_interval_ms = self.parallel_config.get(
                        "transmission", {}
                    ).get("queue_check_interval_ms", 1000)
                    await asyncio.sleep(check_interval_ms / 1000.0)
                    # Log periodic status every 10 iterations with no events (reduced frequency)
                    batch_count += 1
                    if batch_count % 10 == 0:
                        queue_size = (
                            self.queue_manager.get_queue_status(tak_server_id).get(
                                "size", 0
                            )
                            if self.queue_manager.get_queue_status(tak_server_id)
                            else 0
                        )
                        logger.debug(
                            f"Worker {tak_server_id} idle: checked {batch_count} times, queue_size={queue_size}"
                        )
                    continue  # Skip transmission when no events

                # We have events to process
                batch_count = 0  # Reset counter when we have events
                logger.debug(
                    f"Worker {tak_server_id} processing batch of {len(batch)} events"
                )

                # Transmit batch (need to create connection tuple for _transmit_batch)
                connection = (None, writer)  # Reader not needed for TX
                success = await self._transmit_batch(batch, connection, tak_server)

                if success:
                    if len(batch) > 0:  # Only log when actually transmitted events
                        logger.debug(
                            f"Successfully transmitted {len(batch)} events to {tak_server.name}"
                        )
                else:
                    logger.warning(
                        f"Failed to transmit batch of {len(batch)} events to {tak_server.name}"
                    )

                    # On failure, could implement retry logic here
                    # For now, events are lost (already dequeued)

            except asyncio.CancelledError:
                break
            except (ConnectionError, OSError, ssl.SSLError) as e:
                logger.error(f"Connection lost in TX loop for {tak_server.name}: {e}")
                break  # Socket is dead, exit so the worker can reconnect
            except Exception as e:
                logger.error(f"Error in TX loop for {tak_server.name}: {e}")
                await asyncio.sleep(1)  # Brief pause before retry

        # Flush any pending TX stats on loop exit so we don't lose tail stats.
        summary = self._tx_summaries.get(tak_server_id)
        if summary is not None:
            if summary.event_count > 0:
                summary.reset()  # fold the open window into the rollup
            if summary.rollup_event_count > 0:
                logger.info(
                    f"TX -> {tak_server.name}: {summary.render_rollup()} (final)"
                )
                summary.reset_rollup()

        # Per-UID written totals — compare against the inbound plugin's
        # _forwarded_by_uid to locate silent drops between enqueue and write.
        uid_counts = self._tx_written_by_uid.get(tak_server_id) or {}
        if uid_counts:
            top = sorted(uid_counts.items(), key=lambda kv: kv[1], reverse=True)[:10]
            uid_summary = ", ".join(f"{uid}={n}" for uid, n in top)
            logger.info(
                f"TX written-per-uid for {tak_server.name} "
                f"(top {len(top)} of {len(uid_counts)}): {uid_summary}"
            )
        logger.info(f"TX loop stopped for TAK server {tak_server_id}")

    async def _rx_worker(self, tak_server_id: int, reader):
        """
        Receive ALL CoT messages from TAK server and route to output plugins.

        Core principles:
        1. Receive EVERYTHING the TAK server sends
        2. Only filter for malicious/malformed XML
        3. Pass raw CoT XML to ALL output plugins
        4. Plugins decide what they care about

        No interpretation, no filtering by type/content.

        Args:
            tak_server_id: TAK server identifier
            reader: StreamReader for receiving data
        """
        logger.info(f"RX worker started for TAK server {tak_server_id}")

        # Bounded routing pool for this connection (cleanup_spec 2.4)
        routing_queue: asyncio.Queue = asyncio.Queue(
            maxsize=RX_ROUTING_BUFFER_SIZE
        )
        routing_workers = [
            asyncio.create_task(
                self._rx_routing_worker(tak_server_id, routing_queue),
                name=f"rx-route-{tak_server_id}-{n}",
            )
            for n in range(RX_ROUTING_WORKERS)
        ]
        drop_window = {"count": 0, "last_warned": 0.0}
        cancelled = False

        try:
            await self._rx_read_loop(
                tak_server_id, reader, routing_queue, drop_window
            )
        except asyncio.CancelledError:
            cancelled = True
            raise
        finally:
            await self._stop_rx_routing_pool(
                tak_server_id, routing_queue, routing_workers, drain=not cancelled
            )
            logger.info(f"RX worker stopped for TAK server {tak_server_id}")

    async def _rx_read_loop(
        self, tak_server_id: int, reader, routing_queue, drop_window
    ):
        """Read CoT from the TAK server and hand each message to the pool."""
        buffer = b""
        MAX_BUFFER_SIZE = 1024 * 1024  # 1MB limit

        # Exponential backoff for repeated errors
        RX_BACKOFF_INITIAL = 1
        RX_BACKOFF_MAX = 60
        RX_BACKOFF_MULTIPLIER = 2
        consecutive_errors = 0
        backoff_delay = RX_BACKOFF_INITIAL

        while self._running:
            try:
                # Read chunk
                chunk = await asyncio.wait_for(reader.read(8192), timeout=30.0)

                if not chunk:
                    logger.warning(f"Connection closed by TAK server {tak_server_id}")
                    break

                # Successful read resets backoff
                consecutive_errors = 0
                backoff_delay = RX_BACKOFF_INITIAL

                buffer += chunk

                # Prevent memory exhaustion (basic security)
                if len(buffer) > MAX_BUFFER_SIZE:
                    logger.warning("RX buffer exceeded limit, discarding")
                    buffer = b""
                    continue

                # Extract complete CoT messages (minimal parsing)
                messages, buffer = self._extract_cot_messages(buffer)

                # Route EVERY message to ALL output plugins for this TAK server
                for cot_xml in messages:
                    # Basic malicious content check
                    if self._is_malicious_xml(cot_xml):
                        logger.warning("Dropped malicious-looking CoT message")
                        continue

                    # Hand off to the routing pool; never blocks reading
                    self._enqueue_for_routing(
                        tak_server_id, routing_queue, cot_xml, drop_window
                    )

            except asyncio.TimeoutError:
                continue  # Keep alive
            except asyncio.CancelledError:
                # Let _rx_worker stop the routing pool without draining
                raise
            except ssl.SSLError as e:
                consecutive_errors += 1
                logger.error(
                    f"SSL error in RX worker for TAK server {tak_server_id}: {e} "
                    f"(attempt {consecutive_errors}, next retry in {backoff_delay}s)"
                )
                if consecutive_errors >= 5:
                    logger.error(
                        f"RX worker for TAK server {tak_server_id} hit {consecutive_errors} "
                        f"consecutive SSL errors, giving up. Check certificates or disable "
                        f"enable_rx for this server."
                    )
                    break
                await asyncio.sleep(backoff_delay)
                backoff_delay = min(
                    backoff_delay * RX_BACKOFF_MULTIPLIER, RX_BACKOFF_MAX
                )
            except Exception as e:
                consecutive_errors += 1
                logger.error(
                    f"Error in RX worker for TAK server {tak_server_id}: {e} "
                    f"(retry in {backoff_delay}s)"
                )
                await asyncio.sleep(backoff_delay)
                backoff_delay = min(
                    backoff_delay * RX_BACKOFF_MULTIPLIER, RX_BACKOFF_MAX
                )


    def _enqueue_for_routing(
        self, tak_server_id: int, routing_queue, cot_xml: bytes, drop_window
    ) -> None:
        """Buffer a received message for the routing pool.

        When the buffer is full the oldest waiting message is discarded:
        for live positions the newest data matters most. Drops are
        counted per TAK server and reported in a rate-limited warning.
        """
        if routing_queue.full():
            try:
                routing_queue.get_nowait()
                routing_queue.task_done()
            except asyncio.QueueEmpty:
                pass
            self._rx_dropped[tak_server_id] = (
                self._rx_dropped.get(tak_server_id, 0) + 1
            )
            drop_window["count"] += 1
            now = time.monotonic()
            if now - drop_window["last_warned"] >= RX_DROP_WARN_INTERVAL_SECONDS:
                logger.warning(
                    f"RX routing for TAK server {tak_server_id} is saturated: "
                    f"dropped {drop_window['count']} oldest message(s) "
                    f"(total {self._rx_dropped[tak_server_id]})"
                )
                drop_window["count"] = 0
                drop_window["last_warned"] = now
        routing_queue.put_nowait(cot_xml)

    async def _rx_routing_worker(self, tak_server_id: int, routing_queue):
        """One of RX_ROUTING_WORKERS tasks routing buffered CoT to plugins."""
        while True:
            cot_xml = await routing_queue.get()
            try:
                await self._route_cot_to_plugins(cot_xml, tak_server_id)
            except Exception as e:
                logger.error(
                    f"Error routing CoT from TAK server {tak_server_id}: {e}"
                )
            finally:
                routing_queue.task_done()

    async def _stop_rx_routing_pool(
        self, tak_server_id: int, routing_queue, workers, drain: bool
    ) -> None:
        """Stop the routing pool, first letting buffered messages finish
        (up to RX_ROUTING_DRAIN_SECONDS) unless the RX worker was cancelled.
        """
        if drain:
            try:
                await asyncio.wait_for(
                    routing_queue.join(), timeout=RX_ROUTING_DRAIN_SECONDS
                )
            except asyncio.TimeoutError:
                logger.warning(
                    f"RX routing for TAK server {tak_server_id} did not drain "
                    f"within {RX_ROUTING_DRAIN_SECONDS}s; "
                    f"discarding {routing_queue.qsize()} buffered message(s)"
                )
        for worker in workers:
            worker.cancel()
        await asyncio.gather(*workers, return_exceptions=True)

    def _extract_cot_messages(self, buffer: bytes) -> Tuple[List[bytes], bytes]:
        """
        Extract complete CoT XML messages from buffer.

        Only extracts <event>...</event> blocks. NO interpretation or filtering.

        Args:
            buffer: Buffer containing partial/complete CoT messages

        Returns:
            (complete_messages, remaining_buffer)
        """
        messages = []
        last_match_end = 0

        # One pass: collect messages and note where the last one ends
        for match in _COT_EVENT_RE.finditer(buffer):
            messages.append(match.group(0))
            last_match_end = match.end()

        return messages, buffer[last_match_end:]

    def _is_malicious_xml(self, cot_xml: bytes) -> bool:
        """
        Basic security check for obviously malicious XML.

        Only filters extreme cases like XXE attacks, billion laughs, etc.
        Does NOT filter based on content or CoT type.

        Args:
            cot_xml: Raw CoT XML bytes

        Returns:
            True if message should be dropped
        """
        # Check for XML entity attacks
        if b"<!ENTITY" in cot_xml or b"<!DOCTYPE" in cot_xml:
            return True

        # Check for suspicious nested depth (billion laughs attack)
        open_tags = cot_xml.count(b"<")
        if open_tags > 1000:  # Reasonable limit
            return True

        return False

    async def _get_stream_routes(self, tak_server_id: int) -> List[_StreamRoute]:
        """Streams that receive CoT from this TAK server, cached briefly.

        Served from ``_stream_route_cache`` when fresh; otherwise loaded
        off the event loop. ``invalidate_plugin_cache`` clears the cache
        whenever a stream changes.
        """
        cached = self._stream_route_cache.get(tak_server_id)
        now = time.monotonic()
        if cached and now - cached[0] < STREAM_ROUTE_CACHE_TTL_SECONDS:
            return cached[1]

        routes = await asyncio.get_running_loop().run_in_executor(
            None, QueuedCOTService._load_stream_routes, tak_server_id
        )
        self._stream_route_cache[tak_server_id] = (time.monotonic(), routes)
        return routes

    @staticmethod
    def _load_stream_routes(tak_server_id: int) -> List[_StreamRoute]:
        """Query the streams for a TAK server (runs in an executor thread)."""
        from models.stream import Stream
        from sqlalchemy import or_
        import app as flask_app

        with flask_app.app.app_context():
            # Match streams via either the legacy single-server FK or the
            # stream_tak_servers junction table (2.0.0 many-to-many). Without
            # the junction-side clause, multi-server streams drop every event
            # from any TAK server that isn't referenced by the legacy FK.
            streams = Stream.query.filter(
                or_(
                    Stream.tak_server_id == tak_server_id,
                    Stream.tak_servers.any(id=tak_server_id),
                )
            ).all()
            return [
                _StreamRoute(s.id, s.name, s.plugin_type, s.is_active)
                for s in streams
            ]

    async def _create_output_plugin(self, stream: _StreamRoute, plugin_manager):
        """Build, start and cache the output plugin for a stream.

        Must be called inside an app context while holding the stream's
        ``_plugin_init_locks`` entry. The plugin is cached only after
        ``start()`` succeeds, so no other worker can use it half-started.
        Returns None when the stream has no usable output plugin.
        """
        from plugins.base_plugin import BaseOutputPlugin
        from models.stream import Stream

        stream_row = Stream.query.filter_by(id=stream.id).first()
        if stream_row is None:
            logger.debug(f"Stream {stream.id} no longer exists")
            return None

        # Create new plugin instance
        plugin = plugin_manager.get_plugin(
            stream.plugin_type, stream_row.get_plugin_config()
        )

        if not plugin:
            logger.debug(f"No plugin instance for {stream.plugin_type}")
            return None

        # Check if plugin is an output plugin (inherits from BaseOutputPlugin)
        if not isinstance(plugin, BaseOutputPlugin):
            logger.debug(
                f"Plugin {stream.plugin_type} is not an output plugin, skipping"
            )
            return None  # Skip GPS plugins

        # Call start() if the plugin has it (for persistent connections)
        if hasattr(plugin, "start") and callable(getattr(plugin, "start")):
            try:
                await plugin.start()
                logger.info(
                    f"Initialized output plugin {stream.plugin_type} for stream {stream.name}"
                )
            except Exception as e:
                logger.error(
                    f"Failed to start plugin {stream.plugin_type}: {e}",
                    exc_info=True,
                )
                return None

        # Cache the plugin instance
        self._output_plugin_cache[stream.id] = plugin
        logger.debug(f"Cached new plugin instance for stream {stream.id}")
        return plugin

    async def _route_cot_to_plugins(self, cot_xml: bytes, tak_server_id: int):
        """
        Route CoT message to all output plugins for this TAK server.

        Args:
            cot_xml: Raw CoT XML bytes
            tak_server_id: TAK server identifier
        """
        from plugins.plugin_manager import get_plugin_manager
        import app as flask_app

        try:
            # Filter out TrakBridge's own identity heartbeats echoed back by the TAK server
            try:
                from defusedxml import ElementTree as DefusedET

                root = DefusedET.fromstring(cot_xml)
                uid = root.get("uid", "")
                if uid.startswith("trakbridge-"):
                    logger.debug(f"Skipping TrakBridge identity CoT echo: {uid}")
                    return
            except Exception:
                pass  # If parsing fails, let the message through for plugins to handle

            # Streams for this TAK server come from a short-lived cache
            # (cleanup_spec 2.5); the database is only queried on a miss.
            streams = await self._get_stream_routes(tak_server_id)
            logger.debug(
                f"Found {len(streams)} streams for TAK server {tak_server_id}"
            )

            # Ensure we're in an app context for database access
            # Use the global app instance from app.py
            with flask_app.app.app_context():
                plugin_manager = get_plugin_manager()

                for stream in streams:
                    # Skip disabled streams
                    if not stream.is_active:
                        logger.debug(
                            f"Skipping disabled stream {stream.id} ({stream.name})"
                        )
                        continue

                    logger.debug(
                        f"Processing stream {stream.id} ({stream.name}) with plugin {stream.plugin_type}"
                    )

                    # Check if we have a cached plugin instance
                    plugin = self._output_plugin_cache.get(stream.id)
                    if plugin is not None:
                        logger.debug(
                            f"Using cached plugin instance for stream {stream.id}"
                        )
                    else:
                        # RX routing workers run concurrently: only one may
                        # create and start the plugin for a given stream.
                        lock = self._plugin_init_locks.setdefault(
                            stream.id, asyncio.Lock()
                        )
                        async with lock:
                            plugin = self._output_plugin_cache.get(stream.id)
                            if plugin is None:
                                plugin = await self._create_output_plugin(
                                    stream, plugin_manager
                                )
                        if plugin is None:
                            continue

                    logger.debug(
                        f"Routing CoT message to output plugin: {stream.plugin_type} (stream: {stream.name})"
                    )

                    # Route to plugin (with timeout)
                    try:
                        await asyncio.wait_for(
                            plugin.handle_cot_message(cot_xml, tak_server_id),
                            timeout=10.0,
                        )
                        logger.debug(f"Successfully routed CoT to {stream.plugin_type}")

                        # Track message in memory (will be flushed periodically)
                        self._output_stats[stream.id] = (
                            self._output_stats.get(stream.id, 0) + 1
                        )

                        # Flush stats to database if interval elapsed
                        await self._flush_output_stats_if_needed(stream.id)

                    except asyncio.TimeoutError:
                        logger.warning(
                            f"Plugin {stream.plugin_type} timed out handling CoT"
                        )
                    except Exception as e:
                        logger.error(
                            f"Plugin {stream.plugin_type} failed: {e}", exc_info=True
                        )

        except Exception as e:
            logger.error(f"Failed to route CoT message: {e}")

    async def _flush_output_stats_if_needed(self, stream_id: int):
        """Flush output plugin stats to database if flush interval has elapsed and messages accumulated"""
        count = self._output_stats.get(stream_id, 0)

        # Skip if no messages to flush
        if count == 0:
            return

        now = datetime.now(timezone.utc)
        last_flush = self._stats_last_flush.get(stream_id)

        # Flush if interval elapsed or never flushed
        if (
            last_flush is None
            or (now - last_flush).total_seconds() >= self._stats_flush_interval
        ):
            await self._flush_output_stats(stream_id)
            self._stats_last_flush[stream_id] = now

        # Periodic cleanup (non-blocking)
        if (
            now - self._last_stats_cleanup
        ).total_seconds() >= self._stats_cleanup_interval:
            self._cleanup_stale_output_stats()
            self._last_stats_cleanup = now

    async def _flush_output_stats(self, stream_id: int = None):
        """Flush output plugin stats to database

        Args:
            stream_id: Specific stream to flush, or None to flush all
        """
        # Determine which streams to flush
        stream_ids = [stream_id] if stream_id else list(self._output_stats.keys())

        # Take the counts before writing: routing workers keep counting
        # while the write runs in its thread, and those must not be lost
        counts = {}
        for sid in stream_ids:
            count = self._output_stats.get(sid, 0)
            if count > 0:
                counts[sid] = count
                self._output_stats[sid] = 0
                self._stats_last_flush[sid] = datetime.now(timezone.utc)

        if not counts:
            return

        try:
            # The database write must not block the event loop
            await asyncio.get_running_loop().run_in_executor(
                None, QueuedCOTService._write_output_stats, counts
            )
            logger.debug(f"Flushed output stats for {len(counts)} streams")
        except Exception as e:
            logger.error(f"Failed to flush output stats: {e}")
            # Restore the counts so the next flush retries them
            for sid, count in counts.items():
                self._output_stats[sid] = self._output_stats.get(sid, 0) + count

    @staticmethod
    def _write_output_stats(counts: Dict[int, int]) -> None:
        """Add message counts to their streams in one transaction.

        Runs in an executor thread, so it opens its own app context."""
        import app as flask_app
        from database import db
        from models.stream import Stream

        with flask_app.app.app_context():
            try:
                for sid, count in counts.items():
                    stream = db.session.get(Stream, sid)
                    if stream:
                        stream.update_stats(messages_sent=count)
                        logger.debug(f"Flushing {count} messages for stream {sid}")
                db.session.commit()
            except Exception:
                db.session.rollback()
                raise

    def _cleanup_stale_output_stats(self):
        """Remove entries for deleted/disabled streams to prevent memory leaks"""
        from models.stream import Stream
        from database import db

        try:
            # Quick check: if under limit, skip cleanup
            if len(self._output_stats) < self._stats_max_entries:
                return

            # Get active stream IDs
            active_stream_ids = {
                s[0]
                for s in db.session.query(Stream.id)
                .filter(Stream.is_active == True)
                .all()
            }

            # Remove stale entries
            stale_ids = set(self._output_stats.keys()) - active_stream_ids
            for sid in stale_ids:
                del self._output_stats[sid]
                self._stats_last_flush.pop(sid, None)

            if stale_ids:
                logger.info(f"Cleaned up {len(stale_ids)} stale stream stat entries")

        except Exception as e:
            # Non-critical, just log
            logger.error(f"Error cleaning up stale stats: {e}")

    def _get_tak_circuit_breaker(self, tak_server_id: int):
        """Get or create circuit breaker for TAK server connection"""
        try:
            from services.circuit_breaker import (
                get_circuit_breaker_manager,
                CircuitBreakerConfig,
            )

            # Load circuit breaker configuration from performance config or defaults
            cb_config = {}
            try:
                if hasattr(self, "performance_config") and self.performance_config:
                    cb_config = self.performance_config.get("circuit_breaker", {})
                else:
                    # Load performance config if not available
                    perf_config = self.load_performance_config()
                    cb_config = perf_config.get("circuit_breaker", {})
            except Exception as e:
                logger.debug(
                    f"Could not load circuit breaker config: {e}, using defaults"
                )
                cb_config = {}

            # Create circuit breaker config for TAK connections
            circuit_config = CircuitBreakerConfig(
                failure_threshold=cb_config.get("failure_threshold", 3),
                recovery_timeout=cb_config.get("recovery_timeout", 60.0),
                timeout=cb_config.get("timeout", 30.0),
                half_open_max_calls=cb_config.get("half_open_max_calls", 3),
                # One real established connection is the strongest recovery
                # proof; requiring more leaves the breaker stuck HALF_OPEN
                # when health probes are unreliable alongside a live
                # worker connection.
                success_threshold=cb_config.get("success_threshold", 1),
                health_check_interval=cb_config.get("health_check_interval", 30.0),
                # Probes do DB + config + TLS handshake work; the 10s
                # default timed out in the field while a real connect
                # succeeded in 83ms.
                health_check_timeout=cb_config.get("health_check_timeout", 20.0),
            )

            # Get circuit breaker for this TAK server
            manager = get_circuit_breaker_manager()
            service_name = f"tak_server_{tak_server_id}"

            if service_name not in manager.circuit_breakers:
                circuit_breaker = manager.get_circuit_breaker(
                    service_name, circuit_config
                )
                # Set up health check for this TAK server (but only if we have an event loop)
                try:
                    import asyncio

                    asyncio.get_running_loop()
                    circuit_breaker.set_health_check(
                        lambda: self._tak_health_check(tak_server_id)
                    )
                except RuntimeError:
                    # No event loop running, skip health check setup for now
                    logger.debug(
                        f"No event loop available, skipping health check setup for TAK server {tak_server_id}"
                    )
                logger.info(
                    f"Circuit breaker initialized for TAK server {tak_server_id}"
                )

            return manager.get_circuit_breaker(service_name, circuit_config)

        except Exception as e:
            logger.error(
                f"Failed to initialize circuit breaker for TAK server {tak_server_id}: {e}"
            )
            return None

    @staticmethod
    async def _fetch_tak_server_dto(tak_server_id: int):
        """Load the TakServer row as a DTO without blocking the event loop.

        Synchronous ORM access is subject to DB locks (stream status
        writes) — run it in an executor like the other DB paths do."""
        from models.tak_server import TakServer
        from models.dto import TakServerDTO
        import app as flask_app

        def _query():
            with flask_app.app.app_context():
                tak_server_orm = TakServer.query.get(tak_server_id)
                if not tak_server_orm:
                    return None
                return TakServerDTO.from_orm(tak_server_orm)

        return await asyncio.get_event_loop().run_in_executor(None, _query)

    async def _tak_health_check(self, tak_server_id: int) -> bool:
        """Health check for TAK server connectivity"""
        timings = {"db": 0.0, "config": 0.0, "connect": 0.0, "cleanup": 0.0}
        start = time.monotonic()
        try:
            tak_server = await QueuedCOTService._fetch_tak_server_dto(
                tak_server_id
            )
            timings["db"] = time.monotonic() - start
            if not tak_server:
                return False

            phase = time.monotonic()
            test_config = self._create_pytak_config(tak_server)
            timings["config"] = time.monotonic() - phase

            phase = time.monotonic()
            try:
                test_connection = await asyncio.wait_for(
                    pytak.protocol_factory(test_config),
                    timeout=5.0,  # Short timeout for health check
                )
            finally:
                # pytak has loaded the cert/key into its SSL context by now
                QueuedCOTService._cleanup_pytak_config_files(test_config)
            timings["connect"] = time.monotonic() - phase

            # Clean up test connection — best effort only. The health
            # signal ends at the successful connect: TAK Server delays the
            # TLS close handshake until its subscription reaper runs
            # (~30s), so wait_closed() can stall far past the probe
            # timeout. A stalled goodbye must not fail the probe.
            if test_connection:
                phase = time.monotonic()
                try:
                    await asyncio.wait_for(
                        self._cleanup_connection(test_connection), timeout=2.0
                    )
                except Exception:
                    # Force-close so the socket doesn't leak; the server
                    # reaps its side of the subscription on its own.
                    try:
                        if (
                            isinstance(test_connection, tuple)
                            and len(test_connection) == 2
                        ):
                            test_connection[1].transport.abort()
                        else:
                            test_connection.transport.abort()
                    except Exception:
                        pass
                timings["cleanup"] = time.monotonic() - phase
                return True

            return False

        except Exception as e:
            logger.debug(f"TAK server {tak_server_id} health check failed: {e}")
            return False
        finally:
            total = time.monotonic() - start
            if total > SLOW_PROBE_WARN_SECONDS:
                logger.warning(
                    f"TAK server {tak_server_id} health check slow "
                    f"({total:.1f}s): db={timings['db']:.1f}s "
                    f"config={timings['config']:.1f}s "
                    f"connect={timings['connect']:.1f}s "
                    f"cleanup={timings['cleanup']:.1f}s"
                )

    async def _create_pytak_connection(self, tak_server):
        """
        Create PyTAK connection with circuit breaker protection.
        """
        if not PYTAK_AVAILABLE:
            logger.error("PyTAK not available. Cannot create connection.")
            return None

        # Get circuit breaker for this TAK server
        circuit_breaker = self._get_tak_circuit_breaker(tak_server.id)

        async def _do_connection():
            logger.info(f"Creating PyTAK connection for {tak_server.name}")

            # Create PyTAK configuration
            config = self._create_pytak_config(tak_server)

            # Create connection using PyTAK's protocol factory with timeout
            logger.debug(
                f"Attempting to connect to TAK server {tak_server.name} "
                f"at {tak_server.host}:{tak_server.port}"
            )

            # Add timeout to prevent hanging
            try:
                connection_result = await asyncio.wait_for(
                    pytak.protocol_factory(config),
                    timeout=30.0,  # 30 second timeout
                )
            finally:
                # pytak has loaded the cert/key into its SSL context by now
                QueuedCOTService._cleanup_pytak_config_files(config)
            return connection_result

        try:
            if circuit_breaker:
                # Use circuit breaker to protect connection attempt
                connection_result = await circuit_breaker.call(_do_connection)
            else:
                # Fallback to direct connection if circuit breaker not available
                logger.debug(
                    f"Circuit breaker not available for TAK server {tak_server.id}, using direct connection"
                )
                connection_result = await _do_connection()

            # Handle the connection result (might be a tuple for TCP)
            if isinstance(connection_result, tuple) and len(connection_result) == 2:
                reader, writer = connection_result
                logger.info(
                    f"Received (reader, writer) tuple for TAK server {tak_server.name}"
                )
                return (reader, writer)
            else:
                logger.info(
                    f"Received single connection object for TAK server {tak_server.name}"
                )
                return connection_result

        except asyncio.TimeoutError:
            error_msg = f"Timeout connecting to TAK server {tak_server.name}"
            logger.error(error_msg)
            return None
        except CircuitOpenError as e:
            # Expected fast-fail while the breaker gates reconnection attempts;
            # the worker's backoff loop will retry after the recovery window.
            logger.warning(
                f"Circuit breaker open for TAK server {tak_server.name}, "
                f"skipping connection attempt: {e}"
            )
            return None
        except Exception as e:
            error_msg = f"Failed to connect to TAK server {tak_server.name}: {e}"
            logger.error(error_msg)
            return None

    def _create_pytak_config(self, tak_server):
        """Create PyTAK configuration from TAK server settings"""
        from configparser import ConfigParser

        config = ConfigParser(interpolation=None)
        config.add_section("pytak")

        # Determine protocol
        protocol = "tls" if tak_server.protocol.lower() in ["tls", "ssl"] else "tcp"
        config.set(
            "pytak", "COT_URL", f"{protocol}://{tak_server.host}:{tak_server.port}"
        )

        # Add TLS configuration if needed
        if protocol == "tls":
            config.set(
                "pytak", "PYTAK_TLS_DONT_VERIFY", str(not tak_server.verify_ssl).lower()
            )

            # Trust anchors: the uploaded CA plus any CA chain in the P12
            trusted_ca_parts = [getattr(tak_server, "ca_cert", None)]

            # Handle P12 certificate if available
            if tak_server.cert_p12 and len(tak_server.cert_p12) > 0:
                try:
                    cert_pem, key_pem, p12_ca_pem = (
                        QueuedCOTService._extract_p12_certificate(
                            tak_server.cert_p12, tak_server.get_cert_password()
                        )
                    )
                    cert_path, key_path = QueuedCOTService._create_temp_cert_files(
                        cert_pem, key_pem
                    )
                    QueuedCOTService._track_temp_file(config, cert_path)
                    QueuedCOTService._track_temp_file(config, key_path)
                    config.set("pytak", "PYTAK_TLS_CLIENT_CERT", cert_path)
                    config.set("pytak", "PYTAK_TLS_CLIENT_KEY", key_path)
                    trusted_ca_parts.append(p12_ca_pem)
                except Exception as e:
                    logger.error(f"Failed to configure P12 certificate: {e}")

            ca_pem = b"".join(part for part in trusted_ca_parts if part)
            if ca_pem:
                try:
                    ca_fd, ca_path = tempfile.mkstemp(
                        suffix=".pem", prefix="tak_ca_"
                    )
                    # Record the path before writing so callers can
                    # clean it up even if the write fails.
                    QueuedCOTService._track_temp_file(config, ca_path)
                    config.set("pytak", "PYTAK_TLS_CLIENT_CAFILE", ca_path)
                    with os.fdopen(ca_fd, "wb") as ca_file:
                        ca_file.write(ca_pem)
                except Exception as e:
                    logger.error(f"Failed to write CA certificate file: {e}")

            # pytak's SSL context trusts nothing beyond the CA file it is
            # given, so without a configured CA fall back to the system
            # (certifi) bundle rather than leaving no trust anchors at all.
            if not config.get("pytak", "PYTAK_TLS_CLIENT_CAFILE", fallback=None):
                import certifi

                config.set("pytak", "PYTAK_TLS_CLIENT_CAFILE", certifi.where())
                logger.debug(
                    f"No CA configured for TAK server '{tak_server.name}'; "
                    f"verifying against the system trust store"
                )

        logger.debug(
            f"Created PyTAK config for {tak_server.name}: {dict(config['pytak'])}"
        )
        return config["pytak"]

    async def _transmit_batch(self, batch: List[bytes], connection, tak_server) -> bool:
        """
        Transmit a batch of events to the TAK server.

        The circuit breaker does NOT wrap this path: it gates connection
        establishment only. Socket health is signalled by exceptions so the
        TX loop can break and the worker can reconnect.

        Args:
            batch: List of COT event bytes
            connection: PyTAK connection object
            tak_server: TAK server configuration

        Returns:
            True if transmission logically succeeded, False on non-socket
            failures (e.g. unusable connection object).

        Raises:
            ConnectionError, OSError, ssl.SSLError: the socket is dead; the
            caller must abandon this connection and reconnect.
        """
        if not batch:
            return True

        async def _do_transmission():
            # Handle the case where connection might be a tuple (reader, writer)
            if isinstance(connection, tuple) and len(connection) == 2:
                reader, writer = connection
                use_writer = True
            else:
                reader = connection
                writer = None
                use_writer = False

            # Per-server rolling summary (flushed to INFO periodically). The
            # tx_loop calls flush_tx_summary() each iteration; here we just
            # record. Full XML stays at DEBUG for reject diagnostics.
            summary = self._tx_summaries.setdefault(tak_server.id, _TxSummary())

            # Transmit all events in the batch
            batch_success = True
            for i, event in enumerate(batch):
                try:
                    logger.debug(
                        f"TX -> {tak_server.name} (event {i + 1}/{len(batch)}, "
                        f"{len(event)} bytes): {_summarise_cot_for_log(event)}"
                    )
                    logger.debug(
                        f"TX payload -> {tak_server.name}: "
                        f"{event.decode('utf-8', errors='replace')}"
                    )
                    sent = False
                    # Send the event using the appropriate method
                    if use_writer and writer:
                        # Use writer for TCP connections
                        writer.write(event)
                        await writer.drain()
                        sent = True
                    elif hasattr(reader, "send"):
                        # Use reader.send for other connection types
                        await reader.send(event)
                        sent = True
                    else:
                        logger.error(
                            f"No suitable send method found for TAK server '{tak_server.name}'. "
                            f"Event {i + 1} not transmitted."
                        )
                        batch_success = False

                    # Only record after a confirmed write so the diagnostic
                    # counters reflect bytes actually committed to the socket.
                    if sent:
                        summary.record(_extract_callsign(event))
                        self._bump_tx_written_uid(tak_server.id, event)

                except (ConnectionError, OSError, ssl.SSLError) as e:
                    logger.error(
                        f"Error transmitting event {i + 1} to TAK server '{tak_server.name}': {e}"
                    )
                    # Connection is dead, no point sending remaining events
                    raise
                except Exception as e:
                    logger.error(
                        f"Error transmitting event {i + 1} to TAK server '{tak_server.name}': {e}"
                    )
                    batch_success = False

            if batch_success:
                logger.debug(
                    f"Successfully transmitted batch of {len(batch)} events to TAK server '{tak_server.name}'"
                )
            else:
                logger.warning(
                    f"Some events in batch failed transmission to TAK server '{tak_server.name}'"
                )

            return batch_success

        # Socket errors propagate to the TX loop, which breaks so the worker
        # abandons the dead connection and reconnects. Per-event non-socket
        # errors are absorbed into the bool result by _do_transmission itself.
        return await _do_transmission()

    async def _cleanup_connection(self, connection):
        """Cleanup PyTAK connection"""
        try:
            # Handle the case where connection might be a tuple (reader, writer)
            if isinstance(connection, tuple) and len(connection) == 2:
                reader, writer = connection
                try:
                    writer.close()
                    await writer.wait_closed()
                    logger.debug("Closed writer connection")
                except Exception as e:
                    logger.debug(f"Error closing writer: {e}")
            elif hasattr(connection, "close"):
                try:
                    await connection.close()
                    logger.debug("Closed reader connection")
                except Exception as e:
                    logger.debug(f"Error closing reader: {e}")
        except Exception as e:
            logger.error(f"Error cleaning up connection: {e}")

    async def enqueue_event(self, event: bytes, tak_server_id: int) -> bool:
        """
        Enqueue a COT event using the queue manager.

        Args:
            event: COT event bytes
            tak_server_id: TAK server identifier

        Returns:
            True if successfully enqueued
        """
        # Ensure queue exists before enqueueing
        await self.queue_manager.create_queue(tak_server_id)
        return await self.queue_manager.enqueue_event(tak_server_id, event)

    async def enqueue_with_replacement(
        self, events: List[bytes], tak_server_id: int
    ) -> bool:
        """
        Enqueue events with replacement logic for same devices.

        Args:
            events: List of COT events
            tak_server_id: TAK server identifier

        Returns:
            True if successfully processed
        """
        try:
            # Get device state manager
            device_manager = self.device_state_managers.get(tak_server_id)
            if not device_manager:
                logger.debug(f"No device state manager for TAK server {tak_server_id}")
                device_manager = None

            # Process each event and build processing plan
            processed_events = 0
            removed_events = 0
            uids_to_remove = []
            events_to_enqueue = []

            for event in events:
                # Extract UID and timestamp from event
                uid = self.extract_uid_from_cot_event(event)
                timestamp = self.extract_timestamp_from_cot_event(event)

                if not uid:
                    logger.warning("Event without UID, skipping replacement logic")
                    events_to_enqueue.append(event)
                    processed_events += 1
                    continue

                # Check if we should update this device
                should_update = True
                if device_manager and hasattr(device_manager, "should_update_device"):
                    should_update = device_manager.should_update_device(uid, timestamp)

                if should_update:
                    # Always mark for removal if we're updating (removes any stale events)
                    uids_to_remove.append(uid)
                    events_to_enqueue.append(event)
                    processed_events += 1
                else:
                    # Skip older events
                    logger.debug(f"Skipping older event for device {uid}")
                    continue

            # Remove old events for devices that will be updated
            if uids_to_remove:
                removed_count = await self.remove_events_by_uid(
                    tak_server_id, uids_to_remove
                )
                removed_events += removed_count

            # Add new events
            for event in events_to_enqueue:
                await self.queue_manager.enqueue_event(tak_server_id, event)

            # Log replacement statistics
            if processed_events > 0 or removed_events > 0:
                logger.debug(
                    f"Enqueue with replacement statistics: "
                    f"{processed_events} events processed, {removed_events} old events removed"
                )

            return True

        except Exception as e:
            logger.error(
                f"Failed to enqueue events with replacement for TAK server {tak_server_id}: {e}"
            )
            return False

    async def flush_queue(self, tak_server_id: int) -> int:
        """
        Flush all events from a TAK server's queue.

        Args:
            tak_server_id: TAK server identifier

        Returns:
            Number of events flushed
        """
        return await self.queue_manager.flush_queue(tak_server_id)

    def get_queue_status(self, tak_server_id: int) -> Dict[str, Any]:
        """
        Get comprehensive queue status for a TAK server.

        Args:
            tak_server_id: TAK server identifier

        Returns:
            Dictionary containing queue status and metrics
        """
        base_status = self.queue_manager.get_queue_status(tak_server_id)

        # Add worker status
        base_status["worker_running"] = tak_server_id in self.workers
        base_status["connection_active"] = tak_server_id in self.connections

        # Add monitoring metrics if available
        metrics = self.monitoring_service.get_queue_metrics(tak_server_id)
        if metrics:
            base_status["health_score"] = metrics.health_score
            base_status["trend_direction"] = metrics.trend_direction
            base_status["events_per_second"] = metrics.events_per_second
            base_status["average_wait_time"] = metrics.average_wait_time

        return base_status

    async def get_queue_metrics(self, tak_server_id: int) -> Dict[str, Any]:
        """
        Get queue metrics for a TAK server.

        Args:
            tak_server_id: TAK server identifier

        Returns:
            Dictionary containing queue metrics and status
        """
        # Ensure queue exists before getting metrics
        await self.queue_manager.create_queue(tak_server_id)

        # Get comprehensive queue status which includes metrics
        status = self.get_queue_status(tak_server_id)

        # Add queue_size key for test compatibility
        if "size" in status:
            status["queue_size"] = status["size"]

        return status

    def get_worker_status(self, tak_server_id: int) -> Dict[str, Any]:
        """Get status information for a specific worker with health validation"""
        # Check if worker exists and validate its health
        worker_healthy = False
        worker_exists = tak_server_id in self.workers

        if worker_exists:
            task = self.workers[tak_server_id]
            worker_healthy = not task.done() and not task.cancelled()

            # Additional health check: verify event loop is active
            try:
                if hasattr(task, "_loop") and task._loop and task._loop.is_closed():
                    worker_healthy = False
                    logger.debug(f"Worker {tak_server_id} has closed event loop")
            except Exception as e:
                logger.debug(f"Error checking worker {tak_server_id} event loop: {e}")
                worker_healthy = False

        status = {
            "worker_running": worker_healthy,  # Only True if worker exists AND is healthy
            "worker_exists": worker_exists,
            "connection_exists": tak_server_id in self.connections,
            "queue_size": 0,
            # Received CoT discarded because the RX routing buffer was full
            "rx_messages_dropped": self._rx_dropped.get(tak_server_id, 0),
        }

        # Get queue size from queue manager
        queue_status = self.queue_manager.get_queue_status(tak_server_id)
        if queue_status:
            status["queue_size"] = queue_status.get("size", 0)

        if worker_exists:
            task = self.workers[tak_server_id]
            status["worker_done"] = task.done()
            status["worker_cancelled"] = task.cancelled()

            # Log unhealthy worker detection
            if not worker_healthy:
                logger.warning(
                    f"Detected unhealthy worker for TAK server {tak_server_id}: "
                    f"done={task.done()}, cancelled={task.cancelled()}"
                )

        return status

    async def start_monitoring(self):
        """Start the queue monitoring service"""
        await self.monitoring_service.start_monitoring()

    async def stop_monitoring(self):
        """Stop the queue monitoring service"""
        await self.monitoring_service.stop_monitoring()

    async def on_configuration_change(self, new_config: Dict[str, Any]):
        """
        Handle configuration changes by notifying queue manager.

        Args:
            new_config: New configuration dictionary
        """
        try:
            logger.info("Configuration change detected in COT service")
            logger.debug(
                f"Configuration change tracking - active workers before: {list(self.workers.keys())}"
            )
            logger.debug(f"Configuration change timestamp: {datetime.now(timezone.utc)}")
            logger.debug(
                f"Configuration change context: singleton_id={id(self)}, worker_count={len(self.workers)}"
            )

            # Log configuration changes that might affect workers
            affected_servers = []
            for tak_server_id in self.workers.keys():
                logger.debug(
                    f"Configuration change detected for TAK server {tak_server_id}, stopping existing workers"
                )
                affected_servers.append(tak_server_id)

            if affected_servers:
                logger.debug(
                    f"Configuration change will affect {len(affected_servers)} TAK servers: {affected_servers}"
                )
            else:
                logger.debug(
                    "Configuration change detected but no active workers to affect"
                )

            # Update configuration tracking
            self.config_change_count += 1
            self.last_config_change_timestamp = datetime.now(timezone.utc)

            # Update queue manager configuration
            await self.queue_manager.on_configuration_change(new_config)

            # Log configuration change
            logger.debug(
                f"Configuration change tracking - active workers after: {list(self.workers.keys())}"
            )
            logger.debug(
                f"Configuration change #{self.config_change_count} processing completed at {self.last_config_change_timestamp}"
            )
            logger.info("Queue configuration updated due to configuration change")

        except Exception as e:
            logger.error(f"Failed to handle configuration change: {e}")

    async def stop_worker(self, tak_server_id: int):
        """
        Enhanced worker cleanup with verification.

        Args:
            tak_server_id: TAK server identifier
        """
        logger.debug(
            f"Stopping worker for TAK server {tak_server_id} at {datetime.now(timezone.utc)}"
        )
        logger.debug(
            f"Pre-stop worker registry state: {list(self.workers.keys())} active workers"
        )

        # Cancel worker task with verification
        if tak_server_id in self.workers:
            task = self.workers[tak_server_id]
            task.cancel()
            try:
                await asyncio.wait_for(task, timeout=5.0)
            except (asyncio.CancelledError, asyncio.TimeoutError):
                pass
            del self.workers[tak_server_id]
            logger.debug(
                f"Worker task stopped and removed from registry for TAK server {tak_server_id} at {datetime.now(timezone.utc)}"
            )
            logger.debug(
                f"Worker mapping removed: TAK_server_{tak_server_id} no longer mapped"
            )
            logger.debug(
                f"Remaining worker mappings: {[(k, id(v)) for k, v in self.workers.items()]}"
            )

        # Reset circuit breaker so restart gets a clean connection
        try:
            circuit_breaker = self._get_tak_circuit_breaker(tak_server_id)
            if circuit_breaker:
                await circuit_breaker.manual_reset()
                logger.info(
                    f"Circuit breaker reset for TAK server {tak_server_id} during worker stop"
                )
        except Exception as e:
            logger.debug(
                f"Could not reset circuit breaker for TAK server {tak_server_id}: {e}"
            )

        # Remove queue and cleanup
        await self.queue_manager.remove_queue(tak_server_id)

        # Cleanup device state manager
        if tak_server_id in self.device_state_managers:
            del self.device_state_managers[tak_server_id]

        # Close the StreamWriter for this TAK server. Required: cancelling
        # the worker task does not deterministically run the loop's finally
        # block (where _cleanup_connection lives) before this method
        # returns, so without an explicit close here the underlying TCP
        # socket stays half-open and TAK Server holds the old subscription
        # until its stale-timeout fires. That's the source of the
        # "two subscriptions on TAK Server after editing the config" bug.
        if tak_server_id in self.connections:
            connection = self.connections.pop(tak_server_id)
            try:
                await self._cleanup_connection(connection)
            except Exception as e:
                logger.debug(
                    f"Error closing connection for TAK server " f"{tak_server_id}: {e}"
                )

        logger.debug(
            f"Complete cleanup finished for TAK server {tak_server_id} at {datetime.now(timezone.utc)}"
        )
        logger.debug(
            f"Post-cleanup worker registry state: {list(self.workers.keys())} active workers"
        )

    async def stop_all_workers_for_server(self, tak_server_id: int):
        """
        Comprehensive cleanup for all workers associated with a TAK server.

        Args:
            tak_server_id: TAK server identifier
        """
        # Get TAK server name for better logging
        from models.tak_server import TakServer

        tak_server_name = "Unknown"
        try:
            tak_server = TakServer.query.get(tak_server_id)
            if tak_server:
                tak_server_name = tak_server.name or f"TAK Server {tak_server_id}"
        except Exception:
            tak_server_name = f"TAK Server {tak_server_id}"

        logger.debug(
            f"Comprehensive worker cleanup for TAK server {tak_server_id} ({tak_server_name}) at {datetime.now(timezone.utc)}"
        )
        logger.debug(
            f"Pre-comprehensive-cleanup worker registry: {list(self.workers.keys())}"
        )

        # Force stop any remaining workers
        tasks_to_cancel = []
        for worker_id, task in list(self.workers.items()):
            if worker_id == tak_server_id:
                tasks_to_cancel.append(task)

        if tasks_to_cancel:
            logger.warning(
                f"Found {len(tasks_to_cancel)} workers to force-stop for TAK server '{tak_server_name}'"
            )
            logger.debug(
                f"Force-stopping tasks: {[id(task) for task in tasks_to_cancel]}"
            )
            for task in tasks_to_cancel:
                task.cancel()

            # Wait for all cancellations
            await asyncio.gather(*tasks_to_cancel, return_exceptions=True)
            logger.debug(
                f"Force-cancelled worker mappings for TAK server '{tak_server_name}'"
            )

        # Ensure cleanup
        await self.stop_worker(tak_server_id)
        logger.debug(
            f"Comprehensive cleanup completed - final worker mappings: {[(k, id(v)) for k, v in self.workers.items()]}"
        )

    async def restart_worker(self, tak_server_id: int) -> bool:
        """
        Restart worker for a TAK server with updated configuration.

        This is useful when TAK server configuration changes and needs to be
        applied without restarting the entire application.

        Args:
            tak_server_id: TAK server identifier

        Returns:
            True if restart successful, False otherwise
        """
        from models.tak_server import TakServer
        from models.dto import TakServerDTO
        import app as flask_app

        logger.info(f"Restarting worker for TAK server {tak_server_id}")

        try:
            # Stop existing worker
            await self.stop_all_workers_for_server(tak_server_id)

            # Small delay to ensure cleanup completes
            await asyncio.sleep(0.5)

            # Get updated server configuration from database
            with flask_app.app.app_context():
                from database import db

                # Force fresh query from database by expiring all cached objects
                db.session.expire_all()

                tak_server_orm = TakServer.query.get(tak_server_id)
                if not tak_server_orm:
                    logger.error(f"TAK server {tak_server_id} not found for restart")
                    return False

                # Refresh from database to ensure we have latest values
                db.session.refresh(tak_server_orm)

                # Check if server is enabled
                if not getattr(tak_server_orm, "enabled", True):
                    logger.info(
                        f"TAK server {tak_server_id} is disabled, not restarting worker"
                    )
                    return False

                # Log the values we're loading for debugging
                logger.debug(
                    f"Loaded TAK server config for restart: "
                    f"name={tak_server_orm.name}, "
                    f"enable_rx={tak_server_orm.enable_rx}, "
                    f"identity_enabled={tak_server_orm.identity_enabled}, "
                    f"callsign={tak_server_orm.identity_callsign}, "
                    f"role={tak_server_orm.identity_role}, "
                    f"color={tak_server_orm.identity_team_color}, "
                    f"location={tak_server_orm.identity_location_mgrs}"
                )

                # Convert to DTO for use outside app context
                tak_server = TakServerDTO.from_orm(tak_server_orm)

                # Log DTO values for comparison
                logger.debug(
                    f"Created DTO for restart: "
                    f"color={tak_server.identity_team_color}, "
                    f"role={tak_server.identity_role}"
                )

            # Start worker with new configuration
            success = await self.start_worker(tak_server)

            if success:
                logger.info(
                    f"Successfully restarted worker for TAK server {tak_server_id}"
                )
            else:
                logger.warning(
                    f"Failed to restart worker for TAK server {tak_server_id}"
                )

            return success

        except Exception as e:
            logger.error(
                f"Error restarting worker for TAK server {tak_server_id}: {e}",
                exc_info=True,
            )
            return False

    def extract_uid_from_cot_event(self, event: bytes) -> Optional[str]:
        """
        Extract UID from COT event XML.

        Args:
            event: COT event as XML bytes

        Returns:
            UID string if found, None otherwise
        """
        try:
            # Parse XML and extract uid attribute (entity declarations refused)
            root = DefusedET.fromstring(event)
            uid = root.get("uid")
            return uid
        except Exception as e:
            logger.error(f"Failed to extract UID from COT event: {e}")
            return None

    def extract_timestamp_from_cot_event(self, event: bytes) -> Optional[datetime]:
        """
        Extract timestamp from COT event XML.

        Args:
            event: COT event as XML bytes

        Returns:
            Datetime object if found, None otherwise
        """
        try:
            # Parse XML and extract time attribute
            root = DefusedET.fromstring(event)
            time_str = root.get("time")
            if time_str:
                # Parse ISO format timestamp
                if time_str.endswith("Z"):
                    time_str = time_str[:-1] + "+00:00"
                timestamp = datetime.fromisoformat(time_str)
                # Ensure timezone aware
                if timestamp.tzinfo is None:
                    timestamp = timestamp.replace(tzinfo=timezone.utc)
                return timestamp
            return None
        except Exception as e:
            logger.error(f"Failed to extract timestamp from COT event: {e}")
            return None

    async def remove_events_by_uid(
        self, tak_server_id: int, uids_to_remove: List[str]
    ) -> int:
        """
        Remove events from queue by UID.

        Args:
            tak_server_id: TAK server identifier
            uids_to_remove: List of UIDs to remove

        Returns:
            Number of events removed
        """
        if tak_server_id not in self.queues:
            logger.error(f"Queue {tak_server_id} does not exist")
            return 0

        try:
            queue = self.queues[tak_server_id]
            removed_count = 0
            events_to_keep = []
            # Set membership: this runs per batch against the whole queue
            uids_to_remove = set(uids_to_remove)

            # Drain the queue and check each event
            while not queue.empty():
                try:
                    event = queue.get_nowait()
                    uid = self.extract_uid_from_cot_event(event)
                    if uid not in uids_to_remove:
                        events_to_keep.append(event)
                    else:
                        removed_count += 1
                except asyncio.QueueEmpty:
                    break

            # Put back the events we want to keep
            for event in events_to_keep:
                await queue.put(event)

            logger.debug(f"Removed {removed_count} events from queue {tak_server_id}")
            return removed_count

        except Exception as e:
            logger.error(
                f"Failed to remove events by UID from queue {tak_server_id}: {e}"
            )
            return 0

    async def invalidate_plugin_cache(self, stream_id: int = None):
        """
        Invalidate cached plugin instances to force reload with new config.

        Args:
            stream_id: Specific stream ID to invalidate, or None to invalidate all
        """
        # A stream changed: its TAK server membership or active flag may
        # have too, so drop every cached stream lookup.
        self._stream_route_cache.clear()

        if stream_id is not None:
            self._plugin_init_locks.pop(stream_id, None)
            if stream_id in self._output_plugin_cache:
                plugin = self._output_plugin_cache[stream_id]
                try:
                    if hasattr(plugin, "cleanup") and callable(
                        getattr(plugin, "cleanup")
                    ):
                        await plugin.cleanup()
                        logger.debug(f"Cleaned up plugin for stream {stream_id}")
                except Exception as e:
                    logger.error(
                        f"Error cleaning up plugin for stream {stream_id}: {e}"
                    )
                del self._output_plugin_cache[stream_id]
                logger.info(f"Invalidated plugin cache for stream {stream_id}")
        else:
            # Invalidate all
            for sid, plugin in list(self._output_plugin_cache.items()):
                try:
                    if hasattr(plugin, "cleanup") and callable(
                        getattr(plugin, "cleanup")
                    ):
                        await plugin.cleanup()
                except Exception as e:
                    logger.error(f"Error cleaning up plugin for stream {sid}: {e}")
            self._output_plugin_cache.clear()
            logger.info("Invalidated all plugin caches")

    def invalidate_plugin_cache_sync(self, stream_id: int = None):
        """
        Synchronous wrapper for invalidate_plugin_cache.
        Use this from Flask routes or other sync contexts.

        Args:
            stream_id: Specific stream ID to invalidate, or None to invalidate all
        """
        # Run the async invalidate_plugin_cache in the event loop
        if self.loop and self.loop.is_running():
            # Event loop is running, use run_coroutine_threadsafe
            future = asyncio.run_coroutine_threadsafe(
                self.invalidate_plugin_cache(stream_id), self.loop
            )
            # Wait for completion with timeout
            try:
                future.result(timeout=10.0)
            except Exception as e:
                logger.error(f"Error invalidating plugin cache: {e}")
        else:
            # Fallback: Just remove from cache without cleanup (shouldn't happen in normal operation)
            self._stream_route_cache.clear()
            if stream_id is not None:
                if stream_id in self._output_plugin_cache:
                    del self._output_plugin_cache[stream_id]
                    logger.warning(
                        f"Invalidated plugin cache for stream {stream_id} without cleanup (no event loop)"
                    )
            else:
                self._output_plugin_cache.clear()
                logger.warning(
                    "Invalidated all plugin caches without cleanup (no event loop)"
                )

    async def shutdown(self):
        """Shutdown the COT service and all workers"""
        try:
            self._running = False

            # Flush any pending output stats before shutdown
            logger.info("Flushing pending output stats before shutdown...")
            await self._flush_output_stats()

            # Cleanup output plugin instances (call cleanup if available)
            for stream_id, plugin in list(self._output_plugin_cache.items()):
                try:
                    if hasattr(plugin, "cleanup") and callable(
                        getattr(plugin, "cleanup")
                    ):
                        await plugin.cleanup()
                        logger.debug(f"Cleaned up plugin for stream {stream_id}")
                except Exception as e:
                    logger.error(
                        f"Error cleaning up plugin for stream {stream_id}: {e}"
                    )
            self._output_plugin_cache.clear()
            logger.debug("All output plugin instances cleaned up")

            # Stop all workers
            worker_mappings_before = [(k, id(v)) for k, v in self.workers.items()]
            logger.debug(
                f"Shutdown: stopping all workers with mappings: {worker_mappings_before}"
            )
            for tak_server_id in list(self.workers.keys()):
                await self.stop_worker(tak_server_id)
            logger.debug(
                f"Shutdown: all worker mappings cleared, final state: {[(k, id(v)) for k, v in self.workers.items()]}"
            )

            # Stop monitoring
            await self.stop_monitoring()

            logger.info("Enhanced COT service shutdown complete")

        except Exception as e:
            logger.error(f"Error during COT service shutdown: {e}")

    def log_comprehensive_status(self):
        """Log comprehensive status of the COT service"""
        try:
            active_workers = len(self.workers)
            active_connections = len(self.connections)

            logger.info(
                f"Enhanced COT Service Status: {active_workers} workers, "
                f"{active_connections} connections"
            )

            # Log queue manager status
            self.queue_manager.log_comprehensive_status()

            # Log individual queue status
            for tak_server_id in self.workers.keys():
                status = self.get_queue_status(tak_server_id)
                logger.debug(f"TAK Server {tak_server_id} status: {status}")

        except Exception as e:
            logger.error(f"Failed to log comprehensive status: {e}")

    # TDD Fallback mechanism methods (basic implementation for tests)
    def get_fallback_statistics(self) -> Dict[str, Any]:
        """Get fallback statistics for monitoring"""
        return self._fallback_stats.copy()

    def record_fallback_event(self, reason: str, error_message: str) -> None:
        """Record a fallback event for statistics"""
        self._fallback_stats["total_fallbacks"] += 1
        if reason not in self._fallback_stats["fallback_reasons"]:
            self._fallback_stats["fallback_reasons"][reason] = 0
        self._fallback_stats["fallback_reasons"][reason] += 1

        # Update fallback rate (simple calculation)
        total_attempts = (
            self._fallback_stats["total_fallbacks"] + self._parallel_health_successes
        )
        self._fallback_stats["fallback_rate"] = self._fallback_stats[
            "total_fallbacks"
        ] / max(1, total_attempts)

        # Track health for circuit breaker
        self._parallel_health_failures += 1
        if self._parallel_health_failures >= 3:
            self._circuit_breaker_open = True

    def record_successful_parallel_processing(self) -> None:
        """Record successful parallel processing for health tracking"""
        self._parallel_health_successes += 1
        # Reset failure count on successful processing
        if self._parallel_health_successes >= 3:
            self._parallel_health_failures = 0
            self._circuit_breaker_open = False

    def is_parallel_processing_healthy(self) -> bool:
        """Check if parallel processing is considered healthy"""
        return self._parallel_health_failures < 3

    def is_circuit_breaker_open(self) -> bool:
        """Check if circuit breaker is open (blocking parallel processing)"""
        # Check if circuit breaker should be closed due to recovery timeout
        if self._circuit_breaker_open and self._circuit_breaker_open_time:
            circuit_config = self.parallel_config.get("circuit_breaker", {})
            recovery_timeout = circuit_config.get("recovery_timeout", 60.0)
            if (
                datetime.now(timezone.utc) - self._circuit_breaker_open_time
            ).total_seconds() > recovery_timeout:
                self._circuit_breaker_open = False
                self._circuit_breaker_failures = 0
                self._circuit_breaker_open_time = None
                logger.info("Circuit breaker closed after recovery timeout")

        return self._circuit_breaker_open

    def _record_circuit_breaker_failure(self):
        """Record a circuit breaker failure and potentially open the circuit"""
        circuit_config = self.parallel_config.get("circuit_breaker", {})
        if not circuit_config.get("enabled", True):
            return

        self._circuit_breaker_failures += 1
        failure_threshold = circuit_config.get("failure_threshold", 3)

        if (
            self._circuit_breaker_failures >= failure_threshold
            and not self._circuit_breaker_open
        ):
            self._circuit_breaker_open = True
            self._circuit_breaker_open_time = datetime.now(timezone.utc)
            logger.warning(
                f"Circuit breaker opened after {self._circuit_breaker_failures} failures"
            )

    def _record_circuit_breaker_success(self):
        """Record a successful operation and reset failure count"""
        if self._circuit_breaker_failures > 0:
            self._circuit_breaker_failures = 0
            logger.debug(
                "Circuit breaker failure count reset after successful operation"
            )

    # Static utility methods moved from EnhancedCOTService
    @staticmethod
    def _safe_float_convert(value: Any, default: float = 0.0) -> float:
        """Safely convert a value to float, handling various input types"""
        if value is None:
            return default

        # Handle datetime objects (return default)
        if isinstance(value, datetime):
            logger.warning(
                f"Datetime object passed where float expected: {value}, using default {default}"
            )
            return default

        try:
            return float(value)
        except (ValueError, TypeError) as e:
            logger.warning(
                f"Could not convert {value} (type: {type(value)}) to float: {e}, "
                f"using default {default}"
            )
            return default

    @staticmethod
    def _generate_cot_xml(event_data: Dict[str, Any]) -> bytes:
        """Generate COT XML using proper detailed format"""
        try:
            # Always use manual formatting to avoid PyTAK time conversion issues
            # PyTAK's cot_time() function may have issues with datetime objects
            time_str = event_data["time"].strftime("%Y-%m-%dT%H:%M:%SZ")
            start_str = event_data["start"].strftime("%Y-%m-%dT%H:%M:%SZ")
            stale_str = event_data["stale"].strftime("%Y-%m-%dT%H:%M:%SZ")

            # Create COT event element
            cot_event = etree.Element("event")
            cot_event.set("version", "2.0")
            cot_event.set("uid", event_data["uid"])
            cot_event.set("type", event_data["type"])
            cot_event.set("time", time_str)
            cot_event.set("start", start_str)
            cot_event.set("stale", stale_str)
            cot_event.set("how", event_data["how"])

            # Add point element with proper attribute order and safe conversions
            point_attr = {
                "lat": f"{event_data['lat']:.8f}",
                "lon": f"{event_data['lon']:.8f}",
                "hae": f"{event_data['hae']:.2f}",  # Ensure float formatting
                "ce": f"{event_data['ce']:.2f}",  # Ensure float formatting
                "le": f"{event_data['le']:.2f}",  # Ensure float formatting
            }
            etree.SubElement(cot_event, "point", attrib=point_attr)

            # Add detail element
            detail = etree.SubElement(cot_event, "detail")

            # No takv element here: feed items are not TAK clients. The p-p
            # link to the bridge identity is added per TAK server at fan-out
            # time (see add_parent_link).

            # Check if this is a team member and add appropriate elements
            is_team_member = event_data.get("team_member_enabled", False)

            # Add contact info with endpoint (important for TAK Server)
            contact = etree.SubElement(detail, "contact")
            contact.set("callsign", event_data["callsign"])

            if is_team_member:
                # Team member specific contact format
                contact.set("endpoint", "*:-1:stcp")
                # Note: Team members do NOT have xmppUsername attribute

                # Add uid element for team members (Droid attribute)
                uid = etree.SubElement(detail, "uid")
                uid.set("Droid", event_data["callsign"])

                # Add precisionlocation element
                precision = etree.SubElement(detail, "precisionlocation")
                precision.set("altsrc", "DTED0")
                precision.set("geopointsrc", "USER")

                # Add __group element with role and color
                group = etree.SubElement(detail, "__group")
                group.set("role", event_data.get("team_role", ""))
                group.set("name", event_data.get("team_color", ""))

                # Add status element (battery)
                status = etree.SubElement(detail, "status")
                status.set("battery", str(event_data.get("battery", 100)))

            # Add track information if available or for team members
            if "speed" in event_data or "course" in event_data or is_team_member:
                track = etree.SubElement(detail, "track")
                if "speed" in event_data:
                    track.set("speed", f"{event_data['speed']:.2f}")
                elif is_team_member:
                    track.set("speed", "0.0")  # Default speed for team members

                if "course" in event_data:
                    track.set("course", f"{event_data['course']:.2f}")
                elif is_team_member:
                    track.set(
                        "course", "335.92489054527624"
                    )  # Default course as per spec

            # Add remarks if available
            if "remarks" in event_data:
                remarks = etree.SubElement(detail, "remarks")
                remarks.text = event_data["remarks"]

            # Apply custom CoT attributes if provided by plugin
            if "custom_cot_attrib" in event_data:
                QueuedCOTService._apply_custom_cot_attributes(
                    cot_event, detail, event_data["custom_cot_attrib"]
                )

            cot_bytes = etree.tostring(
                cot_event, pretty_print=False, xml_declaration=False
            )
            logger.debug(
                f"Generated CoT XML for {event_data.get('uid', 'unknown')}: {cot_bytes.decode('utf-8', errors='replace')}"
            )
            return cot_bytes

        except Exception as e:
            logger.error(f"Error generating COT XML: {e}")
            raise

    @staticmethod
    def _apply_custom_cot_attributes(
        event_element: etree.Element,
        detail_element: etree.Element,
        custom_attribs: Dict[str, Any],
    ) -> None:
        """
        Apply custom CoT XML attributes from plugin data.

        Allows plugins to add custom XML elements and attributes to CoT messages.
        Supports nested elements, text content, and XML attributes.

        Args:
            event_element: The main <event> XML element
            detail_element: The <detail> XML subelement
            custom_attribs: Dictionary of custom attributes to apply

        Format:
            {
                "event": {  # Attributes for <event> element
                    "_attributes": {"access": "Unclassified"}
                },
                "detail": {  # Elements under <detail>
                    "__milsym": {"_text": "SFGPUCI-------"},
                    "usericon": {"iconsetpath": "path/to/icon.png"}
                }
            }

        Special keys:
            - "_attributes": Dict of XML attributes to set on element
            - "_text": Text content for the element
        """
        # Protected element names that cannot be overridden
        PROTECTED_ELEMENTS = {
            "event": {"version", "uid", "type", "time", "start", "stale", "how"},
            "detail": {
                "contact",
                "uid",
                "precisionlocation",
                "__group",
                "status",
                "track",
                "speed",
                "course",
                "remarks",
            },
        }

        try:
            # Apply event-level attributes
            if "event" in custom_attribs:
                event_attribs = custom_attribs["event"]
                if isinstance(event_attribs, dict):
                    # Handle XML attributes
                    if "_attributes" in event_attribs:
                        for attr_name, attr_value in event_attribs[
                            "_attributes"
                        ].items():
                            if attr_name not in PROTECTED_ELEMENTS["event"]:
                                if not QueuedCOTService._is_valid_xml_name(
                                    attr_name
                                ):
                                    logger.warning(
                                        f"Invalid XML attribute name: {attr_name!r:.80}"
                                    )
                                    continue
                                value = QueuedCOTService._bounded_attrib_value(
                                    attr_value, f"event@{attr_name}"
                                )
                                if value is not None:
                                    event_element.set(attr_name, value)
                            else:
                                logger.warning(
                                    f"Skipping protected event attribute: {attr_name}"
                                )

            # Apply detail-level elements
            if "detail" in custom_attribs:
                detail_attribs = custom_attribs["detail"]
                if isinstance(detail_attribs, dict):
                    for elem_name, elem_data in detail_attribs.items():
                        # Check if element name is protected
                        if elem_name in PROTECTED_ELEMENTS["detail"]:
                            logger.warning(
                                f"Skipping protected detail element: {elem_name}"
                            )
                            continue

                        # Sanitize element name (basic XML name validation)
                        if not QueuedCOTService._is_valid_xml_name(elem_name):
                            logger.warning(
                                f"Invalid XML element name: {elem_name!r:.80}"
                            )
                            continue

                        # Create the element under detail
                        custom_elem = etree.SubElement(detail_element, elem_name)

                        # Apply element data
                        if isinstance(elem_data, dict):
                            # Handle text content
                            if "_text" in elem_data:
                                custom_elem.text = (
                                    QueuedCOTService._bounded_attrib_value(
                                        elem_data["_text"], elem_name
                                    )
                                )

                            # Handle XML attributes
                            if "_attributes" in elem_data:
                                for attr_name, attr_value in elem_data[
                                    "_attributes"
                                ].items():
                                    if QueuedCOTService._is_valid_xml_name(attr_name):
                                        value = QueuedCOTService._bounded_attrib_value(
                                            attr_value, f"{elem_name}@{attr_name}"
                                        )
                                        if value is not None:
                                            custom_elem.set(attr_name, value)

                            # Handle subelements (any key that's not special)
                            for sub_name, sub_value in elem_data.items():
                                if sub_name not in ("_text", "_attributes"):
                                    if QueuedCOTService._is_valid_xml_name(sub_name):
                                        sub_elem = etree.SubElement(
                                            custom_elem, sub_name
                                        )
                                        sub_label = f"{elem_name}/{sub_name}"
                                        if isinstance(sub_value, str):
                                            sub_elem.text = (
                                                QueuedCOTService._bounded_attrib_value(
                                                    sub_value, sub_label
                                                )
                                            )
                                        elif (
                                            isinstance(sub_value, dict)
                                            and "_text" in sub_value
                                        ):
                                            sub_elem.text = (
                                                QueuedCOTService._bounded_attrib_value(
                                                    sub_value["_text"], sub_label
                                                )
                                            )
                        elif isinstance(elem_data, str):
                            # Simple string value becomes text content
                            custom_elem.text = QueuedCOTService._bounded_attrib_value(
                                elem_data, elem_name
                            )

        except Exception as e:
            logger.error(f"Error applying custom CoT attributes: {e}")
            # Don't raise - custom attributes are optional, shouldn't break CoT generation

    @staticmethod
    def _get_identity_uid(tak_server) -> str:
        """Return the TrakBridge identity uid for a TAK server.

        The suffix is taken from the server object or the in-memory cache, or
        generated and persisted, so the uid stays stable across restarts.
        """
        # Use UID suffix from server object, in-memory cache, or generate a new one
        # Persisting ensures the UID remains consistent across restarts and reconnections
        uid_suffix = (
            tak_server.identity_uid_suffix
            or QueuedCOTService._identity_uid_suffixes.get(tak_server.id)
        )
        if not uid_suffix:
            # Generate random 6-digit suffix, cache it, and persist to the database
            uid_suffix = str(secrets.randbelow(1_000_000)).zfill(6)
            QueuedCOTService._identity_uid_suffixes[tak_server.id] = uid_suffix
            try:
                # Try direct assignment first (works for ORM models)
                tak_server.identity_uid_suffix = uid_suffix
            except Exception:
                pass
            try:
                import app as flask_app
                from database import db
                from models.tak_server import TakServer

                with flask_app.app.app_context():
                    db_server = db.session.get(TakServer, tak_server.id)
                    if db_server and not db_server.identity_uid_suffix:
                        db_server.identity_uid_suffix = uid_suffix
                        db.session.commit()
                        logger.debug(
                            f"Persisted UID suffix {uid_suffix} for TAK server {tak_server.name}"
                        )
            except Exception as e:
                logger.warning(f"Could not persist UID suffix to database: {e}")

        # Build unique UID from a name reduced to letters, digits and hyphens
        safe_name = re.sub(r"[^A-Za-z0-9]+", "-", tak_server.name or "").strip("-")
        uid = f"trakbridge-{safe_name or f'server{tak_server.id}'}-{uid_suffix}"

        return uid

    @staticmethod
    def add_parent_link(events: List[bytes], tak_server) -> List[bytes]:
        """Add a p-p link to the bridge identity on feed items for a TAK server.

        The link tells receivers which TAK entity produced the item, so feed
        items are not mistaken for self-reporting clients. Events are returned
        unchanged when the identity is disabled for the server, when they have
        no detail element or already carry a p-p link.
        """
        if not getattr(tak_server, "identity_enabled", False):
            return events
        callsign = getattr(tak_server, "identity_callsign", None)
        if not callsign:
            return events

        parent_uid = QueuedCOTService._get_identity_uid(tak_server)
        has_location = bool(getattr(tak_server, "identity_location_mgrs", None))
        parent_type = "a-f-G-U-C" if has_location else "b-t-c-v"
        parser = etree.XMLParser(resolve_entities=False, no_network=True)

        linked: List[bytes] = []
        for event in events:
            try:
                root = etree.fromstring(event, parser)
                detail = root.find("detail")
                if detail is None or any(
                    link.get("relation") == "p-p" for link in detail.findall("link")
                ):
                    linked.append(event)
                    continue
                link = etree.Element("link")
                link.set("uid", parent_uid)
                link.set("production_time", root.get("time", ""))
                link.set("type", parent_type)
                link.set("parent_callsign", callsign)
                link.set("relation", "p-p")
                detail.insert(0, link)
                linked.append(
                    etree.tostring(root, pretty_print=False, xml_declaration=False)
                )
            except Exception as e:
                logger.warning(f"Could not add p-p link to event: {e}")
                linked.append(event)
        return linked

    @staticmethod
    def _generate_trakbridge_identity_cot(tak_server) -> Optional[bytes]:
        """
        Generate TrakBridge self-identity CoT message.

        Creates a CoT message representing TrakBridge itself to the TAK server,
        allowing it to appear in the roster and optionally on the map.

        Args:
            tak_server: TakServer model instance with identity configuration

        Returns:
            bytes: XML CoT message, or None if identity is disabled

        Identity Types:
            - With location: Team member (a-f-G-U-C) - appears on map
            - Without location: Status-only (b-t-c-v) - roster presence only
        """
        from services.version import get_version

        # Check if identity is explicitly enabled
        if not getattr(tak_server, "identity_enabled", False):
            return None

        # Callsign is required when identity is enabled
        if not tak_server.identity_callsign:
            logger.warning(
                f"Identity enabled for TAK server {tak_server.name} but no callsign set. "
                f"Skipping identity announcement."
            )
            return None

        uid = QueuedCOTService._get_identity_uid(tak_server)

        # Generate timestamps
        now = datetime.now(timezone.utc)
        stale = now + timedelta(seconds=60)  # 60 second stale (sent every 30s)

        time_str = now.strftime("%Y-%m-%dT%H:%M:%SZ")
        start_str = now.strftime("%Y-%m-%dT%H:%M:%SZ")
        stale_str = stale.strftime("%Y-%m-%dT%H:%M:%SZ")

        # Determine CoT type based on location availability
        has_location = bool(tak_server.identity_location_mgrs)
        cot_type = "a-f-G-U-C" if has_location else "b-t-c-v"

        # Create event element
        cot_event = etree.Element("event")
        cot_event.set("version", "2.0")
        cot_event.set("uid", uid)
        cot_event.set("type", cot_type)
        cot_event.set("time", time_str)
        cot_event.set("start", start_str)
        cot_event.set("stale", stale_str)
        # Team-member types require human-entered how; machine-generated
        # is rejected by TAK Server for a-f-G-U-C events
        cot_event.set("how", "h-e" if has_location else "m-g")

        # Add point element if location is configured
        if has_location:
            try:
                import mgrs

                m = mgrs.MGRS()
                lat, lon = m.toLatLon(tak_server.identity_location_mgrs)

                point_attr = {
                    "lat": f"{lat:.7f}",
                    "lon": f"{lon:.7f}",
                    "hae": "0.0",
                    "ce": "10.0",
                    "le": "10.0",
                }
                etree.SubElement(cot_event, "point", attrib=point_attr)
            except Exception as e:
                logger.warning(
                    f"Failed to convert MGRS location '{tak_server.identity_location_mgrs}': {e}. "
                    f"Sending status-only identity."
                )
                # Fall back to status-only type if location conversion fails
                cot_event.set("type", "b-t-c-v")
                has_location = False

        # Add detail element
        detail = etree.SubElement(cot_event, "detail")

        # Add platform info (takv element) with dynamic version
        takv = etree.SubElement(detail, "takv")
        takv.set("os", _platform.system() or "Linux")
        takv.set("version", get_version())
        takv.set("device", "TrakBridge")
        takv.set("platform", "TrakBridge")

        # Add contact element
        contact = etree.SubElement(detail, "contact")
        contact.set("callsign", tak_server.identity_callsign)
        if has_location:
            # Team member contact format
            contact.set("endpoint", "*:-1:stcp")

        # Add uid element (for team members)
        uid_elem = etree.SubElement(detail, "uid")
        uid_elem.set("Droid", tak_server.identity_callsign)

        # Team members must include precisionlocation or TAK Server
        # rejects the event as malformed
        if has_location:
            precision = etree.SubElement(detail, "precisionlocation")
            precision.set("altsrc", "DTED0")
            precision.set("geopointsrc", "USER")

        # Add team member elements if location is set
        if has_location:
            group = etree.SubElement(detail, "__group")
            team_color = tak_server.identity_team_color or "Cyan"
            team_role = tak_server.identity_role or "Team Member"
            group.set("name", team_color)
            group.set("role", team_role)

        # Add status element
        status = etree.SubElement(detail, "status")
        status.set("battery", "100")

        # Add track element for team members
        if has_location:
            track = etree.SubElement(detail, "track")
            track.set("course", "0.0")
            track.set("speed", "0.0")

        # Convert to bytes — match the wire format used by regular CoT events
        # (TAK Server closes the connection if an XML declaration is present)
        xml_bytes = etree.tostring(cot_event, pretty_print=False, xml_declaration=False)

        logger.debug(
            f"Generated TrakBridge identity CoT for {tak_server.name}: "
            f"uid={uid}, type={cot_type}, location={'yes' if has_location else 'no'}"
        )
        logger.debug(
            f"Identity CoT XML for {tak_server.name}:\n{xml_bytes.decode('utf-8')}"
        )

        return xml_bytes

    @staticmethod
    def _event_time_utc(timestamp: Any) -> datetime:
        """Normalise a plugin timestamp to an aware UTC datetime.

        CoT times are formatted with a literal "Z", so every event time
        must really be UTC. ISO strings and datetimes with an offset are
        converted; naive ones are taken as UTC. Missing or unparseable
        values fall back to the current UTC time.
        """
        if not timestamp:
            return datetime.now(timezone.utc)

        if isinstance(timestamp, str):
            try:
                parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
            except (ValueError, TypeError) as e:
                logger.warning(
                    f"Invalid timestamp format: {timestamp!r:.100}, error: {e}"
                )
                return datetime.now(timezone.utc)
        elif isinstance(timestamp, datetime):
            parsed = timestamp
        else:
            logger.warning(f"Unexpected timestamp type: {type(timestamp)}")
            return datetime.now(timezone.utc)

        if parsed.tzinfo is None:
            return parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)

    @staticmethod
    def _bounded_attrib_value(value: Any, label: str) -> Optional[str]:
        """Return a custom CoT value as a string, or None if it is longer
        than MAX_COT_ATTRIB_LENGTH (dropped with a warning, not truncated)."""
        text = str(value)
        if len(text) > MAX_COT_ATTRIB_LENGTH:
            logger.warning(
                f"Custom CoT value for '{label}' exceeds "
                f"{MAX_COT_ATTRIB_LENGTH} characters ({len(text)}); dropped"
            )
            return None
        return text

    @staticmethod
    def _is_valid_xml_name(name: str) -> bool:
        """
        Validate XML element/attribute name to prevent injection.

        Args:
            name: Element or attribute name to validate

        Returns:
            True if name is valid XML name
        """
        if not name or not isinstance(name, str):
            return False
        if len(name) > MAX_COT_ATTRIB_NAME_LENGTH:
            return False

        # XML name rules: start with letter/underscore, followed by letters/digits/hyphens/periods/underscores
        # Allow double underscores for CoT convention (e.g., __milsym, __group)
        pattern = r"^[a-zA-Z_][\w\-\.]*$"
        return bool(re.match(pattern, name))

    @staticmethod
    def _validate_location_data(location: Dict[str, Any]) -> Dict[str, Any]:
        """Validate and clean location data to prevent type errors"""
        cleaned_location = {}

        for key, value in location.items():
            if isinstance(value, datetime) and key not in ["timestamp"]:
                logger.warning(
                    f"Found datetime object in unexpected field '{key}': {value}"
                )
                # Convert datetime to timestamp if it's not in timestamp field
                if key in [
                    "lat",
                    "lon",
                    "altitude",
                    "hae",
                    "accuracy",
                    "ce",
                    "linear_error",
                    "le",
                    "speed",
                    "heading",
                    "course",
                ]:
                    cleaned_location[key] = 0.0  # Use default for numeric fields
                else:
                    cleaned_location[key] = str(
                        value
                    )  # Convert to string for other fields
            else:
                cleaned_location[key] = value

        return cleaned_location

    @staticmethod
    async def _create_custom_events(
        locations: List[Dict[str, Any]],
        cot_type: str,
        stale_time: int,
        cot_type_mode: str = "stream",
    ) -> List[bytes]:
        """Create COT events using custom XML generation (fallback)"""
        cot_events = []

        for location in locations:
            try:
                # Check for error responses from plugins
                if "_error" in location:
                    error_code = location.get("_error", "unknown")
                    error_message = location.get("_error_message", "Unknown error")
                    logger.warning(
                        f"Skipping error response from plugin: {error_code} - {error_message}"
                    )
                    continue

                # Parse timestamp - always an aware UTC datetime
                event_time = QueuedCOTService._event_time_utc(
                    location.get("timestamp")
                )

                time_str = event_time.strftime("%Y-%m-%dT%H:%M:%SZ")
                stale_str = (event_time + timedelta(seconds=stale_time)).strftime(
                    "%Y-%m-%dT%H:%M:%SZ"
                )

                uid = location["uid"]

                # Determine COT type based on mode
                if cot_type_mode == "per_point" and "cot_type" in location:
                    point_cot_type = location["cot_type"]
                    logger.debug(
                        f"Custom: Using per-point CoT type: {point_cot_type} (mode: {cot_type_mode})"
                    )
                else:
                    point_cot_type = cot_type
                    logger.debug(
                        f"Custom: Using stream CoT type: {point_cot_type} (mode: {cot_type_mode}, has cot_type: {'cot_type' in location})"
                    )

                # Create COT event element
                cot_event = etree.Element("event")
                cot_event.set("version", "2.0")
                cot_event.set("uid", uid)
                cot_event.set("type", point_cot_type)
                cot_event.set("time", time_str)
                cot_event.set("start", time_str)
                cot_event.set("stale", stale_str)
                cot_event.set("how", "h-g-i-g-o")  # Use standard PyTAK "how" value

                # Add point element with proper attribute structure and safe conversions
                # Extract the conversions first, then format with bounds checking
                lat_val = max(
                    -90.0,
                    min(90.0, QueuedCOTService._safe_float_convert(location["lat"])),
                )
                lon_val = max(
                    -180.0,
                    min(180.0, QueuedCOTService._safe_float_convert(location["lon"])),
                )
                hae_val = QueuedCOTService._safe_float_convert(
                    location.get("altitude", location.get("hae", 0.0))
                )
                ce_val = QueuedCOTService._safe_float_convert(
                    location.get("accuracy", location.get("ce", 999999)), 999999
                )
                le_val = QueuedCOTService._safe_float_convert(
                    location.get("linear_error", location.get("le", 999999)), 999999
                )

                point_attr = {
                    "lat": f"{lat_val:.8f}",
                    "lon": f"{lon_val:.8f}",
                    "hae": f"{hae_val:.2f}",
                    "ce": f"{ce_val:.2f}",
                    "le": f"{le_val:.2f}",
                }
                etree.SubElement(cot_event, "point", attrib=point_attr)

                # Add detail element
                detail = etree.SubElement(cot_event, "detail")

                # Add contact with endpoint (important for TAK Server recognition)
                contact = etree.SubElement(detail, "contact")
                contact.set("callsign", str(location.get("name", "Unknown")))
                contact.set("endpoint", "*:-1:stcp")

                # Add track information with safe conversions
                if (
                    location.get("speed")
                    or location.get("heading")
                    or location.get("course")
                ):
                    track = etree.SubElement(detail, "track")

                    speed_val = max(
                        0.0,
                        QueuedCOTService._safe_float_convert(
                            location.get("speed", 0.0)
                        ),
                    )
                    course_val = (
                        QueuedCOTService._safe_float_convert(
                            location.get("heading", location.get("course", 0.0))
                        )
                        % 360.0
                    )

                    track.set("speed", f"{speed_val:.2f}")
                    track.set("course", f"{course_val:.2f}")

                # Add remarks if available
                if location.get("description"):
                    remarks = etree.SubElement(detail, "remarks")
                    remarks.text = str(location["description"])

                # Apply custom CoT attributes if provided by plugin
                if "custom_cot_attrib" in location:
                    QueuedCOTService._apply_custom_cot_attributes(
                        cot_event, detail, location["custom_cot_attrib"]
                    )

                cot_bytes = etree.tostring(
                    cot_event, pretty_print=False, xml_declaration=False
                )
                logger.debug(
                    f"Generated custom CoT XML for {uid}: {cot_bytes.decode('utf-8', errors='replace')}"
                )
                cot_events.append(cot_bytes)

            except Exception as e:
                logger.error(f"Error creating custom COT event: {e}")
                continue

        return cot_events

    @staticmethod
    async def _send_with_custom(events: List[bytes], tak_server) -> bool:
        """Send events using custom implementation"""
        return await QueuedCOTService._send_cot_to_tak_server_direct(events, tak_server)

    @staticmethod
    async def _send_cot_to_tak_server_direct(
        cot_events: List[bytes], tak_server
    ) -> bool:
        """Direct send implementation without PyTAK"""
        if not cot_events:
            logger.warning("No COT events to send")
            return True

        reader = None
        writer = None
        cert_path = None
        key_path = None

        try:
            ssl_context = None
            if tak_server.protocol.lower() in ["tls", "ssl"]:
                ssl_context = QueuedCOTService._create_ssl_context(tak_server)

                # Trust the uploaded CA in addition to the system store
                uploaded_ca = getattr(tak_server, "ca_cert", None)
                if uploaded_ca:
                    ssl_context.load_verify_locations(
                        cadata=uploaded_ca.decode("ascii")
                    )

                if tak_server.cert_p12 and len(tak_server.cert_p12) > 0:
                    try:
                        cert_pem, key_pem, ca_pem = (
                            QueuedCOTService._extract_p12_certificate(
                                tak_server.cert_p12, tak_server.get_cert_password()
                            )
                        )
                        cert_path, key_path = QueuedCOTService._create_temp_cert_files(
                            cert_pem, key_pem
                        )
                        ssl_context.load_cert_chain(
                            certfile=cert_path, keyfile=key_path
                        )
                        # Trust the P12's CA chain in addition to the system
                        # store already loaded by create_default_context()
                        if ca_pem:
                            ssl_context.load_verify_locations(
                                cadata=ca_pem.decode("ascii")
                            )
                        logger.debug(
                            f"Loaded client certificate for TAK server '{tak_server.name}'"
                        )
                    except Exception as e:
                        logger.error(
                            f"Failed to load P12 certificate for TAK server '{tak_server.name}': {e}"
                        )
                        raise

            logger.info(
                f"Connecting to {tak_server.host}:{tak_server.port} "
                f"using {'TLS' if ssl_context else 'TCP'}"
            )

            # Open connection
            if ssl_context:
                reader, writer = await asyncio.open_connection(
                    tak_server.host,
                    tak_server.port,
                    ssl=ssl_context,
                )
            else:
                reader, writer = await asyncio.open_connection(
                    tak_server.host, tak_server.port
                )

            # Send all events
            events_sent = 0
            for event in cot_events:
                writer.write(event)
                await writer.drain()
                events_sent += 1

            logger.info(
                f"Sent {events_sent} COT events to TAK server '{tak_server.name}'"
            )
            return True

        except Exception as e:
            logger.error(
                f"Failed to send COT events to TAK server '{tak_server.name}': {e}"
            )
            return False

        finally:
            if writer:
                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception as e:
                    logger.warning(f"Error closing writer: {e}")

            # Clean up temporary certificate files
            if cert_path:
                QueuedCOTService._cleanup_temp_files(cert_path)
            if key_path:
                QueuedCOTService._cleanup_temp_files(key_path)

    @staticmethod
    def _create_ssl_context(tak_server):
        """Create SSL context for TAK server connection"""
        ssl_context = ssl.create_default_context()

        # Configure certificate verification based on server settings
        if not tak_server.verify_ssl:
            ssl_context.check_hostname = False
            ssl_context.verify_mode = ssl.CERT_NONE
            logger.warning(
                f"SSL certificate verification disabled for TAK server '{tak_server.name}'"
            )

        return ssl_context

    @staticmethod
    def _extract_p12_certificate(
        p12_data: bytes, password: Optional[str] = None
    ) -> Tuple[bytes, bytes, Optional[bytes]]:
        """Extract certificate, key, and CA certificate from P12 data.

        Returns:
            Tuple of (cert_pem, key_pem, ca_pem). ca_pem holds every CA
            certificate in the P12 (e.g. intermediate and root) as
            concatenated PEM, or None if the P12 carries no CA chain.
        """
        try:
            password_bytes = password.encode("utf-8") if password else None
            private_key, certificate, additional_certificates = (
                pkcs12.load_key_and_certificates(p12_data, password_bytes)
            )

            cert_pem = certificate.public_bytes(serialization.Encoding.PEM)
            key_pem = private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )

            # Keep the whole CA chain: trusting only the first certificate
            # breaks servers whose certificate is issued by an intermediate.
            ca_pem = None
            if additional_certificates:
                ca_pem = b"".join(
                    ca.public_bytes(serialization.Encoding.PEM)
                    for ca in additional_certificates
                )

            return cert_pem, key_pem, ca_pem

        except Exception as e:
            raise Exception(f"P12 certificate extraction failed: {str(e)}")

    @staticmethod
    def _create_temp_cert_files(cert_pem: bytes, key_pem: bytes) -> Tuple[str, str]:
        """Create temporary certificate files"""
        cert_fd, cert_path = tempfile.mkstemp(suffix=".pem", prefix="tak_cert_")
        key_fd, key_path = tempfile.mkstemp(suffix=".pem", prefix="tak_key_")

        try:
            with os.fdopen(cert_fd, "wb") as cert_file:
                cert_file.write(cert_pem)
            with os.fdopen(key_fd, "wb") as key_file:
                key_file.write(key_pem)
            return cert_path, key_path
        except Exception as e:
            try:
                os.close(cert_fd)
                os.close(key_fd)
                os.unlink(cert_path)
                os.unlink(key_path)
            except Exception as cleanup_error:
                logger.error(
                    f"Error cleaning up temporary Certificate Files: {cleanup_error}"
                )
            logger.error(f"Error creating temporary Certificate Files: {e}")
            raise

    # pytak ignores keys it does not know; this one lists the temp files
    # _create_pytak_config wrote, so cleanup never touches anything else
    # (such as the system CA bundle referenced by PYTAK_TLS_CLIENT_CAFILE).
    _PYTAK_TEMP_FILES_KEY = "TRAKBRIDGE_TEMP_FILES"

    @staticmethod
    def _track_temp_file(config, path: str) -> None:
        """Record a temp file written for a pytak config."""
        key = QueuedCOTService._PYTAK_TEMP_FILES_KEY
        existing = config.get("pytak", key, fallback="")
        paths = [p for p in existing.split(os.pathsep) if p] + [path]
        config.set("pytak", key, os.pathsep.join(paths))

    @staticmethod
    def _cleanup_pytak_config_files(config) -> None:
        """Delete the cert/key/CA temp files ``_create_pytak_config`` wrote.

        These come from the TAK server's P12 (the key unencrypted). pytak
        reads them once, inside ``protocol_factory``, so they must be
        removed as soon as that call returns or raises. Only files listed
        under ``_PYTAK_TEMP_FILES_KEY`` are deleted.
        """
        if not config:
            return
        tracked = config.get(QueuedCOTService._PYTAK_TEMP_FILES_KEY) or ""
        QueuedCOTService._cleanup_temp_files(
            *[p for p in tracked.split(os.pathsep) if p]
        )

    @staticmethod
    def _cleanup_temp_files(*file_paths):
        """Clean up temporary files"""
        for path in file_paths:
            if path and os.path.exists(path):
                try:
                    os.unlink(path)
                    logger.debug(f"Cleaned up temporary file: {path}")
                except Exception as e:
                    logger.warning(f"Failed to clean up temporary file {path}: {e}")


# Global queued service instance
_queued_service = None


def get_queued_cot_service(
    queue_config: Optional[Dict[str, Any]] = None,
) -> QueuedCOTService:
    """
    Get the global queued COT service instance (singleton pattern).

    DEPRECATED: Use get_cot_service() from services.cot_service instead.
    This function is maintained for backward compatibility but will trigger
    singleton enforcement to prevent duplicate instances.

    Args:
        queue_config: Queue configuration dictionary (only used on first call)

    Returns:
        QueuedCOTService instance
    """
    global _queued_service
    if _queued_service is None:
        # Create new instance with bypass for compatibility
        logger.debug(
            f"Creating legacy queued COT service instance via get_queued_cot_service() at {datetime.now(timezone.utc)}"
        )
        _queued_service = QueuedCOTService(queue_config, _bypass_singleton_check=True)
    return _queued_service


def reset_queued_cot_service():
    """Reset the global queued COT service (mainly for testing)"""
    global _queued_service
    if _queued_service is not None:
        logger.debug(
            f"Resetting legacy queued COT service instance {id(_queued_service)} at {datetime.now(timezone.utc)}"
        )
    _queued_service = None
    # Also reset the singleton instance
    if QueuedCOTService._instance is not None:
        logger.debug(
            f"Resetting singleton instance {id(QueuedCOTService._instance)} at {datetime.now(timezone.utc)}"
        )
        QueuedCOTService._instance = None
    # Worker/connection tracking is class-level state shared across
    # instances; stale entries from a previous service would trigger the
    # dead-worker cleanup path (including a breaker reset) on the next
    # service's start_worker.
    QueuedCOTService._workers.clear()
    QueuedCOTService._connections.clear()
    QueuedCOTService._identity_uid_suffixes.clear()
