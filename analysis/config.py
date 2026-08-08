"""Configuration loading for anomaly detection and alerting.

The anomaly detector's thresholds are tunable without code changes via a YAML
config file (``config/config.yaml`` by default). This module parses the
relevant sections into a single immutable :class:`AlertConfig`, applying sane
defaults whenever the file, a section, or an individual key is missing or
malformed. Loading never raises on bad input: a broken config degrades to
defaults (with a DEBUG log) rather than taking down a capture.

Only the ``alerts`` and ``logging`` sections are consumed here; the rest of the
file (interface, dashboard mode, capture filter, export) is owned by other
layers and intentionally ignored.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, fields
from pathlib import Path
from typing import Any

import yaml

logger = logging.getLogger(__name__)

# Default location of the YAML config, relative to the project root.
DEFAULT_CONFIG_PATH = Path("config/config.yaml")


@dataclass(frozen=True)
class AlertConfig:
    """Immutable tunables for the anomaly detector and alert manager.

    Field defaults mirror ``config/config.yaml`` and the PRD's example values,
    so an :class:`AlertConfig` constructed with no arguments behaves exactly as
    if the shipped config had been loaded.

    Attributes:
        port_scan_threshold: Distinct destination ports a single source may
            contact within the window before a port-scan alert fires.
        port_scan_window_sec: Sliding-window width (seconds) for port-scan
            detection.
        traffic_spike_multiplier: Fire a spike alert when the instantaneous
            packet rate exceeds ``multiplier * EMA``.
        traffic_spike_min_pps: Floor on the EMA before spike detection is armed,
            so a jump from near-zero traffic does not alert on noise.
        ema_alpha: Smoothing factor (0..1) for the packets-per-second EMA;
            higher reacts faster, lower is steadier.
        failed_connection_threshold: Unanswered TCP SYNs from one source within
            the window before a failed-connection alert fires.
        failed_connection_window_sec: Sliding-window width (seconds) for
            failed-connection detection.
        detect_credentials: Whether to scan plaintext HTTP for credential
            patterns (educational; off-by-config-able).
        alert_cooldown_sec: Minimum spacing between two alerts of the same
            ``(type, source_ip)`` to suppress duplicate floods.
        log_file: Path alerts are appended to when file logging is enabled.
    """

    port_scan_threshold: int = 15
    port_scan_window_sec: float = 5.0
    traffic_spike_multiplier: float = 3.0
    traffic_spike_min_pps: float = 10.0
    ema_alpha: float = 0.3
    failed_connection_threshold: int = 10
    failed_connection_window_sec: float = 10.0
    detect_credentials: bool = True
    alert_cooldown_sec: float = 30.0
    log_file: str = "logs/alerts.log"


def _coerce(name: str, raw: Any, default: Any) -> Any:  # noqa: PLR0911
    """Coerce a raw YAML value to the type of ``default``, or fall back.

    Args:
        name: Field name, for diagnostics.
        raw: The value read from YAML (may be any type or ``None``).
        default: The default value, whose type drives coercion.

    Returns:
        ``raw`` coerced to ``type(default)``, or ``default`` if coercion fails.
    """
    if raw is None:
        return default
    try:
        if isinstance(default, bool):
            # bool is an int subclass; handle it before the int branch so a
            # YAML "true"/"false" or 0/1 is interpreted as a boolean.
            if isinstance(raw, str):
                return raw.strip().lower() in {"1", "true", "yes", "on"}
            return bool(raw)
        if isinstance(default, int):
            return int(raw)
        if isinstance(default, float):
            return float(raw)
        if isinstance(default, str):
            return str(raw)
    except (TypeError, ValueError):
        logger.debug("Invalid config value for %r (%r); using default %r", name, raw, default)
        return default
    return raw


def config_from_mapping(data: dict[str, Any] | None) -> AlertConfig:
    """Build an :class:`AlertConfig` from an already-parsed config mapping.

    Reads the ``alerts`` and ``logging`` sections; unknown keys are ignored and
    missing keys keep their defaults. Never raises on malformed input.

    Args:
        data: The parsed YAML document (or ``None`` for an empty config).

    Returns:
        A fully-populated :class:`AlertConfig`.
    """
    data = data or {}
    alerts = data.get("alerts") or {}
    logging_cfg = data.get("logging") or {}
    if not isinstance(alerts, dict):
        alerts = {}
    if not isinstance(logging_cfg, dict):
        logging_cfg = {}

    defaults = AlertConfig()
    # Map each dataclass field to the (section, key) it is sourced from. Every
    # field except log_file lives under "alerts"; log_file lives under "logging".
    values: dict[str, Any] = {}
    for field in fields(defaults):
        default = getattr(defaults, field.name)
        source = logging_cfg if field.name == "log_file" else alerts
        values[field.name] = _coerce(field.name, source.get(field.name), default)

    return AlertConfig(**values)


def load_config(path: str | Path | None = None) -> AlertConfig:
    """Load alert configuration from a YAML file, falling back to defaults.

    Args:
        path: Path to the YAML config. Defaults to :data:`DEFAULT_CONFIG_PATH`.
            A missing file yields an all-defaults config (logged at DEBUG).

    Returns:
        A fully-populated :class:`AlertConfig`.
    """
    config_path = Path(path) if path is not None else DEFAULT_CONFIG_PATH
    if not config_path.is_file():
        logger.debug("Config file %s not found; using defaults", config_path)
        return AlertConfig()

    try:
        with config_path.open(encoding="utf-8") as handle:
            data = yaml.safe_load(handle)
    except (OSError, yaml.YAMLError) as exc:
        logger.warning("Failed to read config %s (%s); using defaults", config_path, exc)
        return AlertConfig()

    if not isinstance(data, dict):
        logger.debug("Config %s is not a mapping; using defaults", config_path)
        return AlertConfig()

    return config_from_mapping(data)
