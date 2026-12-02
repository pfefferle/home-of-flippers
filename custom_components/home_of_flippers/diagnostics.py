"""Diagnostics for Home of Flippers."""
from __future__ import annotations

from dataclasses import asdict
from typing import Any

from homeassistant.components.diagnostics import async_redact_data
from homeassistant.core import HomeAssistant
import homeassistant.util.dt as dt_util

from . import HomeOfFlippersConfigEntry

# Flipper addresses and names belong to other people's devices.
TO_REDACT = {"address", "name"}


async def async_get_config_entry_diagnostics(
    hass: HomeAssistant, entry: HomeOfFlippersConfigEntry
) -> dict[str, Any]:
    """Return the options and the detector state."""
    detector = entry.runtime_data
    now = dt_util.utcnow().timestamp()
    flippers = [
        {
            "info": asdict(record["info"]),
            "source": record["source"],
            "seconds_since_first_seen": round(now - record["first_seen"]),
            "seconds_since_last_seen": round(now - record["last_seen"]),
        }
        for record in detector.live_flippers.values()
    ]
    return {
        "options": dict(entry.options),
        "flippers": async_redact_data(flippers, TO_REDACT),
        "rate_limited": detector.rate_limited,
        "attack_active": detector.attack_active(now),
        "attacks_last_minute": detector.attack_count_last_minute(now),
        "last_attack_type": detector.last_attack_type,
    }
