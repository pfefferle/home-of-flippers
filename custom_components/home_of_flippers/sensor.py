"""Aggregate sensors for Home of Flippers."""
from __future__ import annotations

from homeassistant.components.sensor import SensorEntity, SensorStateClass
from homeassistant.core import HomeAssistant
import homeassistant.util.dt as dt_util
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .detection import humanize_attack_type
from .entity import HomeOfFlippersBaseEntity


async def async_setup_entry(
    hass: HomeAssistant, entry, async_add_entities: AddEntitiesCallback
) -> None:
    async_add_entities(
        [
            FlippersNearbySensor(entry),
            AttacksPerMinuteSensor(entry),
            LastAttackTypeSensor(entry),
            HackingDevicesNearbySensor(entry),
        ]
    )


class FlippersNearbySensor(HomeOfFlippersBaseEntity, SensorEntity):
    _attr_translation_key = "flippers_nearby"
    _attr_state_class = SensorStateClass.MEASUREMENT
    _attr_native_unit_of_measurement = "flippers"

    def __init__(self, entry) -> None:
        super().__init__(entry)
        self._attr_unique_id = f"{entry.entry_id}_flippers_nearby"

    @property
    def native_value(self) -> int:
        return self._detector.flipper_count


class AttacksPerMinuteSensor(HomeOfFlippersBaseEntity, SensorEntity):
    _attr_translation_key = "attacks_per_minute"
    _attr_state_class = SensorStateClass.MEASUREMENT
    _attr_native_unit_of_measurement = "attacks/min"

    def __init__(self, entry) -> None:
        super().__init__(entry)
        self._attr_unique_id = f"{entry.entry_id}_attacks_per_minute"

    @property
    def native_value(self) -> int:
        return self._detector.attack_count_last_minute(dt_util.utcnow().timestamp())


class LastAttackTypeSensor(HomeOfFlippersBaseEntity, SensorEntity):
    _attr_translation_key = "last_attack_type"

    def __init__(self, entry) -> None:
        super().__init__(entry)
        self._attr_unique_id = f"{entry.entry_id}_last_attack_type"

    @property
    def native_value(self) -> str:
        return humanize_attack_type(self._detector.last_attack_type)


class HackingDevicesNearbySensor(HomeOfFlippersBaseEntity, SensorEntity):
    _attr_translation_key = "hacking_devices_nearby"
    _attr_state_class = SensorStateClass.MEASUREMENT
    _attr_native_unit_of_measurement = "devices"

    def __init__(self, entry) -> None:
        super().__init__(entry)
        self._attr_unique_id = f"{entry.entry_id}_hacking_devices_nearby"

    @property
    def native_value(self) -> int:
        return self._detector.hacking_device_count
