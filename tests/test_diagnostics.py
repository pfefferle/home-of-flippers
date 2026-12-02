"""Diagnostics tests."""
from dataclasses import dataclass, field

from homeassistant.core import HomeAssistant
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.home_of_flippers.const import CONF_RSSI_FLOOR, DOMAIN
from custom_components.home_of_flippers.diagnostics import (
    async_get_config_entry_diagnostics,
)


@dataclass
class FakeInfo:
    address: str = "11:22:33:44:55:66"
    name: str | None = "Flipper Zilch"
    rssi: int | None = -40
    source: str | None = "proxy-1"
    service_uuids: list = field(
        default_factory=lambda: ["00003081-0000-1000-8000-00805f9b34fb"]
    )
    service_data: dict = field(default_factory=dict)
    manufacturer_data: dict = field(default_factory=dict)


async def test_diagnostics_redacts_flipper_identity(hass: HomeAssistant):
    entry = MockConfigEntry(
        domain=DOMAIN, title="Home of Flippers", options={CONF_RSSI_FLOOR: -80}
    )
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    entry.runtime_data.process(FakeInfo(), now=1000.0)
    entry.runtime_data.process(
        FakeInfo(
            address="a1:b2:c3:d4:e5:f6",
            name="Pal",
            service_uuids=["b34c0000-0000-0000-1337-000000000001"],
        ),
        now=1000.0,
    )

    diagnostics = await async_get_config_entry_diagnostics(hass, entry)

    assert diagnostics["options"] == {CONF_RSSI_FLOOR: -80}
    flipper = diagnostics["flippers"][0]
    assert flipper["info"]["address"] == "**REDACTED**"
    assert flipper["info"]["name"] == "**REDACTED**"
    assert flipper["info"]["variant"] == "Black"
    assert flipper["source"] == "proxy-1"
    device = diagnostics["hacking_devices"][0]
    assert device["info"]["address"] == "**REDACTED**"
    assert device["info"]["name"] == "**REDACTED**"
    assert device["info"]["device_type"] == "PwnBeacon"
    assert "11:22:33:44:55:66" not in str(diagnostics)
    assert "a1:b2:c3:d4:e5:f6" not in str(diagnostics)
    assert "'Pal'" not in str(diagnostics)
    assert "Flipper Zilch" not in str(diagnostics)
