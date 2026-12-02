"""Detection of hacking devices other than the Flipper Zero."""
from dataclasses import dataclass, field

from custom_components.home_of_flippers.const import HACKING_DEVICES
from custom_components.home_of_flippers.detection import (
    identify_flipper,
    identify_hacking_device,
)


@dataclass
class FakeInfo:
    address: str = "aa:bb:cc:dd:ee:ff"
    name: str | None = None
    rssi: int | None = -50
    service_uuids: list = field(default_factory=list)
    service_data: dict = field(default_factory=dict)
    manufacturer_data: dict = field(default_factory=dict)


def _sample(fingerprint):
    """An advertisement carrying exactly the fingerprint's conditions."""
    return FakeInfo(
        address=fingerprint.get("address", "aa:bb:cc:dd:ee:ff"),
        name=fingerprint.get("name"),
        service_uuids=[fingerprint["service_uuid"]]
        if "service_uuid" in fingerprint
        else [],
    )


def test_every_fingerprint_is_recognised():
    assert HACKING_DEVICES
    for device_type, fingerprint in HACKING_DEVICES:
        # An entry without conditions would match every device.
        assert fingerprint, device_type
        assert set(fingerprint) <= {"name", "address", "service_uuid"}, device_type
        result = identify_hacking_device(_sample(fingerprint))
        assert result is not None, device_type
        assert result.device_type == device_type


def test_every_fingerprint_needs_all_its_conditions():
    for device_type, fingerprint in HACKING_DEVICES:
        if len(fingerprint) < 2:
            continue
        for key in fingerprint:
            partial = {k: v for k, v in fingerprint.items() if k != key}
            assert identify_hacking_device(_sample(partial)) is None, (
                device_type,
                key,
            )


def test_no_fingerprint_is_a_flipper():
    for device_type, fingerprint in HACKING_DEVICES:
        assert identify_flipper(_sample(fingerprint)) is None, device_type


def test_ordinary_devices_are_not_hacking_devices():
    phone = FakeInfo(
        name="iPhone",
        service_uuids=["0000180f-0000-1000-8000-00805f9b34fb"],
        manufacturer_data={0x004C: bytes.fromhex("1005")},
    )
    assert identify_hacking_device(phone) is None
    # Mayhem needs its name and the battery service together.
    assert identify_hacking_device(FakeInfo(name="HackRF")) is None


def test_matching_ignores_case_of_addresses_and_uuids():
    info = FakeInfo(
        address="88:3B:5F:7A:3F:1E",
        service_uuids=["B34C0000-0000-0000-1337-000000000001"],
    )
    result = identify_hacking_device(info)
    assert result is not None
    assert result.address == "88:3b:5f:7a:3f:1e"


async def test_hacking_device_entities_tracker_and_event(hass):
    from homeassistant.core import Event
    from pytest_homeassistant_custom_component.common import MockConfigEntry

    from custom_components.home_of_flippers.const import (
        DOMAIN,
        EVENT_HACKING_DEVICE_DETECTED,
    )

    DETECTED = "binary_sensor.home_of_flippers_hacking_device_detected"
    NEARBY = "sensor.home_of_flippers_hacking_devices_nearby"
    entry = MockConfigEntry(domain=DOMAIN, title="Home of Flippers")
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()

    detected = hass.states.get(DETECTED)
    assert detected.state == "off"
    assert hass.states.get(NEARBY).state == "0"

    events: list[Event] = []
    hass.bus.async_listen(EVENT_HACKING_DEVICE_DETECTED, events.append)

    beacon = FakeInfo(
        address="a1:b2:c3:d4:e5:f6",
        name="Pal",
        service_uuids=["b34c0000-0000-0000-1337-000000000001"],
    )
    beacon.source = "proxy-1"
    entry.runtime_data.process(beacon, now=1000.0)
    await hass.async_block_till_done()

    detected = hass.states.get(DETECTED)
    assert detected.state == "on"
    assert hass.states.get(NEARBY).state == "1"

    tracker = hass.states.get("device_tracker.pwnbeacon_a1b2c3d4e5f6")
    assert tracker.state == "home"
    assert tracker.attributes["device_type"] == "PwnBeacon"
    assert tracker.attributes["device_name"] == "Pal"

    assert [e.data for e in events] == [
        {
            "device_type": "PwnBeacon",
            "address": "a1:b2:c3:d4:e5:f6",
            "name": "Pal",
            "rssi": -50,
            "source": "proxy-1",
        }
    ]
    # The Flipper entities do not count it.
    assert hass.states.get("sensor.home_of_flippers_flippers_nearby").state == "0"
