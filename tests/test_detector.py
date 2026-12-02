"""Tests for the runtime detector state machine."""
from dataclasses import dataclass, field

from custom_components.home_of_flippers.const import (
    CONF_ATTACK_WINDOW,
    CONF_ENABLE_ATTACK_DETECTION,
    CONF_RATE_LIMIT_COUNT,
    CONF_RATE_LIMIT_WINDOW,
    CONF_RSSI_FLOOR,
    CONF_STALE_TIMEOUT,
)
from custom_components.home_of_flippers.detector import HomeOfFlippersDetector


@dataclass
class FakeInfo:
    address: str = "aa:bb:cc:dd:ee:ff"
    name: str | None = None
    rssi: int | None = -50
    source: str | None = "proxy-1"
    service_uuids: list = field(default_factory=list)
    service_data: dict = field(default_factory=dict)
    manufacturer_data: dict = field(default_factory=dict)


BLACK = "00003081-0000-1000-8000-00805f9b34fb"

OPTIONS = {
    CONF_RSSI_FLOOR: -90,
    CONF_STALE_TIMEOUT: 300,
    CONF_ATTACK_WINDOW: 60,
    CONF_ENABLE_ATTACK_DETECTION: True,
    CONF_RATE_LIMIT_COUNT: 3,
    CONF_RATE_LIMIT_WINDOW: 5,
}


def _flipper(address, name="Flipper Zilch"):
    return FakeInfo(address=address, name=name, service_uuids=[BLACK])


def test_registers_new_flipper_and_fires_callbacks():
    new, changes = [], []
    det = HomeOfFlippersDetector(
        OPTIONS,
        on_new_flipper=lambda fi, src: new.append((fi, src)),
        on_change=lambda: changes.append(True),
    )
    det.process(_flipper("11:22:33:44:55:66"), now=1000.0)
    assert det.flipper_count == 1
    assert det.has_live_flipper is True
    assert len(new) == 1
    assert new[0][1] == "proxy-1"
    assert changes  # on_change fired


def test_rssi_floor_ignores_weak_signals():
    det = HomeOfFlippersDetector(OPTIONS)
    info = _flipper("11:22:33:44:55:66")
    info.rssi = -120
    det.process(info, now=1000.0)
    assert det.flipper_count == 0


def test_rate_limit_flags_spoof_flood():
    new = []
    det = HomeOfFlippersDetector(OPTIONS, on_new_flipper=lambda fi, src: new.append(fi))
    # 3 distinct new flippers within the 5s window -> becomes rate-limited;
    # the 3rd+ are dropped as suspected spoof-flood.
    det.process(_flipper("00:00:00:00:00:01"), now=1000.0)
    det.process(_flipper("00:00:00:00:00:02"), now=1001.0)
    det.process(_flipper("00:00:00:00:00:03"), now=1002.0)
    det.process(_flipper("00:00:00:00:00:04"), now=1003.0)
    assert det.flipper_count <= 2
    assert det.rate_limited(now=1003.0) is True


def test_expire_removes_stale_flipper():
    changes = []
    det = HomeOfFlippersDetector(OPTIONS, on_change=lambda: changes.append(True))
    det.process(_flipper("11:22:33:44:55:66"), now=1000.0)
    det.expire(now=1000.0 + 301)
    assert det.flipper_count == 0
    assert det.has_live_flipper is False


def test_attack_detection_and_window():
    hits = []
    det = HomeOfFlippersDetector(OPTIONS, on_attack=lambda hit, src: hits.append(hit))
    info = FakeInfo(manufacturer_data={0x0006: bytes.fromhex("030080aabbcc")})
    det.process(info, now=2000.0)
    assert det.attack_active(now=2000.0) is True
    assert det.last_attack_type == "BLE_WINDOWS_SWIFT_PAIR_SHORT"
    assert det.attack_count_last_minute(now=2000.0) == 1
    assert len(hits) == 1
    # after the window, no longer active
    assert det.attack_active(now=2000.0 + 61) is False


def test_repeat_sighting_does_not_rewrite_state():
    # A present Flipper re-advertises constantly; only the first sighting
    # (which changes the count) should write aggregate entity state.
    changes = []
    det = HomeOfFlippersDetector(OPTIONS, on_change=lambda: changes.append(True))
    flipper = _flipper("11:22:33:44:55:66")
    det.process(flipper, now=1000.0)
    det.process(flipper, now=1000.5)
    det.process(flipper, now=1001.0)
    assert det.flipper_count == 1
    assert len(changes) == 1


def test_attack_flood_reports_only_transitions():
    # A same-type flood is reported (event/automations) and written to the
    # aggregate state once, when the attack window opens; every hit still
    # counts towards the per-minute rate.
    changes, hits = [], []
    det = HomeOfFlippersDetector(
        OPTIONS,
        on_change=lambda: changes.append(True),
        on_attack=lambda hit, src: hits.append(hit),
    )
    swift = FakeInfo(manufacturer_data={0x0006: bytes.fromhex("030080aabbcc")})
    det.process(swift, now=2000.0)
    det.process(swift, now=2000.5)
    det.process(swift, now=2001.0)
    assert len(hits) == 1
    assert len(changes) == 1
    assert det.attack_count_last_minute(now=2001.0) == 3

    # A different attack type while the window is open is reported.
    android = FakeInfo(manufacturer_data={0xFE2C: bytes.fromhex("aabbccdd")})
    det.process(android, now=2002.0)
    assert [h.attack_type for h in hits] == [
        "BLE_WINDOWS_SWIFT_PAIR_SHORT",
        "BLE_ANDROID_DEVICE_CONNECT",
    ]
    assert len(changes) == 2

    # Once the window has closed, the next hit opens a new attack.
    det.process(swift, now=2002.0 + 61)
    assert len(hits) == 3


def test_expire_refreshes_while_window_open_and_is_silent_when_idle():
    changes = []
    det = HomeOfFlippersDetector(OPTIONS, on_change=lambda: changes.append(True))
    # Idle tick: nothing to refresh.
    det.expire(now=100.0)
    assert changes == []
    # Attack opens the window, then a tick while it is still active refreshes.
    info = FakeInfo(manufacturer_data={0x0006: bytes.fromhex("030080aabbcc")})
    det.process(info, now=2000.0)
    before = len(changes)
    det.expire(now=2005.0)
    assert len(changes) > before


def test_attack_detection_can_be_disabled():
    opts = dict(OPTIONS, **{CONF_ENABLE_ATTACK_DETECTION: False})
    det = HomeOfFlippersDetector(opts)
    info = FakeInfo(manufacturer_data={0x0006: bytes.fromhex("030080aabbcc")})
    det.process(info, now=2000.0)
    assert det.attack_active(now=2000.0) is False


HID = "00001812-0000-1000-8000-00805f9b34fb"


def _keyboard(n):
    return FakeInfo(address=f"aa:bb:cc:dd:ee:{n:02x}", service_uuids=[HID])


def test_keyboard_flood_needs_five_addresses_within_ten_seconds():
    hits = []
    det = HomeOfFlippersDetector(OPTIONS, on_attack=lambda hit, src: hits.append(hit))
    for n in range(4):
        det.process(_keyboard(n), now=2000.0 + n)
    assert hits == []
    assert det.attack_active(now=2004.0) is False

    det.process(_keyboard(4), now=2004.0)
    assert [h.attack_type for h in hits] == ["BLE_KEYBOARD_FLOOD"]
    assert det.attack_active(now=2004.0) is True


def test_one_keyboard_advertising_often_is_no_flood():
    hits = []
    det = HomeOfFlippersDetector(OPTIONS, on_attack=lambda hit, src: hits.append(hit))
    for n in range(50):
        det.process(_keyboard(1), now=2000.0 + n * 0.1)
    assert hits == []


def test_keyboards_spread_over_time_are_no_flood():
    hits = []
    det = HomeOfFlippersDetector(OPTIONS, on_attack=lambda hit, src: hits.append(hit))
    for n in range(10):
        det.process(_keyboard(n), now=2000.0 + n * 3)
    assert hits == []


def test_keyboard_flood_respects_disabled_attack_detection():
    hits = []
    opts = dict(OPTIONS, **{CONF_ENABLE_ATTACK_DETECTION: False})
    det = HomeOfFlippersDetector(opts, on_attack=lambda hit, src: hits.append(hit))
    for n in range(10):
        det.process(_keyboard(n), now=2000.0)
    assert hits == []


PWNBEACON = "b34c0000-0000-0000-1337-000000000001"


def test_hacking_device_tracked_and_expired():
    new, changes = [], []
    det = HomeOfFlippersDetector(
        OPTIONS,
        on_new_hacking_device=lambda device, src: new.append((device, src)),
        on_change=lambda: changes.append(True),
    )
    beacon = FakeInfo(address="a1:b2:c3:d4:e5:f6", service_uuids=[PWNBEACON])
    det.process(beacon, now=1000.0)
    det.process(beacon, now=1001.0)
    assert det.hacking_device_count == 1
    assert det.has_live_hacking_device is True
    assert [(d.device_type, src) for d, src in new] == [("PwnBeacon", "proxy-1")]
    assert len(changes) == 1
    assert det.live_hacking_devices["a1:b2:c3:d4:e5:f6"]["last_seen"] == 1001.0
    assert det.flipper_count == 0

    det.expire(now=1001.0 + 301)
    assert det.hacking_device_count == 0


def test_flipper_is_not_a_hacking_device():
    det = HomeOfFlippersDetector(OPTIONS)
    det.process(_flipper("11:22:33:44:55:66"), now=1000.0)
    assert det.flipper_count == 1
    assert det.hacking_device_count == 0


def test_spoofed_hacking_device_flood_is_rate_limited():
    # Same anti-spoof gate as for Flippers, for every fingerprint: a flood of
    # new addresses must not create a tracker and an event per address.
    from custom_components.home_of_flippers.const import HACKING_DEVICES

    for device_type, fingerprint in HACKING_DEVICES:
        if "address" in fingerprint:
            continue  # a fixed address cannot be flooded with new ones
        new = []
        det = HomeOfFlippersDetector(
            OPTIONS, on_new_hacking_device=lambda d, src: new.append(d)
        )
        for n in range(10):
            det.process(
                FakeInfo(
                    address=f"12:34:56:78:9a:{n:02x}",
                    name=fingerprint.get("name"),
                    service_uuids=[fingerprint["service_uuid"]]
                    if "service_uuid" in fingerprint
                    else [],
                ),
                now=1000.0 + n * 0.1,
            )
        assert len(new) == 2, device_type
        assert det.rate_limited(now=1000.9) is True, device_type


def test_fixed_addresses_skip_the_spoof_flood_gate():
    # Bruce switching through its keyboard modes uses several of its fixed
    # addresses in a row; none of them may be held back as a flood.
    from custom_components.home_of_flippers.const import HACKING_DEVICES

    fixed = [fp["address"] for _, fp in HACKING_DEVICES if "address" in fp]
    assert len(fixed) > OPTIONS[CONF_RATE_LIMIT_COUNT]
    new = []
    det = HomeOfFlippersDetector(
        OPTIONS, on_new_hacking_device=lambda d, src: new.append(d)
    )
    for n, address in enumerate(fixed):
        det.process(FakeInfo(address=address), now=1000.0 + n * 0.1)
    assert [d.address for d in new] == fixed
    assert det.rate_limited(now=1000.5) is False


def test_flipper_and_hacking_device_gates_are_separate():
    det = HomeOfFlippersDetector(OPTIONS)
    det.process(_flipper("11:22:33:44:55:01"), now=1000.0)
    det.process(_flipper("11:22:33:44:55:02"), now=1000.1)
    det.process(
        FakeInfo(address="a1:b2:c3:d4:e5:f6", service_uuids=[PWNBEACON]), now=1000.2
    )
    assert det.flipper_count == 2
    assert det.hacking_device_count == 1


def test_gate_reopens_after_flood_while_a_rejected_device_keeps_advertising():
    # Re-advertisements of a rejected address must not keep the gate closed.
    new = []
    det = HomeOfFlippersDetector(OPTIONS, on_new_flipper=lambda fi, src: new.append(fi))
    for n in range(3):
        det.process(_flipper(f"00:00:00:00:00:0{n}"), now=1000.0 + n)
    real = _flipper("00:00:00:00:00:10")
    t = 1002.5
    while t < 1012.0:
        det.process(real, now=t)
        t += 0.2
    assert "00:00:00:00:00:10" in det.live_flippers
    assert det.rate_limited(now=1012.0) is False


def test_flood_of_one_device_type_does_not_block_another():
    det = HomeOfFlippersDetector(OPTIONS)
    for n in range(10):
        det.process(
            FakeInfo(address=f"12:34:56:78:9a:{n:02x}", service_uuids=[PWNBEACON]),
            now=1000.0 + n * 0.1,
        )
    chameleon = FakeInfo(address="c0:ff:ee:00:00:01", name="ChameleonUltra")
    det.process(chameleon, now=1001.0)
    assert "c0:ff:ee:00:00:01" in det.live_hacking_devices
