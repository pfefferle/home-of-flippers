"""Runtime state for Home of Flippers detections."""
from __future__ import annotations

from collections import deque
from collections.abc import Callable
from typing import Any

from .const import (
    CONF_ATTACK_WINDOW,
    CONF_ENABLE_ATTACK_DETECTION,
    CONF_RATE_LIMIT_COUNT,
    CONF_RATE_LIMIT_WINDOW,
    CONF_RSSI_FLOOR,
    CONF_STALE_TIMEOUT,
    DEFAULT_ATTACK_WINDOW,
    DEFAULT_ENABLE_ATTACK_DETECTION,
    DEFAULT_RATE_LIMIT_COUNT,
    DEFAULT_RATE_LIMIT_WINDOW,
    DEFAULT_RSSI_FLOOR,
    DEFAULT_STALE_TIMEOUT,
    HACKING_DEVICES,
    HID_SERVICE_UUID,
    KEYBOARD_FLOOD,
    KEYBOARD_FLOOD_ADDRESSES,
    KEYBOARD_FLOOD_WINDOW,
)
from .detection import (
    AttackHit,
    FlipperInfo,
    HackingDevice,
    advertises_hid,
    identify_flipper,
    identify_hacking_device,
    match_attacks,
)

# A spoof-flood needs new addresses; a fixed address list cannot produce them.
_FIXED_ADDRESSES = {
    fingerprint["address"]
    for _, fingerprint in HACKING_DEVICES
    if "address" in fingerprint
}


class HomeOfFlippersDetector:
    """Holds live flipper/attack state and pushes updates via callbacks."""

    def __init__(
        self,
        options: dict[str, Any],
        *,
        on_change: Callable[[], None] | None = None,
        on_new_flipper: Callable[[FlipperInfo, str | None], None] | None = None,
        on_attack: Callable[[AttackHit, str | None], None] | None = None,
        on_new_hacking_device: Callable[[HackingDevice, str | None], None]
        | None = None,
    ) -> None:
        self._options = options
        self._on_change = on_change
        self._on_new_flipper = on_new_flipper
        self._on_attack = on_attack
        self._on_new_hacking_device = on_new_hacking_device

        self.live_flippers: dict[str, dict[str, Any]] = {}
        self.live_hacking_devices: dict[str, dict[str, Any]] = {}
        self._attacks: deque[tuple[float, AttackHit]] = deque()
        # Anti-spoof gates for new addresses: address -> first arrival in the
        # window, and closed-until. One for Flippers, one per device type.
        self._flipper_gate: dict[str, Any] = {"arrivals": {}, "until": 0.0}
        self._device_gates: dict[str, dict[str, Any]] = {}
        # Address -> last time it advertised the HID service.
        self._hid_addresses: dict[str, float] = {}
        self._last_attack_type: str | None = None

    # --- options helpers -----------------------------------------------------
    def _opt(self, key: str, default: Any) -> Any:
        value = self._options.get(key, default)
        return default if value is None else value

    # --- main entry ----------------------------------------------------------
    def process(self, info, now: float) -> None:
        """Process a single advertisement."""
        rssi = info.rssi if info.rssi is not None else 0
        if rssi < self._opt(CONF_RSSI_FLOOR, DEFAULT_RSSI_FLOOR):
            return

        flipper = identify_flipper(info)
        if flipper is not None:
            self._handle_flipper(flipper, getattr(info, "source", None), now)
        elif (device := identify_hacking_device(info)) is not None:
            self._handle_hacking_device(device, getattr(info, "source", None), now)

        if self._opt(CONF_ENABLE_ATTACK_DETECTION, DEFAULT_ENABLE_ATTACK_DETECTION):
            for hit in match_attacks(info):
                self._handle_attack(hit, getattr(info, "source", None), now)
            if advertises_hid(info):
                self._handle_hid(info, now)

    def _handle_flipper(
        self, flipper: FlipperInfo, source: str | None, now: float
    ) -> None:
        is_new = flipper.address not in self.live_flippers
        if is_new:
            if not self._admit_new(self._flipper_gate, flipper.address, now):
                # Suspected spoof-flood: do not trust this device.
                return
            self.live_flippers[flipper.address] = {
                "info": flipper,
                "first_seen": now,
                "last_seen": now,
                "source": source,
            }
            if self._on_new_flipper is not None:
                self._on_new_flipper(flipper, source)
            # A new Flipper changes the aggregate count: refresh entity state.
            self._emit()
        else:
            # Routine re-sighting: update bookkeeping but do NOT write entity
            # state. A present Flipper re-advertises several times per second
            # and the aggregate values are unchanged, so emitting here would
            # only flood the recorder. The 15s expire tick keeps things fresh.
            record = self.live_flippers[flipper.address]
            record["info"] = flipper
            record["last_seen"] = now
            record["source"] = source

    def _handle_hacking_device(
        self, device: HackingDevice, source: str | None, now: float
    ) -> None:
        record = self.live_hacking_devices.get(device.address)
        if record is not None:
            # Re-sighting: bookkeeping only, like a Flipper's.
            record["info"] = device
            record["last_seen"] = now
            record["source"] = source
            return
        gate = self._device_gates.setdefault(
            device.device_type, {"arrivals": {}, "until": 0.0}
        )
        if device.address not in _FIXED_ADDRESSES and not self._admit_new(
            gate, device.address, now
        ):
            # Suspected spoof-flood: do not trust this device.
            return
        self.live_hacking_devices[device.address] = {
            "info": device,
            "first_seen": now,
            "last_seen": now,
            "source": source,
        }
        if self._on_new_hacking_device is not None:
            self._on_new_hacking_device(device, source)
        self._emit()

    def _admit_new(self, gate: dict[str, Any], address: str, now: float) -> bool:
        """Whether a new address may be registered, or a spoof-flood is suspected.

        Too many new addresses within the rate-limit window close the gate for
        one window, so a spoofer cannot create a tracker per random address.
        Each address counts once per window: a rejected device that keeps
        advertising must not keep the gate closed.
        """
        window = self._opt(CONF_RATE_LIMIT_WINDOW, DEFAULT_RATE_LIMIT_WINDOW)
        count = self._opt(CONF_RATE_LIMIT_COUNT, DEFAULT_RATE_LIMIT_COUNT)
        arrivals: dict[str, float] = gate["arrivals"]
        for mac in [mac for mac, seen in arrivals.items() if now - seen > window]:
            del arrivals[mac]
        if address not in arrivals:
            arrivals[address] = now
            if len(arrivals) >= count:
                gate["until"] = now + window
        return now >= gate["until"]

    def _handle_hid(self, info, now: float) -> None:
        """Report a keyboard flood when many addresses offer HID at once."""
        address = info.address.lower()
        self._hid_addresses[address] = now
        self._hid_addresses = {
            mac: seen
            for mac, seen in self._hid_addresses.items()
            if now - seen <= KEYBOARD_FLOOD_WINDOW
        }
        if len(self._hid_addresses) < KEYBOARD_FLOOD_ADDRESSES:
            return
        rssi = info.rssi if info.rssi is not None else 0
        hit = AttackHit(KEYBOARD_FLOOD, HID_SERVICE_UUID, address, rssi)
        self._handle_attack(hit, getattr(info, "source", None), now)

    def _handle_attack(self, hit: AttackHit, source: str | None, now: float) -> None:
        was_active = self.attack_active(now)
        prev_type = self._last_attack_type
        self._attacks.append((now, hit))
        self._last_attack_type = hit.attack_type
        # Report only on a meaningful transition: the attack window opening,
        # or a different attack type. A spam flood sends tens of matching
        # advertisements per second; reporting each one would fire a bus event
        # and an event-entity write per advertisement and flood the recorder.
        # Every hit still counts in _attacks, and the rolling rate/window
        # sensors are refreshed by the expire tick.
        if was_active and self._last_attack_type == prev_type:
            return
        if self._on_attack is not None:
            self._on_attack(hit, source)
        self._emit()

    # --- expiry --------------------------------------------------------------
    def expire(self, now: float) -> None:
        """Remove stale devices and drop attacks older than one minute."""
        stale = self._opt(CONF_STALE_TIMEOUT, DEFAULT_STALE_TIMEOUT)
        removed = []
        for live in (self.live_flippers, self.live_hacking_devices):
            gone = [mac for mac, rec in live.items() if now - rec["last_seen"] > stale]
            for mac in gone:
                del live[mac]
            removed.extend(gone)
        had_attacks = bool(self._attacks)
        while self._attacks and now - self._attacks[0][0] > 60:
            self._attacks.popleft()
        # Bounded (~1 write / tick) refresh while there is live state to keep
        # current: a Flipper present (its tracker rssi/last_seen), a Flipper
        # dropped out, or the rolling attack rate/window still counting (or just
        # emptied). Stays silent when fully idle so we never write for nothing.
        if (
            removed
            or self.live_flippers
            or self.live_hacking_devices
            or self._attacks
            or had_attacks
        ):
            self._emit()

    def _emit(self) -> None:
        if self._on_change is not None:
            self._on_change()

    # --- read-only state -----------------------------------------------------
    def rate_limited(self, now: float) -> bool:
        """Whether any anti-spoof gate is closed right now."""
        gates = [self._flipper_gate, *self._device_gates.values()]
        return any(now < gate["until"] for gate in gates)

    @property
    def flipper_count(self) -> int:
        return len(self.live_flippers)

    @property
    def has_live_flipper(self) -> bool:
        return bool(self.live_flippers)

    @property
    def hacking_device_count(self) -> int:
        return len(self.live_hacking_devices)

    @property
    def has_live_hacking_device(self) -> bool:
        return bool(self.live_hacking_devices)

    @property
    def last_attack_type(self) -> str | None:
        return self._last_attack_type

    def attack_count_last_minute(self, now: float) -> int:
        return sum(1 for ts, _ in self._attacks if now - ts <= 60)

    def attack_active(self, now: float) -> bool:
        window = self._opt(CONF_ATTACK_WINDOW, DEFAULT_ATTACK_WINDOW)
        return any(now - ts <= window for ts, _ in self._attacks)
