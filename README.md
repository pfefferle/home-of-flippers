# Wall of Flippers for Home Assistant

Passively detect nearby **Flipper Zero** devices, other **hacking devices** (Pwnagotchi
PwnBeacon, Ghost ESP, Chameleon, Bruce, …) and **BLE advertisement spam attacks**
(Sour Apple, Windows Swift Pair, Samsung, Android Fast Pair, LoveSpouse, fake keyboard floods)
using Home Assistant's Bluetooth stack — including **ESPHome / Shelly Bluetooth proxies**.

Inspired by [Wall of Flippers](https://github.com/k3yomi/Wall-of-Flippers) by Kiyomi & Jbohack.

## Requirements

- Home Assistant 2024.12.0+
- The `bluetooth` integration active, with at least one local adapter or Bluetooth proxy.

<!-- ha-marketplace:exclude-start -->
## Installation

[![Open your Home Assistant instance and open a repository in the Marketplace.](https://my.home-assistant.io/badges/marketplace_repository.svg)](https://my.home-assistant.io/redirect/marketplace_repository/?owner=pfefferle&repository=home-of-flippers&category=integration)

1. Open the link above, or go to Settings → Marketplace and add this repository as an **Integration**.
   On Home Assistant 2026.10 or older, use HACS → Integrations → ⋮ → Custom repositories instead.
2. Install **Home of Flippers**, restart Home Assistant.
3. Settings → Devices & Services → Add Integration → **Home of Flippers**.
<!-- ha-marketplace:exclude-end -->

## Entities

- `binary_sensor` Flipper Zero Detected / BLE Attack Detected / Hacking Device Detected
- `sensor` Flippers Nearby / BLE Attacks per Minute / Last Attack Type / Hacking Devices Nearby
- `device_tracker` one per detected Flipper (variant, RSSI, detection type, first/last seen)
- `device_tracker` one per other hacking device (device type, name, RSSI, first/last seen)
- `event` BLE Attack (event type = attack kind)

## Events (for automations)

- `home_of_flippers_flipper_detected` — `{address, name, variant, detection_type, rssi, source}`,
  fired when a Flipper appears: first seen, or back after the stale timeout.
- `home_of_flippers_attack_detected` — `{attack_type, matched_signature, address, rssi, source}`,
  fired when an attack starts or its type changes, not for every spam advertisement.
  The `event` entity follows the same rule; **BLE Attacks per Minute** counts every one.
- `home_of_flippers_hacking_device_detected` — `{device_type, address, name, rssi, source}`,
  fired when another hacking device appears: first seen, or back after the stale timeout.

## Removing old devices

Every Flipper and other hacking device ever seen gets its own `device_tracker`.
After a restart, trackers of devices that have not come back show as unavailable;
delete them under Settings → Entities.

## Diagnostics

Settings → Devices & Services → Home of Flippers → ⋮ → **Download diagnostics** gives the
options, the live Flippers and other hacking devices, and the attack state. MAC
addresses and names are redacted.

## Options

RSSI floor, stale timeout, attack-active window, attack-detection toggle, and
anti-spoof rate-limit count/window are configurable via the integration's
**Configure** dialog.

## How detection works

Flipper Zero devices are identified from their advertised 128-bit service UUID
(`00003081/82/83-…` → Black / White / Transparent; other `0000308x-…` →
Spoofed/Unknown), refined by name (`flipper…`) or the Flipper Devices Inc MAC
OUIs (`80:e1:26`, `80:e1:27`, `0c:fa:22`).

As BLE remote or BadKB, a Flipper advertises the HID service instead. It is
detected as "Unknown (HID mode)" when it also keeps its default name
(`Control …`, `BadUSB …`, `BadKB …`) or MAC prefix. With a custom name and MAC
it looks like any BLE keyboard and is not detected. In HID mode a Flipper uses
a slightly different MAC address, so it gets its own tracker.

BLE attacks are matched by
wildcard-comparing reconstructed advertisement hex (manufacturer data, service
data, service UUIDs) against known spam signatures.

A fake keyboard flood is reported when 5 or more different addresses advertise
the HID service within 10 seconds. One keyboard or mouse alone does not trigger it,
but five devices pairing at the same moment would.

A spoofing tool can advertise many fake Flippers with random addresses. When 3 or
more new addresses of one kind (Flippers, or one type of hacking device) show up
within 5 seconds, new devices of that kind are ignored until 5 seconds after the
flood ends. Both numbers are options. Bruce's fixed addresses are never held back.

## Other hacking devices

Matched by fixed values from their firmware's advertising packet:

| Device | Matched by | Advertised |
|---|---|---|
| [PwnBeacon](https://github.com/pfefferle/PwnBeacon) (Pwnagotchi BLE, Palnagotchi) | service UUID `b34c0000-…-000000000001` | always |
| Ghost ESP | service UUID of the BLE Bridge | in Bridge mode |
| Evil-M5Project | service UUID of the Totem Compass | in Totem mode |
| Chameleon Ultra / Lite | name `ChameleonUltra` / `ChameleonLite` | while awake |
| HackRF PortaPack Mayhem | name `HackRF` and the battery service | in the BLE Comm app |
| Bruce | its four fixed BLE keyboard addresses | in the BLE keyboard modes |

Bruce uses a different address in each keyboard mode, so switching modes can
show one Bruce as two devices for a while.

ESP32 Marauder and M5Stick NEMO only advertise while they send spam, with random
addresses, so they show up as attacks, not as devices.

## Disclaimer

Detection is heuristic and signature-based; false positives/negatives are possible.
This tool is passive and detection-only.
