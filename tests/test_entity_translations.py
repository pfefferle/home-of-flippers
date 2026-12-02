"""Every entity is named and iconed through translations and icons.json."""
import inspect
import json
from pathlib import Path

from homeassistant.helpers.entity import Entity

from custom_components.home_of_flippers import (
    binary_sensor,
    device_tracker,
    event,
    sensor,
)
from custom_components.home_of_flippers.const import PLATFORMS

COMPONENT = Path(__file__).parent.parent / "custom_components" / "home_of_flippers"
MODULES = {
    "binary_sensor": binary_sensor,
    "device_tracker": device_tracker,
    "event": event,
    "sensor": sensor,
}


def _entity_classes():
    for platform, module in MODULES.items():
        for _, cls in inspect.getmembers(module, inspect.isclass):
            if cls.__module__ == module.__name__ and issubclass(cls, Entity):
                yield platform, cls


def test_every_platform_is_checked():
    assert set(MODULES) == set(PLATFORMS)


def test_every_entity_has_translated_name_and_icon():
    translations = json.loads((COMPONENT / "translations" / "en.json").read_text())
    icons = json.loads((COMPONENT / "icons.json").read_text())
    classes = list(_entity_classes())
    assert len(classes) == 10

    for platform, cls in classes:
        # Home Assistant's entity metaclass keeps _attr_* values here.
        attrs = vars(cls)
        key = attrs.get("__attr_translation_key")
        assert key, f"{cls.__name__} has no translation_key"
        assert "__attr_icon" not in attrs, f"{cls.__name__} sets a fixed icon"
        assert icons["entity"][platform][key]["default"].startswith("mdi:")
        if platform == "device_tracker":
            # Named per Flipper in __init__ ("Flipper <mac>"); a device tracker
            # cannot take its name from a device, as it never has one.
            continue
        assert "__attr_name" not in attrs, f"{cls.__name__} sets a fixed name"
        assert translations["entity"][platform][key]["name"]
