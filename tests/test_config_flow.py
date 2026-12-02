"""Config flow tests."""
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType

from custom_components.home_of_flippers.const import (
    CONF_ATTACK_WINDOW,
    CONF_ENABLE_ATTACK_DETECTION,
    CONF_RATE_LIMIT_COUNT,
    CONF_RATE_LIMIT_WINDOW,
    CONF_RSSI_FLOOR,
    CONF_STALE_TIMEOUT,
    DOMAIN,
)


async def test_user_flow_creates_single_entry(hass: HomeAssistant):
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": "user"}
    )
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["title"] == "Home of Flippers"


async def test_single_instance_only(hass: HomeAssistant):
    await hass.config_entries.flow.async_init(DOMAIN, context={"source": "user"})
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": "user"}
    )
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "single_instance_allowed"


async def test_options_flow_updates_options(hass: HomeAssistant):
    await hass.config_entries.flow.async_init(DOMAIN, context={"source": "user"})
    await hass.async_block_till_done()
    entry = hass.config_entries.async_entries(DOMAIN)[0]

    result = await hass.config_entries.options.async_init(entry.entry_id)
    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "init"

    result = await hass.config_entries.options.async_configure(
        result["flow_id"],
        user_input={
            CONF_RSSI_FLOOR: -70,
            CONF_STALE_TIMEOUT: 120,
            CONF_ATTACK_WINDOW: 30,
            CONF_ENABLE_ATTACK_DETECTION: False,
            CONF_RATE_LIMIT_COUNT: 5,
            CONF_RATE_LIMIT_WINDOW: 10,
        },
    )
    await hass.async_block_till_done()
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert entry.options[CONF_RSSI_FLOOR] == -70
    assert entry.options[CONF_ENABLE_ATTACK_DETECTION] is False
