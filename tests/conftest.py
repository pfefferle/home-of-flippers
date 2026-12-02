"""Fixtures for Home of Flippers tests."""
from unittest.mock import patch

import pytest


@pytest.fixture(autouse=True)
def auto_enable_custom_integrations(enable_custom_integrations):
    """Enable loading custom integrations in all tests."""
    yield


@pytest.fixture(autouse=True)
def no_bluetooth_mgmt_socket():
    """Keep the bluetooth component off the BlueZ management socket.

    On Linux habluetooth opens an AF_BLUETOOTH socket during setup, which
    pytest-socket blocks with an error habluetooth does not catch. OSError is
    one it treats as "no management API" and carries on without.
    """
    with patch(
        "habluetooth.channels.bluez.btmgmt_socket.open",
        side_effect=OSError("no Bluetooth management socket in tests"),
    ):
        yield
