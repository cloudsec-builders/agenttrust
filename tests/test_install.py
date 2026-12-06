"""broker install: generated units and safety checks (the full install runs in
tools/boundary-checks/broker_isolation.sh, under systemd in CI)."""

import sys

import pytest

pytest.importorskip("pwd")
from agenttrust import install
from agenttrust.errors import ConfigError


def test_units_use_real_executable_and_hardening():
    units = install.units("/opt/agenttrust/venv/bin/agenttrust", ["/srv/ws"])
    tools, broker = units["agenttrust-tools.service"], units["agenttrustd.service"]
    assert "User=agenttrust-tools" in tools and "--allow-user agenttrust" in tools
    assert "ReadWritePaths=/srv/ws" in tools and "ReadWritePaths" not in broker
    assert "ExecStart=/opt/agenttrust/venv/bin/agenttrust --home /var/lib/agenttrust/home broker" in broker
    for unit in units.values():
        assert "NoNewPrivileges=yes" in unit and "ProtectHome=yes" in unit
        assert "CapabilityBoundingSet" not in unit and "AmbientCapabilities" not in unit  # no privileges at all


@pytest.mark.parametrize("path", ["/home/alice/.venv/bin/agenttrust", "/root/venv/bin/agenttrust"])
def test_refuses_executable_under_home(monkeypatch, path):
    monkeypatch.setattr(install.shutil, "which", lambda name: path)
    with pytest.raises(ConfigError, match="ProtectHome"):
        install._exe()


@pytest.mark.skipif(sys.platform != "linux", reason="Linux only")
def test_requires_root(monkeypatch):
    monkeypatch.setattr(install.os, "geteuid", lambda: 1000)
    with pytest.raises(ConfigError, match="root"):
        install.install(None, "claude-code", [], [], start=False)
