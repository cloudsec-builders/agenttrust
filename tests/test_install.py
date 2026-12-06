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
    assert f"ExecStart=/opt/agenttrust/venv/bin/agenttrust --home {install.BROKER_HOME} broker" in broker
    for unit in units.values():
        assert "NoNewPrivileges=yes" in unit and "ProtectHome=yes" in unit
        assert "CapabilityBoundingSet" not in unit and "AmbientCapabilities" not in unit  # no privileges at all


def test_launchd_jobs_run_as_service_users_without_privileges():
    jobs = install.launchd_jobs("/opt/agenttrust/venv/bin/agenttrust")
    tools, broker = jobs["tools"], jobs["broker"]
    assert tools["UserName"] == tools["GroupName"] == "agenttrust-tools"
    assert broker["UserName"] == broker["GroupName"] == "agenttrust"
    assert tools["ProgramArguments"][-2:] == ["--allow-user", "agenttrust"]
    assert broker["ProgramArguments"][3:5] == ["broker", "--socket"]
    for job in jobs.values():
        assert job["Umask"] == 0o077 and job["KeepAlive"] is True
        assert "SessionCreate" not in job and "InitGroups" not in job  # nothing beyond the plain service user


@pytest.mark.parametrize(
    "path", ["/Users/alice/.venv/bin/agenttrust", "/home/alice/.venv/bin/agenttrust", "/root/venv/bin/agenttrust"]
)
def test_refuses_executable_under_home(monkeypatch, path):
    monkeypatch.setattr(install.shutil, "which", lambda name: path)
    with pytest.raises(ConfigError, match="ProtectHome"):
        install._exe()


@pytest.mark.skipif(sys.platform != "linux", reason="Linux only")
def test_requires_root(monkeypatch):
    monkeypatch.setattr(install.os, "geteuid", lambda: 1000)
    with pytest.raises(ConfigError, match="root"):
        install.install(None, "claude-code", [], [], start=False)
