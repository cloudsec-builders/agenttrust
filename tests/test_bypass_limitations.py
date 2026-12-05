"""Characterization tests for bypass paths *outside* the proxy boundary.

These tests document what AgentTrust does NOT prevent. They pass when the
limitation exists, so the documentation (docs/THREAT_MODEL.md) stays honest.
If one of them starts failing, a limitation was removed: update the docs.

The scenario: an agent that also has a shell (or file tools) running as the
same OS user as AgentTrust.
"""

import json

from agenttrust.ops import example_policy, issue_mandate, revoke
from agenttrust.revocation import RevocationStore
from agenttrust.service import Authorizer, TrustedContext
from agenttrust.signing import IssuerKey


def test_limitation_same_user_can_read_downstream_credentials(home):
    home.add_server("gh", "github-mcp-server", ["stdio"], env={"GITHUB_TOKEN": "ghp_synthetic_test_value"})
    # Nothing but OS permissions protects config.toml; the same OS user can read it.
    assert "ghp_synthetic_test_value" in home.config_path.read_text()


def test_limitation_same_user_can_unrevoke(home):
    _, path = issue_mandate(home, example_policy())
    a = Authorizer.from_home(home, path, TrustedContext("claude-code", "demo-fs"))
    revoke(home, a.mandate.mandate_id)
    assert not a.authorize_tool_call("read_file", {"path": "README.md"}).allowed
    # An agent with write access to the home resets the revocation file.
    # Rollback detection (B3) refuses an older state, but a same-user writer can pick a higher sequence.
    home.revocations_path.write_text(json.dumps({"version": 2, "revoked": {}, "sequence": 2**62}))
    assert a.authorize_tool_call("read_file", {"path": "README.md"}).allowed
    assert not RevocationStore(home.revocations_path).is_revoked(a.mandate.mandate_id)


def test_limitation_same_user_can_trust_its_own_key(home):
    from agenttrust.service import load_verified_mandate
    from agenttrust.signing import public_pem

    rogue = IssuerKey.generate()
    (home.trusted_keys_dir / "rogue.pub").write_text(public_pem(rogue.public_raw))
    signed, _ = issue_mandate(home, example_policy())
    forged = rogue.sign({**{k: v for k, v in signed.items() if k != "signature"}, "mandate_id": "forged"})
    path = home.mandates_dir / "forged.json"
    path.write_text(json.dumps(forged))
    assert load_verified_mandate(path, home.trusted_keys_dir).mandate_id == "forged"


def test_signature_blocks_editing_without_key_access(home):
    """Counterpart: if the agent can write mandates but not keys, edits are caught."""
    import pytest

    from agenttrust.errors import SignatureError
    from agenttrust.service import load_verified_mandate

    _, path = issue_mandate(home, example_policy())
    doc = json.loads(path.read_text())
    doc["rules"].append({"effect": "allow", "tool": "delete_directory"})
    path.write_text(json.dumps(doc))
    with pytest.raises(SignatureError):
        load_verified_mandate(path, home.trusted_keys_dir)
