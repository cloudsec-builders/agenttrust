"""Short-lived downstream credentials minted per session (AWS STS, GitHub App)."""

import datetime as dt
import json
import time

import pytest

from agenttrust.credentials import mint, save_spec, validate_scope, validate_spec
from agenttrust.errors import ConfigError, PolicyError
from agenttrust.mcp.client import result_text
from agenttrust.ops import issue_mandate
from conftest import log_records, recorder_policy

NOW = dt.datetime(2030, 1, 1, tzinfo=dt.UTC)


def session(minutes=60, scope=None, mandate_id="mdt_test"):
    expires = (NOW + dt.timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {"mandate_id": mandate_id, "expires_at": expires, "credential_scope": scope}


# ---------------------------------------------------------------- GitHub
def test_github_token_minted_and_revoked(fake_github):
    spec, requests = fake_github
    minted = mint(spec, session(), now=NOW)
    post = requests[0]
    assert post["path"] == "/app/installations/7/access_tokens"
    assert post["body"] == {"repositories": ["demo", "docs"], "permissions": {"contents": "write", "issues": "read"}}
    assert post["jwt"]["iss"] == "42" and post["jwt"]["exp"] - post["jwt"]["iat"] == 540
    assert minted.env == {"GITHUB_TOKEN": "ghs_synthetic1"}
    minted.revoke()
    assert requests[1]["method"] == "DELETE" and requests[1]["path"] == "/installation/token"
    assert requests[1]["auth"] == "Bearer ghs_synthetic1"


def test_github_mandate_scope_narrows(fake_github):
    spec, requests = fake_github
    mint(spec, session(scope={"github": {"repositories": ["demo"], "permissions": {"contents": "read"}}}), now=NOW)
    assert requests[0]["body"] == {"repositories": ["demo"], "permissions": {"contents": "read"}}


@pytest.mark.parametrize(
    "scope,message",
    [
        ({"github": {"repositories": ["prod-infra"]}}, "outside the profile"),
        ({"github": {"permissions": {"issues": "write"}}}, "more than the profile"),
        ({"github": {"permissions": {"administration": "read"}}}, "more than the profile"),
    ],
)
def test_github_scope_cannot_widen(fake_github, scope, message):
    spec, requests = fake_github
    with pytest.raises(ConfigError, match=message):
        mint(spec, session(scope=scope), now=NOW)
    assert requests == []  # nothing was asked from GitHub


def test_github_failure_does_not_leak_jwt(fake_github):
    spec, _ = fake_github
    spec = {**spec, "installation_id": 999, "api_url": "http://127.0.0.1:9"}  # nothing listens there
    with pytest.raises(ConfigError) as err:
        mint(spec, session(), now=NOW)
    assert "eyJ" not in str(err.value)


def test_expired_mandate_mints_nothing(fake_github):
    spec, requests = fake_github
    with pytest.raises(ConfigError, match="expired"):
        mint(spec, session(minutes=-1), now=NOW)
    assert requests == []


# ------------------------------------------------------------------- AWS
@pytest.fixture
def stubbed_sts(monkeypatch):
    botocore_stub = pytest.importorskip("botocore.stub")
    boto3 = pytest.importorskip("boto3")
    from agenttrust import credentials

    client = boto3.client("sts", region_name="eu-west-1", aws_access_key_id="x", aws_secret_access_key="y")
    stubber = botocore_stub.Stubber(client)
    monkeypatch.setattr(credentials, "_sts_client", lambda region: client)

    def expect(params):
        stubber.add_response(
            "assume_role",
            {
                "Credentials": {
                    "AccessKeyId": "ASIASYNTHETIC0000000",
                    "SecretAccessKey": "synthetic-secret",
                    "SessionToken": "synthetic-session",
                    "Expiration": NOW,
                }
            },
            params,
        )

    with stubber:
        yield expect
        stubber.assert_no_pending_responses()


AWS = {"type": "aws_sts", "role_arn": "arn:aws:iam::111122223333:role/agent", "duration": "1h", "region": "eu-west-1"}


@pytest.mark.parametrize("minutes,expected", [(120, 3600), (20, 1200), (5, 900)])
def test_aws_duration_capped_by_mandate(stubbed_sts, minutes, expected):
    stubbed_sts({"RoleArn": AWS["role_arn"], "RoleSessionName": "agenttrust-mdt_test", "DurationSeconds": expected})
    minted = mint(AWS, session(minutes=minutes), now=NOW)
    assert minted.env == {
        "AWS_ACCESS_KEY_ID": "ASIASYNTHETIC0000000",
        "AWS_SECRET_ACCESS_KEY": "synthetic-secret",
        "AWS_SESSION_TOKEN": "synthetic-session",
        "AWS_REGION": "eu-west-1",
    }
    assert minted.revoke is None


def test_aws_session_policy_from_mandate(stubbed_sts):
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::demo-bucket/*"}],
    }
    stubbed_sts(
        {
            "RoleArn": AWS["role_arn"],
            "RoleSessionName": "agenttrust-mdt_test",
            "DurationSeconds": 3600,
            "Policy": json.dumps(policy, separators=(",", ":")),
        }
    )
    mint(AWS, session(minutes=120, scope={"aws_session_policy": policy}), now=NOW)


def test_aws_without_boto3_refuses(monkeypatch):
    import sys

    monkeypatch.setitem(sys.modules, "boto3", None)
    with pytest.raises(ConfigError, match="boto3"):
        mint(AWS, session(), now=NOW)


# ------------------------------------------------------------ validation
@pytest.mark.parametrize(
    "spec",
    [
        {"type": "vault"},
        {"type": "aws_sts"},
        {"type": "aws_sts", "role_arn": "arn:aws:iam::1:role/x", "duration": "forever"},
        {"type": "aws_sts", "role_arn": "arn:aws:iam::1:role/x", "extra": 1},
        {
            "type": "github_app",
            "app_id": 1,
            "installation_id": 2,
            "private_key_file": "k",
            "repositories": [],
            "permissions": {"contents": "read"},
        },
        {
            "type": "github_app",
            "app_id": 1,
            "installation_id": 2,
            "private_key_file": "k",
            "repositories": ["a"],
            "permissions": {"contents": "owner"},
        },
        {
            "type": "github_app",
            "app_id": 1,
            "installation_id": 2,
            "private_key_file": "k",
            "repositories": ["a"],
            "permissions": {"contents": "read"},
            "api_url": "http://evil.example",
        },
    ],
)
def test_invalid_specs(spec):
    with pytest.raises(ConfigError):
        validate_spec(spec)


@pytest.mark.parametrize(
    "scope",
    [
        {},
        {"vault": {}},
        {"aws_session_policy": {"Statement": ["x" * 3000]}},
        {"github": {"permissions": {"contents": "owner"}}},
        {"github": {"repositories": "demo"}},
    ],
)
def test_invalid_mandate_scopes(scope):
    with pytest.raises(PolicyError):
        validate_scope(scope)


# ----------------------------------------------------------- end to end
def test_serve_injects_minted_token_and_revokes_it(home, recorder, fake_github, proxy):
    spec, requests = fake_github
    save_spec(home.root, "rec", spec)
    policy = {**recorder_policy(), "credential_scope": {"github": {"repositories": ["demo"]}}}
    c = proxy(policy)
    c.initialize()
    names = json.loads(result_text(c.call_tool("env_dump", {})))
    assert "GITHUB_TOKEN" in names and "AGENTTRUST_SESSION" in names
    assert requests[0]["body"]["repositories"] == ["demo"]  # narrowed by the signed mandate
    c.close()
    for _ in range(100):
        if any(r["method"] == "DELETE" for r in requests):
            break
        time.sleep(0.05)
    assert [r["method"] for r in requests] == ["POST", "DELETE"]
    assert "ghs_synthetic" not in home.audit_path.read_text()


def test_mint_failure_refuses_to_start(home, recorder, fake_github, proxy):
    spec, _ = fake_github
    save_spec(home.root, "rec", {**spec, "api_url": "http://127.0.0.1:9"})
    c = proxy()
    assert c.proc.wait(timeout=20) == 1
    assert any("refusing to start" in line for line in c.stderr_lines)
    assert not any(r.get("event") == "proxy_start" for r in log_records(home))


def test_scope_outside_profile_refuses_launch(home, recorder, fake_github, proxy):
    spec, requests = fake_github
    save_spec(home.root, "rec", spec)
    signed, _ = issue_mandate(home, {**recorder_policy(), "credential_scope": {"github": {"repositories": ["x"]}}})
    c = proxy(mandate_id=signed["mandate_id"])
    assert c.proc.wait(timeout=20) == 1
    assert requests == []
