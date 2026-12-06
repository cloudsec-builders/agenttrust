"""Short-lived downstream credentials, minted per session and never stored.

A server profile may have a credential spec in ``<home>/credentials/<server>.json``
(``agenttrust server credentials NAME SPEC.json``). Whoever launches the server
(the tools host, or ``serve``) then mints a fresh credential for the session,
injects it into that server's environment only, and revokes it at the end
where the provider allows it.

aws_sts::

    {"type": "aws_sts", "role_arn": "arn:aws:iam::111122223333:role/agent", "duration": "15m",
     "region": "eu-west-1"}

  ``sts:AssumeRole`` with the launcher's own AWS credentials (boto3 default
  chain). The session is named after the mandate, so CloudTrail attributes
  every call to it. Duration = min(duration, mandate remaining), at least the
  STS minimum of 15 minutes. A mandate ``credential_scope.aws_session_policy``
  is passed as session policy; AWS intersects it with the role's policies, so
  it can only narrow. STS credentials cannot be revoked one by one.

github_app::

    {"type": "github_app", "app_id": 123, "installation_id": 456,
     "private_key_file": "/var/lib/agenttrust-tools/app.pem",
     "repositories": ["demo"], "permissions": {"contents": "read"}, "env": "GITHUB_TOKEN"}

  An installation token limited to the profile's repositories and permissions,
  narrowed further by a mandate ``credential_scope.github``. Valid one hour at
  most, revoked when the session ends.
"""

from __future__ import annotations

import base64
import dataclasses
import datetime as dt
import json
import pathlib
import re
import urllib.error
import urllib.request
from collections.abc import Callable
from typing import Any

from .canonical import strict_loads
from .errors import ConfigError, PolicyError
from .fsutil import write_private_file
from .timeutil import parse_duration, parse_time, utcnow

SESSION_ENV = "AGENTTRUST_SESSION"
LEVELS = {"read": 1, "write": 2, "admin": 3}
STS_MIN_SECONDS = 900
MAX_SESSION_POLICY = 2048  # packed size limit of an STS inline session policy


@dataclasses.dataclass
class Minted:
    env: dict[str, str]
    description: str
    revoke: Callable[[], None] | None = None


# ----------------------------------------------------------------- specs
def validate_spec(spec: Any) -> dict[str, Any]:
    if not isinstance(spec, dict):
        raise ConfigError("credential spec must be a JSON object")
    kind = spec.get("type")
    if kind == "aws_sts":
        allowed, required = {"type", "role_arn", "duration", "region"}, {"role_arn"}
        if not isinstance(spec.get("role_arn"), str) or not spec["role_arn"].startswith("arn:aws"):
            raise ConfigError("aws_sts needs a role_arn")
        try:
            parse_duration(spec.get("duration", "15m"))
        except PolicyError as exc:
            raise ConfigError(f"aws_sts duration: {exc}") from exc
    elif kind == "github_app":
        allowed = {
            "type",
            "app_id",
            "installation_id",
            "private_key_file",
            "repositories",
            "permissions",
            "env",
            "api_url",
        }
        required = {"app_id", "installation_id", "private_key_file", "repositories", "permissions"}
        _check_github_scope(spec.get("repositories"), spec.get("permissions"), "github_app")
        api = spec.get("api_url", "https://api.github.com")
        if not isinstance(api, str) or not re.match(r"^(https://|http://(127\.0\.0\.1|localhost)[:/])", api + "/"):
            raise ConfigError("github_app api_url must be https (http only for localhost tests)")
    else:
        raise ConfigError("credential type must be 'aws_sts' or 'github_app'")
    if set(spec) - allowed or required - set(spec):
        raise ConfigError(f"{kind}: expected fields {sorted(required)} (+ optional {sorted(allowed - required)})")
    return spec


def _check_github_scope(repos: Any, perms: Any, where: str) -> None:
    if repos is not None and (
        not isinstance(repos, list) or not repos or not all(isinstance(r, str) and r for r in repos)
    ):
        raise ConfigError(f"{where}: repositories must be a non-empty list of repository names")
    if perms is not None and (
        not isinstance(perms, dict)
        or not perms
        or not all(isinstance(k, str) and v in LEVELS for k, v in perms.items())
    ):
        raise ConfigError(f"{where}: permissions must map names to read, write or admin")


def validate_scope(scope: Any) -> None:
    """Mandate credential_scope: may only narrow what the profile allows."""
    if not isinstance(scope, dict) or not scope or set(scope) - {"aws_session_policy", "github"}:
        raise PolicyError("credential_scope may contain aws_session_policy and/or github")
    if "aws_session_policy" in scope:
        policy = scope["aws_session_policy"]
        if not isinstance(policy, dict) or len(json.dumps(policy, separators=(",", ":"))) > MAX_SESSION_POLICY:
            raise PolicyError(f"aws_session_policy must be an IAM policy object of at most {MAX_SESSION_POLICY} bytes")
    if "github" in scope:
        gh = scope["github"]
        if not isinstance(gh, dict) or not gh or set(gh) - {"repositories", "permissions"}:
            raise PolicyError("credential_scope.github may contain repositories and/or permissions")
        try:
            _check_github_scope(gh.get("repositories"), gh.get("permissions"), "credential_scope.github")
        except ConfigError as exc:
            raise PolicyError(str(exc)) from exc


def load_spec(home_root: pathlib.Path, server: str) -> dict[str, Any] | None:
    path = home_root / "credentials" / f"{server}.json"
    if not path.exists():
        return None
    try:
        return validate_spec(strict_loads(path.read_bytes()))
    except (OSError, PolicyError) as exc:
        raise ConfigError(f"cannot read {path}: {exc}") from exc


def save_spec(home_root: pathlib.Path, server: str, spec: Any) -> pathlib.Path:
    validate_spec(spec)
    path = home_root / "credentials" / f"{server}.json"
    write_private_file(path, (json.dumps(spec, indent=2, sort_keys=True) + "\n").encode())
    return path


# --------------------------------------------------------------- session
def session_for(mandate: Any) -> dict[str, Any]:
    """What the launcher needs to know about the mandate (wire form)."""
    return {
        "mandate_id": mandate.mandate_id,
        "expires_at": mandate.raw["expires_at"],
        "credential_scope": mandate.raw.get("credential_scope"),
    }


def validate_session(session: Any) -> dict[str, Any]:
    if (
        not isinstance(session, dict)
        or set(session) != {"mandate_id", "expires_at", "credential_scope"}
        or not isinstance(session["mandate_id"], str)
    ):
        raise ConfigError("malformed session")
    parse_time(session["expires_at"], "expires_at")
    if session["credential_scope"] is not None:
        validate_scope(session["credential_scope"])
    return session


# ------------------------------------------------------------------ mint
def mint(spec: dict[str, Any], session: dict[str, Any] | None, now: dt.datetime | None = None) -> Minted:
    """Mint a credential for one session. Raises ConfigError (callers refuse the launch)."""
    now = now or utcnow()
    if session is not None and parse_time(session["expires_at"]) <= now:
        raise ConfigError("mandate already expired: no credential minted")
    scope = (session or {}).get("credential_scope") or {}
    if spec["type"] == "aws_sts":
        return _mint_aws(spec, session, scope, now)
    return _mint_github(spec, scope, now)


def _sts_client(region: str | None) -> Any:
    try:
        import boto3
    except ImportError as exc:
        raise ConfigError("aws_sts credentials need boto3: pip install 'agenttrust[aws]'") from exc
    return boto3.client("sts", region_name=region)


def _mint_aws(spec: dict[str, Any], session: dict[str, Any] | None, scope: dict[str, Any], now: dt.datetime) -> Minted:
    seconds = parse_duration(spec.get("duration", "15m")).total_seconds()
    if session is not None:
        seconds = min(seconds, (parse_time(session["expires_at"]) - now).total_seconds())
    seconds = max(STS_MIN_SECONDS, int(seconds))
    label = session["mandate_id"] if session else "snapshot"
    request: dict[str, Any] = {
        "RoleArn": spec["role_arn"],
        "RoleSessionName": re.sub(r"[^\w+=,.@-]", "-", f"agenttrust-{label}")[:64],
        "DurationSeconds": seconds,
    }
    if "aws_session_policy" in scope:
        request["Policy"] = json.dumps(scope["aws_session_policy"], separators=(",", ":"))
    try:
        creds = _sts_client(spec.get("region")).assume_role(**request)["Credentials"]
    except ConfigError:
        raise
    except Exception as exc:
        raise ConfigError(f"sts:AssumeRole failed: {type(exc).__name__}") from exc
    env = {
        "AWS_ACCESS_KEY_ID": creds["AccessKeyId"],
        "AWS_SECRET_ACCESS_KEY": creds["SecretAccessKey"],
        "AWS_SESSION_TOKEN": creds["SessionToken"],
    }
    if spec.get("region"):
        env["AWS_REGION"] = spec["region"]
    return Minted(env, f"AWS session {request['RoleSessionName']} for {seconds}s")


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _app_jwt(app_id: Any, key_file: str, now: dt.datetime) -> str:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    try:
        key = serialization.load_pem_private_key(pathlib.Path(key_file).read_bytes(), password=None)
    except (OSError, ValueError) as exc:
        raise ConfigError(f"cannot load the GitHub App private key: {type(exc).__name__}") from exc
    if not isinstance(key, rsa.RSAPrivateKey):
        raise ConfigError("the GitHub App private key must be RSA")
    issued = int(now.timestamp()) - 60  # GitHub allows 60s of clock drift
    header = _b64url(json.dumps({"alg": "RS256", "typ": "JWT"}).encode())
    payload = _b64url(json.dumps({"iat": issued, "exp": issued + 540, "iss": str(app_id)}).encode())
    signature = key.sign(f"{header}.{payload}".encode(), padding.PKCS1v15(), hashes.SHA256())
    return f"{header}.{payload}.{_b64url(signature)}"


def _github(method: str, url: str, bearer: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
    request = urllib.request.Request(  # noqa: S310 - scheme restricted to https (or localhost) by validate_spec
        url,
        method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {bearer}",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "agenttrust",
            "Content-Type": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as resp:  # noqa: S310
            raw = resp.read()
    except urllib.error.HTTPError as exc:
        raise ConfigError(f"GitHub {method} {url.split('/', 3)[-1]} failed: HTTP {exc.code}") from exc
    except OSError as exc:
        raise ConfigError(f"GitHub unreachable: {type(exc).__name__}") from exc
    return json.loads(raw) if raw else {}


def _mint_github(spec: dict[str, Any], scope: dict[str, Any], now: dt.datetime) -> Minted:
    wanted = scope.get("github") or {}
    repos = wanted.get("repositories", spec["repositories"])
    perms = wanted.get("permissions", spec["permissions"])
    outside = sorted(set(repos) - set(spec["repositories"]))
    if outside:
        raise ConfigError(f"mandate asks for repositories outside the profile: {outside}")
    for name, level in perms.items():
        if LEVELS[level] > LEVELS.get(spec["permissions"].get(name, ""), 0):
            raise ConfigError(f"mandate asks for {name}:{level}, more than the profile allows")
    api = spec.get("api_url", "https://api.github.com").rstrip("/")
    jwt = _app_jwt(spec["app_id"], spec["private_key_file"], now)
    reply = _github(
        "POST",
        f"{api}/app/installations/{spec['installation_id']}/access_tokens",
        jwt,
        {"repositories": repos, "permissions": perms},
    )
    token = reply.get("token")
    if not isinstance(token, str) or not token:
        raise ConfigError("GitHub returned no installation token")

    def revoke() -> None:
        _github("DELETE", f"{api}/installation/token", token)

    return Minted(
        {spec.get("env", "GITHUB_TOKEN"): token},
        f"GitHub token for {repos} {perms} until {reply.get('expires_at')}",
        revoke,
    )
