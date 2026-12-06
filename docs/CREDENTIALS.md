# Short-lived downstream credentials

Instead of handing a downstream MCP server a long-lived token, AgentTrust mints a fresh credential
**for each session**. The process that launches the server mints it: the tools host in broker mode,
or `agenttrust serve`. The credential is injected into that server's environment only, never
written to disk or logs, and revoked when the session ends where the provider allows it.

The long-lived *source* credential stays with the launcher: the GitHub App private key, or the AWS
identity allowed to assume the role. In broker mode, only the `agenttrust-tools` user has it.

## Configure

```bash
agenttrust server credentials github github-app.json   # in the home that launches the server
```

### GitHub App installation token

```json
{"type": "github_app", "app_id": 123, "installation_id": 456,
 "private_key_file": "/var/lib/agenttrust-tools/github-app.pem",
 "repositories": ["demo"], "permissions": {"contents": "read", "pull_requests": "write"},
 "env": "GITHUB_TOKEN"}
```

- Each session gets a token restricted to these repositories and permissions (or fewer, see
  below). The token is valid one hour at most and is **revoked when the session ends**.
- The JWT is signed with `cryptography`. There is no other dependency.
- `api_url` defaults to `https://api.github.com` and must be HTTPS. For GitHub Enterprise Server,
  use its API URL.

### AWS STS (`sts:AssumeRole`)

```json
{"type": "aws_sts", "role_arn": "arn:aws:iam::111122223333:role/agent-demo",
 "duration": "15m", "region": "eu-west-1"}
```

- Needs `pip install 'agenttrust[aws]'` (boto3). The launcher's own AWS identity (boto3 default
  chain) must be allowed to assume the role.
- The session is named `agenttrust-<mandate_id>`, so **CloudTrail attributes every API call to the
  mandate**.
- Duration = min(`duration`, remaining mandate validity), never below the STS minimum of 15
  minutes. A credential can therefore outlive its mandate by up to 15 minutes.
- STS credentials cannot be revoked one by one. To cut off active sessions immediately, use the
  role's "Revoke active sessions" (an `aws:TokenIssueTime` deny policy).
- The server receives `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN` (and
  `AWS_REGION`).

## Narrow per mandate

A mandate (through its policy file) can carry a signed `credential_scope` that only **narrows**:

```json
"credential_scope": {
  "github": {"repositories": ["demo"], "permissions": {"contents": "read"}},
  "aws_session_policy": {"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::demo-bucket/*"}]}
}
```

- **GitHub**: the repositories must be a subset of the profile's, and each permission at most the
  profile's level. Otherwise nothing is minted and the session is refused.
- **AWS**: the session policy is passed to `AssumeRole`. AWS intersects it with the role's
  policies, so it cannot grant more than the role. The limit is 2048 bytes.
- In broker mode, the broker passes the mandate id, expiry and scope to the tools host. The tools
  host only accepts that information from the broker's uid. Agents cannot send it.

## Failure behavior

If minting fails, the server is not launched and the session is refused. Failure includes an
unreachable provider, an invalid key, a scope that is too wide, an expired mandate, or missing
boto3. Errors never include tokens or JWTs.

## Tested without real accounts

`tests/test_credentials.py` uses a local fake GitHub API, which verifies the app JWT signature and
records token requests and revocations, and botocore's `Stubber` for STS. The tests cover:

- narrowing, and attempts to widen the scope;
- duration capping, session policies and refusal on failure;
- the full broker → tools host → server chain, including revocation at the end.

No real GitHub App or AWS role was used.
