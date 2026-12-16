# 07 — Agent tokens

How an agent authenticates to a gateway over HTTP. This is separate from the request attestation
(specs/04): the token says **who** is calling, and the attestation says **what that caller checked**
for one request.

**Status: profile.** Its known limitation: an agent token is a bearer credential. Whoever holds a
valid one can use it until it expires, as often as they like; what binds a single request is the
attestation (specs/04), not the token.

## 1. Bearer credentials

A gateway accepts either:

- an opaque **API key**, as `Authorization: Bearer <key>` or `x-api-key: <key>`. The control plane
  maps the key to a governance profile by its SHA-256 (specs/10 §2); or
- a **JWT** as `Authorization: Bearer <jwt>`, described below.

## 2. JWT

| Claim | Rule |
|---|---|
| `sub` | The agent id. With RS256 the gateway treats the name it registered the key under as authoritative. |
| `exp` | Required. Keep it short. |
| `iat` | SHOULD be present. A gateway MAY cap the lifetime `exp - iat`. |
| `aud` | Required when the gateway sets an audience. The audience list is literal and never derived from the request. |
| `jti` | SHOULD be present. A gateway MAY deny revoked `jti`s. |

- **RS256** with a key pair per agent is RECOMMENDED. The gateway holds each agent's public key under a
  name, and that name becomes the agent id.
- **HS256** with a shared secret is allowed for single-tenant setups.
- Gateways apply a clock leeway to `exp` and `iat`; the reference gateway's default is 60 seconds
  for agent tokens. Request attestations (specs/04 §4.3) get at most 30 seconds, whichever key they
  are verified with.

### 2.1 Which key verifies a token

- The algorithm MUST be the one of the registered key, never the one the token's header names.
- A token is accepted only if it verifies with a registered key, and, when it carries `sub`, only if
  `sub` is the name that key is registered under. A gateway MAY find the key by `sub` or by trying
  its registered keys; either way the name of the key that verified is the agent id.
- A key the control plane registered for one caller (specs/10 §4) verifies that caller's tokens and
  attestations only.

### 2.2 Tokens and attestations are not interchangeable

Both are JWTs and one key may sign both. A gateway MUST refuse as an agent token any token whose JWS
`typ` is `oaa-att+jwt` or that carries `prompt_sha256` (specs/04 §1): an attestation travels next to
the bearer and could otherwise be presented as the agent's identity by whoever saw it.

### 2.3 `jti`

- **Agent tokens**: `jti` serves revocation. A gateway MAY refuse a `jti` it was told to revoke and
  MUST remember a revocation at least until the token expires.
- **Attestations and guard tokens** are single-use (specs/04 §4). A gateway MUST remember a used
  `jti` at least until the token can no longer be accepted (its `exp` plus the leeway, and its `iat`
  plus the maximum age). One namespace covers every key and every path.
- A gateway that keeps this record in memory loses it when it restarts. It MUST then refuse a
  single-use token issued before it started (`iat` earlier than its start, or no `iat`), so that a
  token used just before a restart cannot be used again after it. The client sends a fresh one.

On the encrypted channel (specs/06) a gateway that requires tokens refuses a request without a valid
one with **401**.

## 3. SMCP

[SMCP](https://github.com/KellerKev/smcp) sessions (specs/08) authenticate inside the encrypted envelope with `{"api_key": …}` or
`{"token": …}`. The gateway answers with a session token that the agent echoes back as an opaque value.
