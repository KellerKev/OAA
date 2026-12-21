# 08 — SMCP (secure tool channel)

[SMCP](https://github.com/KellerKev/smcp) is a WebSocket tool channel with a `handshake → auth → capability_discovery → tool_invoke`
flow. This profile has two versions, chosen per connection in the handshake:

- **Profile version 1 = SMCP v3** (§1 to §8): a Fernet-encrypted, HMAC-signed envelope with keys
  from one secret shared by every participant. It suits one trust domain.
- **Profile version 2 = SMCP 4.0** (§9): an identity key per party and keys per session. Use it when
  the parties are not one trust domain, such as an agent and a gateway someone else runs, or a
  gateway and the tool servers behind it. The full protocol, including the
agent-to-agent federation layer, is specified in the public SMCP repository
(<https://github.com/KellerKev/smcp>). This document specifies the **core profile** that an OAA
gateway speaks. Where the two overlap, the SMCP specification is authoritative and the vector in §7
is the contract between them, with one exception: this profile's replay window (§5, 60 seconds) is
narrower than SMCP's default.

**Status: profile, as implemented.** Known limitations of profile version 1, which profile version 2
removes:

- Authentication rests on one secret shared by every participant of a deployment. Anyone who holds
  it can act as any agent or as the gateway towards the others, and a signature made with it
  proves nothing to a third party (specs/00 §5). It suits one trust domain; across trust domains,
  use profile version 2 (§9). A secret that exactly two parties hold, such as a gateway and one tool
  server that only that gateway reaches, is one trust domain: either can still act as the other,
  but no third party can act as either.
- The keys are derived from that secret alone, so every session uses the same keys; the handshake
  nonce proves freshness but derives no session key.
- Replay protection (§5) is specified for the gateway. An agent SHOULD apply the same rules to what
  it receives, with a window that allows for clock differences between machines (the reference
  agent uses SMCP's default of 300 seconds).
- The signature input (§4) concatenates its fields without separators, and the `encrypted` flag is
  not signed.

v3 is not compatible with v1 or v2. Every participant MUST use the same `secret_key` and the same
`kdf_salt`.

## 1. Envelope

```jsonc
{
  "id":        "<uuid4>",
  "type":      "handshake | auth | capability_discovery | tool_invoke | heartbeat | <response type> | error",
  "timestamp": 1700000000.0,               // integer seconds written as a float ("<n>.0")
  "payload":   { … }  |  { "encrypted_data": "<Fernet token>" },
  "encrypted": false | true,
  "signature": "<hex HMAC-SHA256>"
}
```

The handshake is sent unencrypted. Everything after it, in both directions, is encrypted:
`payload = {"encrypted_data": Fernet(cipher_key).encrypt(json(inner payload))}`.

## 2. Key schedule

```
master     = PBKDF2-HMAC-SHA256(secret_key, salt = kdf_salt, iterations = 600000, length = 32)
             (an empty kdf_salt means the fixed default b"malgra-tunnel-v3"; deployments SHOULD set their own)
cipher_key = HKDF-SHA256(master, salt = none, info = b"malgra-tunnel-v3-cipher", length = 32)
mac_key    = HKDF-SHA256(master, salt = none, info = b"malgra-tunnel-v3-mac",    length = 32)
fernet     = Fernet(base64url_with_padding(cipher_key))
```

The raw `secret_key` is never used as a key. The PBKDF2 step is deliberately slow, so derive the keys
once per connection.

## 3. Handshake (mutual authentication)

1. The agent sends a `handshake`: `{"client_id": "…", "protocol_version": "3.0", "nonce": "<random hex>"}`.
2. The gateway checks the signature and freshness, then answers with an encrypted, signed `handshake`:
   `{"node_id": "…", "protocol_version": "3.0", "capabilities_count": N, "encryption_enabled": true,
   "client_nonce": "<the agent's nonce>"}`.
3. The agent MUST verify the gateway's signature and the echoed nonce. A valid signature over the fresh
   nonce shows that the gateway holds the shared secret and is answering this handshake.

Versions are negotiated by their major number: `3.x` interoperates with `3.0`, while any other major is
refused. The nonce MUST NOT be empty.

## 4. Signature

```
signature = hex(HMAC-SHA256(mac_key, id ‖ type ‖ "<timestamp seconds>.0" ‖ canonical(payload)))
```

`canonical(payload)` is the canonical JSON (specs/00 §3) of the **wire** `payload` field. For encrypted
messages that field is `{"encrypted_data": …}`. Both sides recompute it from the parsed envelope. Every
envelope MUST be verified, in both directions.

Non-ASCII text: specs/00 §3 says canonical JSON keeps non-ASCII characters raw. Some SMCP
implementations escape them as `\uXXXX`, and those produce a different signature over a payload that
contains non-ASCII text. Encrypted payloads (`{"encrypted_data": "<ASCII token>"}`) are unaffected, so
this matters only for the unencrypted handshake. `client_id` and `node_id` SHOULD therefore be ASCII.

An implementation MUST sign over the raw form. When it verifies, it MAY also accept a signature over
the escaped form, so that peers built on such SMCP implementations keep working. It MUST NOT accept
any other variation.

## 5. Replay protection

- The gateway refuses an envelope whose `timestamp` is more than 60 seconds from its own clock.
- The gateway accepts each `id` once within that window.

## 6. Session and tools

- `auth` (encrypted): `{"api_key": "…"}` or `{"token": "<identity token>"}`. The reply carries an
  opaque session token, which the agent echoes on `capability_discovery` and `tool_invoke`.
- `tool_invoke` MAY carry an `attestation` field (specs/04 §2). The gateway then applies the same
  tool-call governance as on MCP.

## 7. Vector

`vectors/smcp-v3.json` (profile version 1; version 2: §9): `secret_key = "interop-secret-value-32-bytes-xx"`, `kdf_salt = "interop-salt"`.
It gives the derived keys and the signature of `id="fixedid" type="auth" timestamp=1700000000
payload={"x":1}` (`661c3041…`).

## 8. Federation and delegation chains

A gateway MAY also accept **federated forwards** from other SMCP nodes, as the reference gateway does from its
version 1.23. Forwarding proofs and **delegation chains** (one signed, hash-chained link per hop, each of
which can only narrow permissions, tools, hop budget and lifetime) are specified in section 6 of the agent-to-agent specification (`docs/SMCP_A2A_SPEC.md`) of the
SMCP specification, not here. The contract is SMCP's `tests/federation_conformance_vectors.json`,
which the reference gateway's own tests reproduce. A setting of its own, `require_delegation_chain`, refuses
forwards that carry no chain.

Note that federation proofs and delegation links are signed over canonical JSON **with non-ASCII
escaped as `\uXXXX`**, as Python's `json.dumps` does by default. This is the opposite of the rule in
specs/00 §3, which covers everything else in these specifications.

The rest of SMCP's federation is SMCP's as well: the federation secret, kept apart from any other
secret, and the per-node proof keys (section 5 of the agent-to-agent specification), and signed
results with polling and acknowledgement (its section 9). A gateway that implements them (the reference
gateway does) signs these with federation keys, never with its instance key, and writes no decision record
for a federated forward or result. They are therefore not gateway evidence in the sense of these
specifications: a verifier checks them against SMCP's specification and vectors.

## 9. Profile version 2 (SMCP 4.0)

SMCP 4.0 is specified in section 10 of the SMCP wire protocol (`docs/SMCP_PROTOCOL.md`), which is
authoritative; `vectors/smcp-v4.json` (the same file as SMCP's `tests/smcp_v4_vectors.json`) is the
contract. In summary:

- **Keys.** Each party may have an Ed25519 identity key; a gateway MUST use its **instance key**
  (specs/01 §1), so an agent that pins the instance key for receipts pins it for SMCP as well. Each
  session makes an X25519 key pair on each side, used for that handshake only.
- **Handshake.** The agent sends an unencrypted hello: `protocol_version` `"4.0"`, the offered
  versions, `client_id`, a 16-byte nonce and its X25519 key. The gateway answers with its node id,
  its identity key, its X25519 key, a nonce, the agent's nonce, and its signature over
  `"smcp-4 server" LF transcript`, where the transcript lists, one per line, the label `smcp-4`, the
  client id, the client nonce, the client X25519 key, the offered versions joined by `,`, the node
  id, the server nonce, the server X25519 key and the server key. The agent MUST check the nonce,
  that the key is the one it pinned, and the signature, before it sends anything else.
- **Session keys.** `HKDF-SHA256(X25519 shared secret, salt = SHA-256(transcript), info = "smcp-4
  c2s" | "smcp-4 s2c")`, one key per direction; the session id is the first 32 hex characters of
  the salt.
- **Messages.** Every later message is AES-256-GCM with its direction's key; the associated data is
  `"smcp-4 " direction LF session_id LF id LF type LF timestamp LF seq`. A receiver refuses a
  message out of sequence, older or newer than 300 seconds, or that does not open; the gateway then
  answers with an unencrypted error and closes the connection.
- **The agent's key.** An agent with a key adds `client_key` and `client_sig` (its signature over
  `"smcp-4 client" LF transcript`) to its first message. A gateway MAY register keys per agent: such
  an agent is refused without its key, and an agent proving a registered key may sign in with it
  alone. A tool server MAY likewise register the gateway's instance key. Whoever registers keys for
  the other side's **clients** (agents, gateways) MUST accept several for one party, so that a key
  can be rotated without an outage (specs/01 §7). A key **pinned for a server** (`server_key`,
  specs/10 §5) is one key: replacing it is a governance change the control plane makes, and an
  agent follows the server's signed rotations instead (below).
- **Where an agent finds rotations.** An agent that pinned a server's instance key and meets a new
  one reads the server's key document (specs/01 §7) from an address it was configured with, or else
  `GET /v1/instance-keys` on the same host over HTTPS, and accepts the new key only along
  `key_rotated` records signed by a key it pinned. A key document's own `next` or `current` field is
  never a trust root.
- **Downgrade.** An agent that pinned the gateway's key, or that has spoken 4.0 with it before, MUST
  NOT speak version 3 with it. A gateway MAY refuse version 3 (`min_protocol = "4.0"`).
- **Attestations** ride in `tool_invoke` exactly as in §6.

What version 2 gives: no secret shared by all participants (holding one party's key lets you act as
that party only); keys per session from an exchange of keys made for it, so a long-term key that
leaks later does not open sessions recorded before; a message cannot be altered, replayed,
reordered, dropped without notice, reflected or moved to another session; nothing outside the
authenticated data (no unsigned flag, no separately signed fields).
