# 06 — Encrypted channel

An optional application-layer envelope for inference traffic between an agent and a gateway. It
encrypts each request body with per-session AES-256-GCM keys, from a secret the agent sends to a
key the gateway makes for one handshake (RSA in versions 1 and 2, HPKE with X25519 in version 3).
When the gateway has an instance key (specs/01 §1), it signs that key, so an agent that pinned the
instance key detects a man in the middle.

The channel adds to TLS; it does not replace it. It MUST run inside TLS.

**Status: profile.** It gives two things inside a TLS connection: the gateway proves possession of
its instance key, and request and response bodies stay opaque to anything that terminates TLS in
front of the gateway. There are three versions, chosen per session in the handshake:

- **Version 1** (§1 to §4), as first implemented. Its limitations: the pre-shared secret is sent
  before the gateway is authenticated; one key serves both directions and messages carry no
  associated data, so a message is not bound to its direction, its session or its position; the
  gateway's signature covers only its RSA key.
- **Version 2** (§5) removes those: the secret is proven instead of sent, the signature covers the
  session, each direction has its own key, and every message is bound to its session, its
  direction, the request it belongs to and its position.
- **Version 3** (§6) keeps all of version 2 and removes its two remaining limitations: the secret
  is sent with HPKE (RFC 9180) instead of RSA, and the bearer token and the attestation travel
  inside the sealed request instead of in headers.

Agents SHOULD offer versions 3 and 2. A gateway SHOULD be able to refuse version 1, and MAY be
configured to accept version 3 only.

Two limitations of versions 1 and 2 that version 3 removes:

- The bearer token and the attestation travel in headers, outside the encrypted body.
- Key transport uses an RSA key made for the handshake; a standard construction (HPKE) is easier
  to review and implement correctly, and an X25519 key costs nothing to make per handshake.

What no version gives: forward secrecy within a session (the session keys last as long as the
session), and protection against the gateway itself, which sees the plaintext by design.

## 1. Handshake

```
POST /secure/handshake          {"secret": "<pre-shared value>"}   or {} when none is configured
200  {"session_id": "…", "public_key": "<PEM>", "server_sig": "<hex>", "server_pubkey": "<hex>"}
```

- `public_key` is an RSA-2048 public key in PEM SubjectPublicKeyInfo form (`-----BEGIN PUBLIC KEY-----`).
- `server_sig` and `server_pubkey` are present when the gateway has an instance key. `server_sig` is an
  ed25519 signature, made with the instance key, over the UTF-8 bytes of the `public_key` PEM string
  exactly as sent.
- A wrong or missing pre-shared secret gets **401**.

An agent that pinned the instance key MUST check that `server_pubkey` equals the pinned key and that
`server_sig` verifies, and MUST abort if either check fails.

```
POST /secure/handshake/finish   {"session_id": "…", "cipher": "<base64>"}
200  {"status": "ok"}
```

- The agent generates 32 random bytes as the AES-256 key, wraps them with RSA-OAEP (SHA-256 for both
  the OAEP hash and MGF1, empty label), and sends the result base64-encoded (standard alphabet).
- The gateway accepts 32 bytes or more and uses the first 32.

## 2. Requests

```
POST /v1/messages   (or /v1/chat/completions, /v1/responses, /v1/embeddings)
X-Malgra-Session: <session_id>
Content-Type: application/octet-stream
Authorization: Bearer <agent token>      (specs/07, when the gateway requires one)
X-Malgra-Attestation: <token>            (specs/04, optional; binds the decrypted body)

body = nonce(12 random bytes) ‖ AES-256-GCM(key, nonce, plaintext JSON)   — no associated data
```

## 3. Responses

The `X-Malgra-Encrypted` response header says how the body is framed:

- `unary`: the whole body is `nonce(12) ‖ ciphertext`.
- `stream`: a sequence of frames, each `length (4 bytes, big-endian u32) ‖ nonce(12) ‖ ciphertext`,
  where `length` covers the nonce and the ciphertext. Each frame decrypts to one chunk of the
  original `text/event-stream` body.

## 4. Sessions

A session expires after a period of inactivity (one hour by default), and each use extends it. On
**401** `unknown or expired secure session`, the agent runs the handshake again and retries. The AES
key MUST be held only in memory.

## 5. Version 2 (`oaa-channel-2`)

Every string that version 2 signs, derives or binds starts with the label `oaa-channel-2`. `LF` is
one line feed.

### 5.1 Handshake

```
POST /secure/handshake   {"versions": [2], "client_nonce": "<32 to 64 hex>", "ts": <seconds>,
                          "proof": "<hex>"}                     proof only when a secret is shared
200  {"session_id": "…", "public_key": "<PEM>", "version": 2, "server_sig": "<hex>", "server_pubkey": "<hex>"}
```

- **The secret is proven, not sent.** `proof` is HMAC-SHA256, keyed with the pre-shared secret,
  over `oaa-channel-2 handshake LF client_nonce LF ts`, in lowercase hex. When a secret is shared,
  the gateway MUST refuse a `ts` more than 300 seconds from its own clock and a `client_nonce` it
  has seen within that window, with **401**. Without a shared secret there is no proof to replay:
  `ts` and `client_nonce` are then only part of the transcript (§5.2), and a session's freshness
  comes from the key the gateway makes for that one handshake.
- **The gateway signs the session.** `server_sig` is the instance key's ed25519 signature over
  `oaa-channel-2 LF session_id LF public_key`. A signature over the RSA key alone (version 1) is
  not valid here, so a handshake answer cannot be replayed into another session.
- A gateway that answers without `"version": 2` chose version 1. An agent that requires version 2,
  or that has spoken version 2 with this gateway before, MUST treat that as a downgrade and abort;
  it MUST NOT then send the secret in the version 1 form.
- A gateway MAY refuse version 1 (an offer without `versions`) with **426**.
- The ephemeral RSA key MUST serve one handshake only. A gateway SHOULD drop a handshake that is
  not finished within two minutes.

```
POST /secure/handshake/finish   {"session_id": "…", "cipher": "<base64>"}
200  {"status": "ok", "confirm": "<hex>"}
```

`cipher` is as in §1: 32 random bytes, RSA-OAEP wrapped. Those bytes are not the key. Both sides
compute

```
transcript = oaa-channel-2 LF session_id LF client_nonce LF public_key LF server_pubkey
salt       = SHA-256(transcript)
k_c2s      = HKDF-SHA256(ikm = the 32 bytes, salt, info = "oaa-channel-2 c2s", 32 bytes)
k_s2c      = HKDF-SHA256(ikm = the 32 bytes, salt, info = "oaa-channel-2 s2c", 32 bytes)
confirm    = hex(HMAC-SHA256(k_s2c, "oaa-channel-2 confirm"))
```

with `public_key` and `server_pubkey` exactly as sent (`server_pubkey` empty when the gateway has no
instance key) and `client_nonce` in lowercase. The agent MUST check `confirm` before it sends
anything over the session: it shows that the gateway holds the RSA key its instance key signed.

### 5.2 Messages

AES-256-GCM as in §2 and §3, with the same framing, and with **associated data**:

| Message | Key | Associated data |
|---|---|---|
| request | `k_c2s` | `oaa-channel-2 LF session_id LF c2s` |
| response frame | `k_s2c` | `oaa-channel-2 LF session_id LF s2c LF` ‖ request nonce (12 bytes) ‖ index (4 bytes, big-endian) ‖ last (1 byte) |

- The **request nonce** is the nonce of the request this response answers (twelve zero bytes for a
  request without a body). A response therefore opens only as the answer to that request.
- **index** counts the frames of one response from 0. A `unary` response is one frame, index 0.
- **last** is 1 on the final frame of a response and 0 otherwise. A `stream` response ends with
  one additional frame of empty plaintext with last = 1. A receiver MUST treat a stream that ends
  without it as cut short, and MUST refuse a frame that does not open at its index.
- The gateway MUST refuse a request nonce it has seen in the session. A nonce counts as seen only
  once its message opened with the session key, so whoever knows a session id but not its key
  cannot use up the session's nonces.

A version 2 response carries `X-Malgra-Channel: 2`.

### 5.3 What version 2 adds

A message cannot be reflected back to its sender (the directions have different keys and labels),
moved to another session or attached to another request, reordered within a response, or a stream
shortened, without an open failing. The pre-shared secret never travels.

## 6. Version 3 (`oaa-channel-3`)

Version 3 is version 2 (§5) with the label `oaa-channel-3` in every string it signs, derives or
binds, and with these differences.

### 6.1 Handshake

```
POST /secure/handshake   {"versions": [3, 2], "client_nonce": "…", "ts": <seconds>, "proof": "<hex>"}
200  {"session_id": "…", "kem_public_key": "<64 hex>", "version": 3, "server_sig": "<hex>", "server_pubkey": "<hex>"}
```

- `proof` is computed as in §5.1 with the label of the **highest version offered**:
  `oaa-channel-3 handshake LF client_nonce LF ts` when the offer contains 3. A gateway that knows
  only version 2 then refuses the proof with 401; an agent that has not seen version 3 from this
  gateway MAY offer again with `"versions": [2]` and a version 2 proof. An agent that requires
  version 3, or that has spoken version 3 with this gateway before, MUST treat any lower version
  as a downgrade and abort.
- Instead of an RSA key, the gateway makes an X25519 key pair for this handshake and returns the
  public key, 32 bytes in lowercase hex, as `kem_public_key`. `server_sig` is the instance key's
  signature over `oaa-channel-3 LF session_id LF kem_public_key`. The answer has no `public_key`.
- The X25519 key MUST serve one handshake only and be dropped when it finishes or expires; a second
  `finish` for the session MUST fail.

```
POST /secure/handshake/finish   {"session_id": "…", "cipher": "<base64>"}
200  {"status": "ok", "confirm": "<hex>"}
```

`cipher` is `enc ‖ ct` (the 32-byte encapsulated key followed by the ciphertext) of HPKE, RFC 9180,
**base mode, single shot**, with the suite DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM
(KEM `0x0020`, KDF `0x0001`, AEAD `0x0002`), sealed to `kem_public_key`, with

```
info       = transcript = oaa-channel-3 LF session_id LF client_nonce LF kem_public_key LF server_pubkey
aad        = empty
plaintext  = 32 random bytes
```

The keys and the confirmation are those of §5.1 with this transcript and the label
`oaa-channel-3`. Because the transcript is the HPKE `info`, the secret opens only in the handshake
it was sealed for.

### 6.2 Messages

Framing, keys and associated data are those of §5.2 with the label `oaa-channel-3`. The plaintext
of a request is an **envelope**, canonical or not:

```json
{"headers": {"authorization": "Bearer …", "x-malgra-attestation": "<JWT>"}, "body_b64": "<base64 of the request body>"}
```

- `headers` carries the request headers that hold credentials or decide routing: `authorization`,
  `x-api-key`, `x-malgra-attestation`, `x-malgra-route` (names in lowercase). Other names MUST be
  ignored. `x-malgra-route` is the client's routing preference, `local` or `frontier` (the values of
  specs/03 §3). A gateway MAY honour it, MUST NOT let it send a turn that is to be kept private
  (specs/02 §5) to a frontier model, and ignores it under a strict profile.
- On a version 3 session the gateway MUST ignore those headers when they arrive in the clear, and
  use only what the envelope carries. A bearer token that is not sealed is therefore no token.
- The attestation's `prompt_sha256` binds `body_b64` decoded, as it binds the body in specs/04.
- Every response **body** on the session is sealed, refusals included (an authentication failure is
  a sealed 401), so a refusal's text is readable only by the agent. A response carries
  `X-Malgra-Channel: 3`.
- Response **headers** travel in the clear: the receipt (specs/03, signed and meant to be shown),
  `X-Malgra-Route`, `-Profile`, `-Tenant`, `-Sandbox`, `-PII` (kinds and counts, never values),
  `-Guard` (the guard's id and model) and `-Withheld` (a count and rule names; specs/03 §3).
  A TLS-terminating proxy can read them; an agent that must hide which kinds of personal data a
  turn held SHOULD NOT send it through such a proxy.

Errors that arise before a session's keys apply (an unknown session, a body that does not open), and
an envelope that opens but is not an envelope, are answered in the clear, without request content.

### 6.3 What version 3 adds

Nothing between the agent and the gateway, a TLS-terminating proxy included, reads the bearer token
or the attestation, or can replay them on a request of its own. The key transport is a standard,
widely implemented construction, bound to the handshake by its `info`.

## 7. Vectors

- `vectors/channel-v2.json`: a version 2 handshake with fixed values (the proof, what the instance
  key signs, the transcript, both keys, the confirmation) and sealed messages: a request, a unary
  response, and a stream of three frames.
- `vectors/channel-v3.json`: a version 3 handshake: the X25519 key pair (test-only), the signed
  message, the transcript, an HPKE `cipher` that opens to the fixed secret bytes with that key and
  the transcript as `info` (HPKE sealing is randomised, so this value is one valid sealing, kept),
  the keys and confirmation, a sealed request envelope and a unary response.
