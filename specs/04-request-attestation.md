# 04 — Request attestation (`OAA-Attestation`)

A receipt (specs/03) proves what the gateway did. A **request attestation** proves what the **agent**
did before sending: which checks ran on its side, where each part of the context came from, and
whether it ran in a sandbox. The attestation is bound to one exact request body and can be used only
once, so someone who has stolen an API key cannot skip the agent's checks and still present a valid
attestation.

[Wolfgang](https://github.com/KellerKev/wolfgang) signs attestations natively. An agent that cannot be changed can get them from a local
signing proxy that sits in front of it.

## 1. Token

A JWS compact token, signed with RS256 using the agent's own key pair. HS256 with a shared secret is
allowed only between parties that already share one: a third party cannot use it to tell the agent
and the gateway apart.

The JWS header's `typ` SHOULD be `oaa-att+jwt`. A verifier MUST accept `oaa-att+jwt`, `JWT` and an
absent `typ`, and MUST refuse any other value: a token made for another purpose is not an
attestation. In the other direction, a gateway MUST NOT accept an attestation as an agent token
(specs/07). The vector's token predates the type and carries `JWT`.

### Claims

```jsonc
{
  "sub": "<agent id>",
  "iat": 1767225600,
  "exp": 1767225720,
  "jti": "<unique id>",                        // REQUIRED, single use
  "aud": "<gateway audience>",                 // REQUIRED when the gateway sets an audience
  "prompt_sha256": "<canonical_sha256(request body)>",
  "checks": [ { "name": "content-guard", "version": "1", "verdict": "allow", "score": 0.0,
                "labels": { … } } ],
  "spans":  [ { "origin": "tool_result", "trust": "untrusted", "sha256": "<hex>" } ],
  "mcp":    [ { "server": "…", "tool": "…", "args_sha256": "<hex>", "verdict": "allow" } ],
  "env":    { "sandbox": { … } }               // specs/05; {} when not sandboxed
}
```

- `prompt_sha256` is `canonical_sha256` (specs/00 §3) of the request body **as parsed JSON**. The
  gateway recomputes it from the body it received, so whitespace changes in transit do not matter but
  any change to the content does.
- A token SHOULD live no longer than 120 seconds (`exp - iat`).

### `checks[]`

| Field | Meaning |
|---|---|
| `name`, `version` | Which check ran. The registry is open: a check is named by whoever implements it. |
| `verdict` | `allow`, `flag` or `block`. A gateway MUST refuse a request that carries an attested `block`. |
| `score` | Risk from 0.0 to 1.0. A gateway MAY refuse above a threshold it sets. |
| `labels` | Optional structured classifier output (§3). Any shape is accepted. |

### `spans[]`

Each item describes one piece of the context:

- `origin`: `user`, `assistant`, `system`, `tool_result`, `rag` or `memory`;
- `trust`: `trusted` (the human's own turns and the assistant's earlier output) or `untrusted` (data
  the agent pulled in);
- `sha256`: the SHA-256 of the exact UTF-8 content string, not a byte offset. The span therefore
  keeps its identity when messages are reordered, and the gateway matches it before any PII masking.

A gateway that enforces spans MAY refuse an imperative injection (for example "ignore previous
instructions") found **inside an untrusted span**, while allowing the same text in a trusted one
(`untrusted_span_injection`). This protects an honest agent whose context was poisoned. It cannot
protect against an agent that labels its own spans falsely.

A span applies to a content string with exactly that SHA-256: a message's content when it is a
string, and, in a message whose content is a list of blocks, the text of a `text` block or of a
`tool_result` block (its content when that is a string, or each of its text parts). Agents that
send tool output as blocks can so describe it too. Content that no span describes is treated as
trusted: the span rule does not look at it, and the gateway's ordinary policy rules still do. An
agent that wants untrusted data treated as data MUST therefore send it as a string of its own (a
message or a block) and describe it with a span.

### `mcp[]`

One item for each tool call the attestation covers:

- `tool` (REQUIRED): the tool name as the gateway exposes it;
- `args_sha256` (REQUIRED): `canonical_sha256(arguments object)`; a call without arguments has the
  empty object `{}`;
- `server` (OPTIONAL): the server the agent meant, for its own records; the gateway's tool name
  already says which server serves it;
- `verdict` (OPTIONAL): the agent's own check on the call; `block` MUST be honoured. An absent
  `verdict` is no verdict: a signing proxy that judges nothing sends none.

A tool call's attestation has no `prompt_sha256`: there is no prompt. Its `mcp[]` binds it, and a
sandbox proof covers `mcp[]` (specs/05 §3).

## 2. Carriers

| Transport | Kind | Where the token goes |
|---|---|---|
| HTTP `/v1/messages`, `/v1/chat/completions`, `/v1/responses`, `/v1/embeddings` | inference | header `OAA-Attestation` |
| Encrypted channel (specs/06) | inference | the same header, outside the sealed body; the hash binds the **decrypted** body |
| Tunnel (specs/09) | inference | `attestation` field of the sealed `inference_request` frame |
| MCP `POST /mcp`, `tools/call` | tool call | `params._attestation`, in every MCP protocol version the gateway serves |
| [SMCP](https://github.com/KellerKev/smcp) `tool_invoke` (specs/08) | tool call | `attestation` field of the encrypted inner payload |

Only a JSON body can be attested. A request on another carrier, such as a multipart audio upload
(`/v1/audio/transcriptions`), carries no attestation: a gateway MUST refuse it from a caller that
must attest (a profile's or the control plane's `require_attestation`, specs/10 §3) or that has a
privacy floor (`min_privacy`), and record the refusal with reason `attestation_required`. For any
other caller it records the request like every other model request, noting that nothing in it was
scanned (`pii=not_scanned`, and `pii: not_scanned` in its receipt, specs/03 §1).

## 3. Triage labels

A check MAY carry classification labels. A gateway acts on three of them, and **only after the whole
attestation has verified** (§4); under warn mode a privacy label is the one exception (§4):

| Label | Effect |
|---|---|
| `private: true`, or `privacy` at or above the gateway's threshold (`public` < `internal` < `confidential` < `restricted`) | The request MUST NOT reach a frontier model: it runs on a model the operator runs locally (route `local`) or on the customer's guard model (route `guard`, or `guard_hosted` when the operator runs that guard, specs/11 §3). If none is available, the gateway either refuses the request (`attested_private_no_local`) or sends it under its PII masking, as the gateway's policy says. A label can only make routing more private, never less. A gateway states which of the two it does, signed, before the agent sends anything (specs/02 §5). |
| `complexity: low \| high` | MAY replace the gateway's own routing step (`low` to local, `high` to frontier). It MUST come after the gateway's own PII check, so a label can never push sensitive data to a frontier model. |

Labels merge monotonically across checks: if any check marks the content private, it is private, and
the highest complexity wins. Labels that the gateway records MUST be reduced to short scalar values
(`[A-Za-z0-9_.:-]`, up to 32 characters), so that the ledger cannot become a side channel for content.

Wolfgang's turn triage signs its labels under the check name `wolfgang.triage`.

## 4. Verifying

A gateway (or a verifier who holds the body):

1. Verifies the signature with the key registered for the agent: per caller from the control plane
   (specs/10 §4), or a key pinned by the operator.
2. Checks that `sub` equals the registered agent id, and that `aud` is in the accepted list. That list
   MUST be literal and never taken from the request's `Host` header.
3. Checks `exp` and `iat` with at most 30 seconds of leeway, the token lifetime, and optionally the
   age of `iat`.
4. Checks that `jti` has not been seen before. One `jti` namespace is shared across every key and
   every path.
5. Checks that `prompt_sha256` equals `canonical_sha256(received body)`, or for a tool call that `mcp[]`
   contains an item whose `tool` is the called tool and whose `args_sha256` is
   `canonical_sha256(arguments)`; an attested `block` on such an item refuses the call (step 6). A received body that
   repeats a key inside one object never reaches this step: it was refused before any check read
   it, attested or not, as `request_rejected` with reason `duplicate_keys` (specs/00 §3). That
   includes a report to the client-refusal endpoint (§9): its body is refused before the attestation
   is verified, so the attestation's `jti` is not used up. A gateway MAY, for a
   transition it documents, also accept a hash over the earlier sorted-key serialisation (keys
   sorted, no whitespace, non-ASCII unescaped); it MUST then record which form matched, and SHOULD
   end the transition once its clients sign the canonical form. Clients MUST sign the canonical
   form.
6. Applies `checks[]`: refuses an attested `block`, and refuses a score above the threshold.
7. If `env.sandbox` is present, verifies the voucher and, when it has a sandbox key, the sandbox
   proof (specs/05).

A gateway MUST verify an attestation that is **presented**, even when attestations are optional and
whatever the caller's profile, and MUST refuse a bad one. The one exception is a profile that
declares failures as warnings (**warn mode**: `attestation_fail = "warn"`, or `sandbox.fail = "warn"`
for the sandbox checks; specs/10 §1): it then serves the request as an unattested one, MUST record
the failure (`attestation_rejected`) and MUST NOT treat anything the attestation claimed as
verified, with one exception. When the attestation's claims can be decoded, a privacy label they
carry (`private: true`, or `privacy` at or above the caller's threshold, the statement's `from`)
still makes the turn private (§3, specs/02 §5): a claim of more privacy grants the caller nothing,
since it can only keep the turn on a local or guard model or have it refused. Neither warn mode
applies to a caller the control plane requires to attest (§6).
An attestation adds trust; leaving it out MUST NOT be treated as a failure unless the gateway's
policy requires attestations.

## 5. Records

Each verification or refusal SHOULD produce a decision record (specs/01): `attestation_verified` or
`attestation_rejected`, with the reason code from §6 as `decision`. Client flags (§8) produce
`client_flag_cleared`, `client_flag_allowed` or `client_flag_blocked`; client refusals (§9) produce
`client_refusal` or `client_refusal_rejected`.

## 6. Reason codes

`attestation_missing`, `attestation_unverifiable` (presented, but no key to verify it),
`attestation_invalid` (signature, `sub`, `aud`, expiry, lifetime or a reused `jti`),
`attestation_stale`, `attestation_hash_mismatch`, `attestation_agent_mismatch`,
`attestation_tool_mismatch`, `attestation_guard_block`, `attestation_guard_score`,
`untrusted_span_injection`, `attested_private_no_local`, `client_flag_unverified`,
`refusal_without_block`, `attestation_required` (a carrier that cannot be attested, from a caller
that must attest, §2), and the sandbox codes of specs/05 §5. A body that repeats a key is refused
before attestation with `duplicate_keys` (specs/00 §3, record `request_rejected`).

A warn-mode profile (§4) never softens two things: what the control plane requires of a caller
(`require_attestation` or `require_sandbox` on its entry, specs/10 §3: `attestation_missing`,
the sandbox codes and every other failure stay refusals for that caller) and an attested `block` (§4 step 6), which is refused whatever the
profile says.

## 7. Vector

`vectors/request-attestation.json`: a body with non-ASCII text, an escaped quote and floats; its
canonical form; its `prompt_sha256`; the claims; an RS256 token; and the test-only key pair. Wolfgang
(Python) and the reference gateway (Rust) verify against these exact bytes. Its body, canonical form, hash,
claims and key pair are fixed: `make_vectors.py` writes the file again from the same fixed inputs,
and a change to any of them is a breaking change (specs/00 §7).

`vectors/request-attestation-tool.json`: a tool call's attestation, signed with the same key pair, in
the shape a signing proxy inside a sandbox sends it: one `mcp[]` item, no `prompt_sha256`, no
checks, and the bound voucher of `sandbox-voucher-bound.json` with the sandbox proof over its `jti`
and `mcp[]`. It is refused for other arguments, for another tool, as an inference request's
attestation, and when an item that covers the call says `block`. The reference verifier checks it
with `oaa_verify.py request-attestation <token> --key <pem> --tool <name> --args <file>
[--launcher <id>=<hex>]`.

## 8. Client injection flags

A client MAY score each turn for prompt injection before sending it, with a model of its own. Such a
check says what it judges with `labels.flag = "injection"`; with verdict `flag` it is a **client
flag**. A check with verdict `flag` and no such label is not a client flag: a triage check, for
one, flags a private turn, which is not an attack. A gateway MAY also recognise a check by a name it
documents (the reference gateway: `wolfgang.prompt_guard`, for clients older than the label). Wolfgang signs its
prompt guard under that name, with the label, the model's identity
(`prompt-guard-1/<name>@<weights hash prefix>`) in `version` and its score in `score`; it sends the
score also when it does not flag, so that a gateway can draw its own line with the §4 score
threshold.

A client flag is a reason to look closer, never a decision, and it is read only from an attestation
that verified (§4):

1. If the caller's tenant has a customer guard (specs/11) and that guard ran, verified and allowed
   the request, the flag is cleared (`client_flag_cleared`). The customer's own model decides.
2. Otherwise the gateway's policy decides (`client_flag_action`, specs/10): `block` (the default)
   refuses the request with `client_flag_unverified`, and nothing is forwarded; `allow` forwards it
   and records `client_flag_allowed`.
3. A client verdict that does not flag MUST NOT lower any check the gateway makes itself.

## 9. Client refusals

A client that refuses a request itself MAY report the refusal, so that it lands in the gateway's
decision records. It sends `POST /v1/attest/refusal` with this body and nothing else:

```json
{"wolfgang_refusal": {"text_sha256": "<64 hex>", "chars": 42, "ts": 1700000000, "prev": "<64 hex>"}}
```

`text_sha256` is the SHA-256 of the UTF-8 bytes of the refused text, which is never sent. `chars` is
the length of that text in Unicode code points; it gives a sense of size and is not verifiable.
`ts` is when the client refused. `prev` is the hash of the previous entry in the client's own
refusal log, or 64 zeros for the first: it chains the reports, so that the client's log can be
replayed against what the gateway recorded. The gateway records `prev` and does not check the
chain, which only the holder of that log can do. The request carries an
attestation (§1) whose `prompt_sha256` is `canonical_sha256(body)` and whose `checks[]` contains the
refusing check with verdict `block`. The gateway verifies it as in §4, steps 1 to 5, refuses a body
with any other field (HTTP 400), and records a verified report as `client_refusal` with the check's
name, version and score and the text hash. A report that does not verify, or carries no `block`
check, is rejected (`client_refusal_rejected`).
