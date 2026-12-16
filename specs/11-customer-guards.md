# 11 — Customer guards

A customer can have requests checked, and private requests answered, by **its own model**, so that no
model belonging to the operator reads that text. The customer runs a **guard** service next to its
model, in its own network, and the gateway reaches it through a tunnel. The gateway acts only on what
the guard signs with the customer's own RSA key. [Wolfgang](https://github.com/KellerKev/wolfgang)'s guard service is the reference guard.

The same protocol also serves a guard that the operator runs for the customer, on a model provider or
calling a provider the customer named. Such a guard reads the request as written, before the gateway
masks anything, as every guard must; but its model is not the customer's own, and none of the
guarantees about "no model belonging to the operator" hold for it. Its registration says
`"operated_by": "operator"`, and the governance statement then names it `guard_hosted`, never `guard`
(specs/02 §5). An operator offering such a guard MUST tell the customer, before they choose it, that
its model sees personal data unmasked.

**Tunnel** means here: a connection the customer's side opens outward to the gateway's host, which
ends there in a listener on a loopback address. It MUST be authenticated at both ends and encrypted.
How it is built is outside this specification (specs/09 describes one such link, over [SMCP](https://github.com/KellerKev/smcp) v3; a
deployment may use its own authenticated links instead);
what this specification relies on is only that nothing but the gateway can reach that listener (§7).

## 1. Registration (control plane, specs/10 §3)

```jsonc
"guards": { "42": {
  "id": "acme-guard",
  "url": "http://127.0.0.1:47123",       // a loopback listener of the tunnel on the gateway's host
  "public_key_pem": "…", "alg": "RS256",
  "evaluate": true,                      // judge every request
  "answer_private": true,                // answer private requests on the customer's model
  "on_unreachable": "block",             // or "allow" (masking by patterns only; operator use)
  "timeout_ms": 8000,
  "operated_by": "customer",             // or "operator": a guard the operator runs for the customer
  "link_secret": "…"                     // optional: the secret of the platform link the guard is behind
} }
```

`operated_by` defaults to `customer`; a control plane MUST send `"operator"` for every guard the
operator runs, since the default is the stronger claim, and SHOULD send `"customer"` only for a
guard it can tell is the customer's: one behind a tunnel link the customer's own agent opened (such a
link has a `link_secret`; a guard the operator runs on the gateway's host has none). With `link_secret`, the gateway starts every
connection to that listener with the line `LINK <secret>`, which the link checks before it forwards
anything.

The gateway MUST reach a guard only on a loopback address, never on the open network, and MUST NOT
follow a redirect a guard answers with. A customer's guard is behind a tunnel listener, in the port
range reserved for those. A guard the operator runs listens at an address the operator configures
outside that range, so a tunnel link can never be given its port and the two cannot pass for each
other. The key rules are those of specs/10 §4. A malformed entry
rejects the payload.

## 2. Evaluate

```
POST <url>/v1/guard/evaluate
x-malgra-tenant: <tenant>
{"request": <the request body>}

200 {"attestation": "<RS256 JWT>", "pii": [ {"kind": "EMAIL", "value": "…"} ]}
```

`x-malgra-tenant` lets one hosted guard serve several accounts, each with its own model and
credentials. A guard SHOULD refuse a tenant it has no entry for.

The token's claims follow specs/04 §1, with:

- `sub` = the guard id; the usual `aud` rules; a short lifetime; a single-use `jti` from the same
  namespace as request attestations;
- `prompt_sha256` = `canonical_sha256(request)`, which the gateway checks against its own hash;
- one check named **`customer.guard`** carrying `verdict` and `labels`: `privacy`, `security`,
  `private`, `injection`, `pii_kinds` (array) and `pii_count`;
- optionally `model`, which is recorded and never used for routing.

The gateway takes the verdict and labels **only from the signed check**. The `pii` array in the
envelope MUST agree with the signed `pii_kinds` and `pii_count`: each kind must appear in `pii_kinds`,
and the count must equal `pii_count`. Values found there are masked together with the gateway's own
pattern matches, so they can add masking but never remove any.

- `verdict: block`, or `injection: true`, refuses the request: the record is `guard_block` with
  decision `guard_block`, and the receipt's `rule` is `guard_block` (specs/03 §5).
- A private verdict merges into routing like the triage labels of specs/04 §3.
- An operator judge model MUST NOT run for a tenant that has a guard.

A gateway MAY reuse a verified verdict for an identical body from the same tenant and guard key for a
short time (60 seconds), and MUST still record each request.

## 3. Private answers

With `answer_private`, a request judged private is sent to the guard's `/v1/chat/completions` or
`/v1/messages` (text turns only: a guard that cannot translate a turn's tools, tool results or images
MUST refuse it rather than drop them), with `x-malgra-tenant`. The response MUST carry an **`X-Guard-Attestation`** token whose
`prompt_sha256` binds the body that was sent and whose `output_sha256` binds the response received
(`canonical_sha256` of the response JSON).

- An answer that does not verify is refused (`guard_private_answer_unverified`) and MUST NOT be sent to
  any other model.
- A gateway asks the guard without streaming, since the signature covers the whole answer. When the
  caller asked for a stream, the gateway verifies the answer first and then sends it in the events of
  the caller's API (chat completions chunks, Anthropic Messages events, Responses API events).
  Nothing is sent before the answer verifies. Agents stream, so a gateway that refused streamed private
  turns would refuse nearly all of them.
- A turn in another dialect (Anthropic Messages, the Responses API) MAY be sent to
  `/v1/chat/completions` converted to the chat shape, with its tools, tool calls and tool results, and
  the answer converted back. A gateway MUST NOT send a private turn to another model because its
  dialect has no private-answer path.

A caller MAY ask for a turn to be answered by its account's own model whatever the turn's privacy, by
sending the request header `X-Malgra-Own-Model` (its value is not read: present means asked, so a
misspelt value cannot send the turn elsewhere). The gateway's policy and guard checks run as on any
turn; the turn is then answered as a private answer above, by the tenant's guard (route `guard`, or
`guard_hosted` for a guard the operator runs). When the tenant has no guard that answers, or the turn
cannot be answered there, the gateway refuses it with `own_model_unavailable` and writes a record of
that action (specs/01 §4). Nothing is sent to another model either way: the header can only narrow
where a turn goes.

## 4. No verdict

Two things can leave the gateway without a verdict, and they are not alike.

- **The guard is not there**: no connection, a timeout, or an HTTP error status. The request is
  refused (`guard_unavailable`, decision `block`), unless the registration says
  `"on_unreachable": "allow"`; then it continues under the gateway's pattern masking alone, and the
  record says so (`guard_unavailable`, decision `allow`).
- **An answer arrived and does not verify**: signed with another key, bound to another request, a
  token used before, an envelope that disagrees with its signed labels, or no `customer.guard`
  check. That is not an outage: something answered in the guard's place, or changed what it said.
  The request MUST be refused (`guard_unverified`) **whatever `on_unreachable` says**, and the
  record is `guard_rejected` with decision `guard_unverified`.

The same holds for private answers (§3): an answer that does not verify is refused and recorded as
`guard_rejected` with decision `guard_private_answer_unverified`. And `on_unreachable` concerns the
check only: a private turn whose guard is not there is refused, `"allow"` or not, and never sent
elsewhere (§3).

## 5. Records and headers

| Record | When |
|---|---|
| `guard_verified` | a verdict verified and allowed the request |
| `guard_block` | a verified verdict refused it; decision `guard_block` |
| `guard_unavailable` | the guard was not there (§4); decision `block` or `allow` |
| `guard_rejected` | an answer did not verify (§4): decision `guard_unverified` for a verdict, `guard_private_answer_unverified` for a private answer |
| `private_answer_verified` | a private answer verified (§3) |

They carry the guard id, the verdict, `private`, and the PII kinds and counts, never a value. The
response carries `X-Malgra-Guard` (specs/03 §3).

## 6. Client flags

A verified guard verdict that allows a request also clears a client's prompt-injection flag on it
(specs/04 §8, `client_flag_cleared`). The guard is not told about the flag: it judges the request
on its own, so the two checks stay independent.

## 7. What each side can rely on

- **The gateway authenticates the guard** by its signature on every verdict and every private answer.
- **The guard authenticates the gateway** by the gateway's signature on every request. A gateway
  that has an instance key MUST sign each request to a guard, with these headers:

  | Header | Value |
  |---|---|
  | `x-malgra-request-ts` | the time, unix seconds |
  | `x-malgra-request-nonce` | a fresh random value, hex |
  | `x-malgra-request-key` | the instance public key, hex |
  | `x-malgra-request-sig` | ed25519, with the instance key, over `oaa-guard-request-v1 LF path LF tenant LF ts LF nonce LF sha256-hex(body bytes)` |

  `tenant` is the `x-malgra-tenant` value and `body bytes` are the exact bytes sent. A guard that
  pins the gateway's instance key (several during a rotation, specs/01 §7) MUST refuse a request
  that is unsigned, signed with another key, more than 300 seconds from its own clock, or carries a
  nonce it has seen within that window, with **401**. It keeps each nonce until its signature could no
  longer be accepted: the signed `ts` plus 300 seconds. A guard that keeps its nonce record in memory
MUST also refuse a request signed before it started. It can then trust `x-malgra-tenant`. A health
check MAY be answered unsigned; it carries no verdict and no answer. When it is signed (so the
operator's link test can prove the guard holds its key), its token is typed
`oaa-guard-health+jwt`, binds the probe it answers (`prompt_sha256`) and carries no `checks` and no
`model`: a gateway MUST NOT accept such a token, or any token without the guard's check, as a
verdict.
- A guard that does not pin the gateway's key signs for whoever reaches it. Its listener MUST then
  be reachable by the gateway alone: bound to loopback, behind the tunnel, and where the tunnel's
  far end is shared with other software, behind a bearer token of its own. A guard listening beyond
  loopback MUST pin the gateway's key: a bearer token only proves that its holder once saw it.
- A verdict is bound to one request and single-use, so a verdict obtained by someone else is of no
  use for another request.

## 8. Vector

`vectors/customer-guard.json`: the gateway's signed request to a guard (§7), the guard's signed
verdict (§2), and four verdicts a gateway must refuse: a PII kind the labels do not name, a count
the labels do not state, values without a signed count, and a token bound to another request.
