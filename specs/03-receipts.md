# 03 — Governance receipts and response headers

Every governed inference response carries an **`OAA-Receipt`**: a compact, signed statement of how
that one request was handled. The client can keep it and anyone can verify it later. The receipt never
contains request or response content.

## 1. Format

```
v1.<base64url(canonical(body))>.<hex ed25519 signature over canonical(body)>
```

The signature is made with the instance key (specs/01 §1) over the same UTF-8 bytes that are
base64url-encoded. After a key rotation (specs/01 §7) that is the key in force when the receipt was
issued; a holder who pinned an earlier key follows the rotation records to it.

### Body

| Field | Type | Meaning |
|---|---|---|
| `ts` | integer | When the response was governed. |
| `instance` | string or null | The instance id; null when none was assigned (specs/02 §1). |
| `ver` | string | Gateway software version. |
| `agent` | string or null | The authenticated agent, if any. |
| `route` | string | `local` (answered on a model the operator controls and never sent to a frontier model), `guard` (answered by the customer's own guard, specs/11 §3, and sent nowhere else), `guard_hosted` (answered by a guard the operator runs for the customer, which read the turn unmasked; specs/02 §5), `frontier`, or `none` on a refusal. |
| `pii` | string | `none`, `not_scanned` (a body nothing could read, such as audio; the same as `pii=not_scanned` in specs/01 §4), or the PII summary of §3, for example `tokenize; redactions=3; kinds=EMAIL,PHONE`. |
| `sandbox` | string | `none`, or `<profile>@<first 12 hex of the profile hash>` from a verified voucher (specs/05). |
| `policy` | string | `allow`, or `block` on a refusal (§5). |
| `rule` | string | Only with `policy: block`: the reason code of the refusal. |
| `request_sha256` | string or null | `canonical_sha256` of the request body the gateway received. It binds the receipt to one request: a receipt cannot be attached to another one. |
| `req` | string or null | The id that this request's decision records carry (specs/01 `req`), so the holder can find them in the ledger. |
| `model` | string or null | The model that answered, as the gateway addressed it; for a private answer (`route` `guard` or `guard_hosted`), the model the guard reported in its signed answer. Absent on a refusal. |
| `config_hash` | string or null | The `config_hash` the gateway ran under when it answered (specs/02 §1): the one named by the last `gateway_started` or `config_changed` record before the receipt's `ledger_seq` (specs/01 §4.1), and so equal to the posture attestation's `config_hash` at that point. It moves whenever governance in force changes, including each time the control plane sends governance that differs (specs/10 §3). |
| `ledger_seq` | integer or null | The `seq` of the ledger head when the response left: the last record written before then, which includes this request's own decision records written until then. A record the gateway writes about the request after the response has gone (an asynchronous warn verdict, for one) is not covered by this receipt; it carries the request's `req` and the token `late=1` in its `detail`. |
| `ledger_hash` | string or null | The `hash` of that head record. Together with `ledger_seq` it pins the history the response was governed under (§4). |
| `profile` | string | Only when a per-caller governance profile applied (specs/10). |
| `tenant` | string | Only when the control plane attached a tenant to the caller. |
| `tenant_seq` | integer | Only with `tenant`, when the gateway keeps tenant chains: the `tseq` of that tenant's last record when the response left (specs/01 §5.3). |
| `tenant_hash` | string | Only with `tenant_seq`: the `hash` of that record. Together they pin the tenant's own chain. |

`profile`, `tenant`, `tenant_seq` and `tenant_hash` are left out entirely, not set to `null`, when
they do not apply.

OAA 1.1 adds `records`, the number of this request's records up to `ledger_seq`
(specs/14 §1). OAA 1.3 adds nothing to the body; with the ledger's tree (specs/16 §5) the head a
receipt pins can be checked against a witnessed checkpoint without the ledger. A 1.0 verifier ignores it, as it ignores any field it does not know (specs/00 §7).

OAA 1.2 adds what the gateway observed while it forwarded the request to a model. With the signer
apart from the gateway (specs/15), these are the signer's own observations, never the front's report.

| Field | Type | Meaning |
|---|---|---|
| `caller_id` | string | How the caller was identified: `attested` (the signer verified a request attestation, specs/04, over the very body it forwarded, with an asymmetric agent key), `token` (the signer verified the caller's agent token, specs/07, with the issuer's public key), or `asserted` (the gateway's word: an API key mapped to an identity, a shared-secret token or attestation the signer has no key to check, or nothing). |
| `caller_key` | string | Only with `caller_id` `attested` or `token`: where the key the signer checked with came from, `pinned` (the signer's own configuration) or `resolver` (the control plane supplied it at run time, specs/10 §3). |
| `policy_hash` | string | `canonical_sha256` of the policy document the request was governed by (specs/10 §1, the `policy` object as the gateway applied it). OAA 1.5 fixes the document: every field of the specs/10 §1 `policy` object, with the value applied and the defaults of §1 filled in, and no other field (no operator setting such as the model a rule judge runs on, and not the profile's `pii`). A tenant that holds its policy document checks its own receipts against it: a swapped or weakened policy shows. A profile without a `policy` object has no policy: `policy_hash` is left out. A policy with `enabled` false is still hashed, with `enabled` false, so a receipt shows the policy was off. |
| `detectors` | array | The personal-data detectors that ran on the request, one object each, with `name` and, by kind of detector: `version` (built-in detectors: the implementation and its version), `kinds`, `count`, `model`, and `hash` (`canonical_sha256` of its patterns or of its configuration and prompt). A detector named `front` counts values the gateway's own checks found and handed in for masking. Absent when nothing was masked. |
| `sent_sha256` | string | Hex SHA-256 of the request body bytes sent to the model provider, after masking. The provider's own log of the request, or a recording of it, can be checked against it. |

They are present only on a receipt for a request that was forwarded (`route` `local` or `frontier`),
and left out, not set to `null`, otherwise. A verifier that does not know them ignores them.

OAA 1.4 lets a refusal name the policy it was decided under. A refusal is the decision a
customer or an auditor most often asks about, and until 1.3 its receipt named the reason (`rule`) and
the configuration (`config_hash`), but not the policy document, nor who it refused. A receipt for a
refusal (`route` `none`) carries four of the fields above:

| Field | On a refusal |
|---|---|
| `policy_hash` | `canonical_sha256` of the policy document that governed the caller when the request was refused, whichever check refused it. Left out when no policy had been resolved for the caller: `caller_unknown`, `resolver_stale`, and a request refused before the caller was identified. |
| `detectors` | Only when a personal-data rule set to block refused the request (`pii_block`): the detectors that ran, as on a forwarded request, so the receipt says what looked for the blocked kind. |
| `caller_id`, `caller_key` | Only when the signer itself identified the caller before it refused, with the meaning they have on a forwarded request: `asserted` for a caller the signer could not verify, which is why `attestation_required` refuses (specs/15 §5). Left out where `policy_hash` is, and for a refusal the front made apart from the signer (specs/15 §4). |

A refusal never carries `sent_sha256`: nothing was sent. A gateway of version 1.3 or earlier leaves
these fields out of a refusal; its refusals verify as before, and a holder who asks for one to be
checked against a policy document is told that the receipt names none.

## 2. Verifying

1. Split on `.` into exactly three parts. The first MUST be `v1`.
2. Decode the body from base64url. The signature MUST verify over those exact bytes with the pinned
   instance key.
3. Parse the body as JSON. The body MUST be canonical: re-serialising it MUST give the same bytes.
   It MUST contain `route` and `policy`; a signed value without them is not a receipt (the instance
   key also signs posture attestations and decision records, and none of those has both fields).
4. When the verifier holds the request, `request_sha256` MUST equal `canonical_sha256` of it.
5. To tie the receipt to the record: the posture attestation that has the same `config_hash`, and a
   full ledger verification up to at least `ledger_seq`, place the response within the verified
   history. With `ledger_hash`, §4 makes that check exact.
6. OAA 1.2 fields, where present: `caller_id` MUST be `attested`, `token` or `asserted`;
   `caller_key` MUST be present exactly when `caller_id` is `attested` or `token`, and then be
   `pinned` or `resolver`; `policy_hash` and `sent_sha256` MUST be 64 lowercase hex characters; `detectors` MUST be
   an array of objects that each carry a string `name`. When the verifier holds the policy document,
   `policy_hash` MUST equal its `canonical_sha256`; when it holds the bytes sent to the provider,
   `sent_sha256` MUST equal their SHA-256. OAA 1.5: when it holds a verified governance statement
   for the caller that names `policy.hash` (specs/02 §5), `policy_hash` is checked against it as
   that section says.
7. OAA 1.4: the checks of step 6 apply to a refusal's `policy_hash`, `detectors`,
   `caller_id` and `caller_key` as they do to an answer's. A receipt with `route` `none` MUST NOT carry `sent_sha256`: a receipt that
   says the request was refused and names bytes sent to a provider contradicts itself.

## 3. Response headers

A governed response also carries plain, unsigned headers for the client. The receipt signs the same
facts.

| Header | Value |
|---|---|
| `OAA-Route` | `local`, `guard`, `guard_hosted` or `frontier` |
| `OAA-PII` | `<action>; redactions=<n>; kinds=<K1>,<K2>`. When kinds were handled differently, `<action>` is `mixed` and `; actions=<K>=<a>,…` follows. `not_scanned` when nothing could read the body (§1). Absent when the body was scanned and nothing was found. |
| `OAA-Sandbox` | `<profile>@<hash12>` or `none` |
| `OAA-Profile` | the governance profile, when one applied |
| `OAA-Tenant` | the tenant, when one is attached |
| `OAA-Guard` | when the customer's own guard took part (specs/11): `checked; guard=<id>; private=<0\|1>`, or `private-answer; guard=<id>; model=<m>` |
| `OAA-Withheld` | when parts of the request were withheld as instructions found in untrusted content (specs/10 §7): `parts=<n>; rules=<rule>,…` |
| `OAA-Blocked` | on a refusal answered in the request's own dialect (specs/10 §7): the reason code the receipt's `rule` names. A refusal carries no `OAA-Route` |
| `OAA-Receipt` | §1 |
| `OAA-Receipt-COSE` | OAA 1.3, only when the client asked for it with `OAA-Accept-Receipt: cose`: the same receipt in a COSE envelope (specs/17 §4) |

Until version 1.2 these headers began with `X-Malgra-` (`X-Malgra-Receipt`); a gateway sends both
names while its clients move, and a client reads either (specs/00 §2.1).

A client MAY send two request headers that change how it is answered, never what is checked:

| Header | Effect |
|---|---|
| `OAA-Refusal: error` | a refusal answered as an answer comes as HTTP 403 `{"error": {"type": "policy_blocked", "code": <rule>, "message": …}}` instead, with the same headers and receipt (specs/10 §7) |
| `OAA-Own-Model` | the turn is answered by the account's own model only, or refused with `own_model_unavailable` (specs/11 §3). Its value is not read: present means asked |

These headers are unsigned. A client MUST NOT let one excuse what the receipt says (an
`OAA-Guard` header does not make a `frontier` receipt private); it MAY use them to show more
detail once the receipt agrees.

## 4. Auditing a ledger against receipts

A receipt that carries `ledger_hash` commits the gateway to its history up to that point: every
decision record with a `seq` up to `ledger_seq`, this request's own among them, is fixed by that one
hash. A late record of the request (`late=1`, §1) comes after that point and is not. Anyone who
kept receipts can therefore check a ledger they are shown later:

1. Verify the ledger (specs/01 §5).
2. For each receipt, verified as in §2: the ledger MUST contain a record whose `seq` equals the
   receipt's `ledger_seq`, and that record's `hash` MUST equal the receipt's `ledger_hash`.

A mismatch means the ledger shown is not the one the response was governed under: a record at or
before that position was altered, removed or replaced after the receipt was issued. A ledger that
ends before `ledger_seq` has been truncated. In a slice (specs/01 §5.2) the head record may belong to
another tenant; such a receipt is reported as not checkable in that slice, not as a failure.

A receipt that carries `tenant_seq` and `tenant_hash` commits the gateway in the same way to that
tenant's own chain: the tenant's record with that `tseq` MUST have exactly that `hash`, and a slice
of the tenant's records (specs/01 §5.3, tenant mode) MUST reach it. This check needs nothing but the
tenant's own records and receipts.

A gateway SHOULD set `ledger_hash` whenever it sets `ledger_seq`. A client SHOULD keep the receipts it
receives. Receipts without `ledger_hash` are skipped by this audit.

## 5. Refusals

A request the gateway refuses SHOULD get a receipt as well, with `policy: block`, the reason code in
`rule`, and `route` set to `none`. The holder can then show that a request was refused, why, and at
which point of the ledger. The `rule` is the reason the decision record carries: the codes of
specs/04 §6, specs/05 §5, specs/10 §7 and specs/11, `duplicate_keys`, `pii_block` (a PII rule set to
block matched), `caller_unknown` (a credential no governance resolves to), `resolver_stale` (the
gateway's map of callers is older than its staleness limit, specs/10 §3, so no governance can be
trusted for the credential; not `caller_unknown`), `guard_block` (a customer guard's verified
verdict refused it, specs/11 §2), `guard_unverified` (a verdict that does not verify, specs/11 §4),
for a private answer `guard_unavailable` (the guard could not be reached) or
`guard_private_answer_unverified` (it answered, but not verifiably), `own_model_unavailable` (the
caller asked for its account's own model and none could answer, specs/11 §3) and, since 1.2,
`attestation_required` (the policy requires requests the signer verified as attested, specs/15 §5,
and this one was not). An account's own rules refuse as `account.<name>` (specs/10 §7).

Since OAA 1.4 a refusal's receipt names the policy it was decided under (`policy_hash`, §1).
The holder of the policy document checks a refusal against it exactly as it checks an answer (§2
step 6), and so sees that the request was refused under its own policy and not under another. The
hash says which document was in force. Whether that document gives ground for the reason `rule`
names, the holder reads from the document it holds: a pattern rule, for one, is a key of its `rules`
(specs/10 §1). A refusal that names the holder's policy and a reason that policy gives no ground for
is evidence against the gateway.

When a client knows the request it sent, a receipt whose `request_sha256` is missing or differs
from the client's own `canonical_sha256` of that body does not verify for it (§2 step 4); a null
field is not a match. A gateway that issues no receipts for refusals says so in its
documentation; the refusal is in the ledger either way.

## 6. Vectors

`vectors/receipt.json`: one receipt. `vectors/receipt-audit.json`: receipts that pin a ledger head,
audited against the ledger they were issued under, against a ledger rewritten and re-signed after
they were issued, and against one cut short. `vectors/tenant-chain/expected.json`: receipts that
also pin a tenant's head (one of them for a refusal), audited against that tenant's slice.
`vectors/receipt-1.2.json`: a receipt with the OAA 1.2 fields, with the policy document and the sent
bytes it names, and receipts whose 1.2 fields a verifier must reject.
`vectors/receipt-1.4.json`: refusals that name their policy, one of them with the detectors
of a `pii_block`; a refusal before any policy, which names none; and refusals a verifier must reject.
