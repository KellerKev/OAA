# 15 — The signer apart from the gateway

> Added in OAA 1.2. Everything here is optional for a gateway that runs as one process. The
> receipt fields of §4 are defined in specs/03 §1 and apply to every gateway.

A receipt is only as truthful as the code that signs it (specs/02, the posture attestation is the
gateway's own statement). Most of a gateway (authentication, tenants, routing, tool governance) does
not need the instance key. This document lets a gateway keep the key, the model provider keys and the
ledger in a small, separate process, the **signer**, and run the rest, the **front**, without them.
The signer's code is the part an auditor reads, and the build it names (specs/02 §1, `build`) is the
part the auditor rebuilds.

A request reaches a model only through the signer, and a receipt is signed only by the signer. What
the receipt says about how the request was forwarded is what the signer did, not what the front
reports.

## 1. Roles

| | Signer | Front |
|---|---|---|
| Instance key (specs/01 §1) | holds it | holds the public key only |
| Model provider credentials | holds them | none |
| Ledger (specs/01) | writes it | asks the signer to write its records (§3) |
| Witness checkpoints (specs/14, specs/16) | computes the tree from its own ledger, signs the checkpoints and sends them | serves what the signer gives it |
| COSE envelopes (specs/17) | makes them, of its own receipts and records | passes them on |
| Personal-data masking and restore | performs it | states the masking the policy asks for |
| Policy (specs/10) | hashes it into the receipt; enforces `require_attested_requests` (§5) | chooses it for the caller |
| Callers | checks attestations itself (§4) | authenticates them |

The two talk over a channel only the operator's processes can open (a local socket readable by one
user, for one). This document does not define that protocol; it defines what the signer must refuse
over it.

## 2. What the signer signs for the front

The instance key signs bare canonical JSON (posture attestations, statements, receipts, checkpoints)
and, for decision records, the 64-hex `hash` string (specs/01 §2). None of these carries a type field
of its own. A signer that signed whatever the front sent would therefore sign forged receipts and
records. The signer MUST refuse, from the front:

1. a document other than a posture attestation (specs/02 §1) or a governance statement (specs/02 §5);
2. such a document with any of the fields that make a body a receipt, a decision record or a witness
   document: `request_sha256`, `ledger_seq`, `ledger_hash`, `req`, `route`, `records`, `rule`, `seq`,
   `prev`, `prev_ts`, `hash`, `sig`, `action`, `tseq`, `tprev`, `checkpoint`, `cosignature`, `witness`,
   `log`, `old_pubkey`, `new_pubkey`, `next_pubkey_sha256`, or a `kind` on anything but a statement,
   and on a statement a `kind` of `checkpoint`, `cosignature` or `key_possession`;
3. a message to sign that does not start with one of the prefixes the signer lists for the protocols
   it signs for (a customer guard request, specs/11; an encrypted channel handshake, specs/06; an
   SMCP 4.0 handshake, whose signed messages start with `smcp-4 server` or `smcp-4 client` and a
   line feed, when the front speaks SMCP 4.0 with the instance key). A 64-hex string is never one of
   them, and neither is anything a tree checkpoint (specs/16 §2) or a COSE signature (specs/17 §2)
   is made over: a text whose first line is a log name, or bytes that begin a COSE `Sig_structure`.
   The signer makes checkpoints and envelopes itself, from the ledger it wrote, and for no one else.

The signer sets a posture attestation's `build` itself (specs/02 §1). A `build` the front sent is kept
as `front_build`, which says what the front states about its own build.

## 3. Records the front cannot write

The front writes its records through the signer, which signs and chains them. The signer MUST refuse
from the front a record whose `action` is one only the signer writes:

| Action | Why |
|---|---|
| `key_rotated`, `key_committed` | teach verifiers a new key, or bind the next one (specs/01 §7, §7.4) |
| `ledger_pruned`, `tenant_pruned` | explain a deletion (specs/12) |
| `ledger_restored`, `ledger_recovered` | explain a gap (specs/01 §3) |
| `witness_refused` | a witness's answer (specs/14) |
| `inference_allowed` | states what was forwarded, which the signer did |
| `core_started`, `core_stopped` | the signer's own start and stop |

`core_started` is written once the signer's ledger is open, with the signer's version in `detail`;
`core_stopped` when it is told to stop. They bracket the signer's run as `gateway_started` and
`gateway_stopped` bracket the front's.

## 4. What only the signer states in a receipt

The receipt fields of OAA 1.2 (specs/03 §1: `caller_id`, `caller_key`, `policy_hash`, `detectors`,
`sent_sha256`) are the signer's observations of the forward it made. When the front asks for a
receipt, the signer MUST take these fields from its own record of that forward (for example by a
handle it gave the front with the forward's answer, valid once), never from the front's request. A
receipt for a request the signer did not forward carries none of them.

**How the caller was identified.** The front tells the signer what it knows about the caller: the
request attestation the caller sent (specs/04), the request body as received, and the agent key it
verified the attestation with. The signer verifies the attestation again itself: its signature with
that key, `sub` naming the key's agent, `exp`, and `prompt_sha256` equal to `canonical_sha256` of the
body it was given (specs/04 §4). Only then is the receipt's `caller_id` `attested`. A body the front
changed before handing it over, an attestation the front made up, or a shared-secret attestation the
signer has no key to check gives `asserted`.

An agent token (specs/07) the front authenticated the caller with is handled the same way: the front
hands over the token and the agent's registered public key, and the signer verifies the signature and
`exp` itself. Then `caller_id` is `token`. A request attestation (`typ: oaa-att+jwt`) is not accepted
as a token, though the same key signs both. A shared-secret token gives the signer no key to check:
`asserted`.

`caller_key` is `pinned` only when the signer's own configuration lists that agent with that key; a
key the front supplies is `resolver`, whatever the front says.

**The policy of a refusal (OAA 1.4).** A refusal's receipt names the policy it was decided
under (specs/03 §1). The signer states `policy_hash` only of a policy document it holds:

- When the signer itself refused (a request that is not attested under `require_attested_requests`,
  §5; a kind of personal data set to block, found by its own masking), the document is the one it
  applied, and `policy_hash`, `caller_id` and `caller_key`, and for `pii_block` the `detectors`, are
  its own observations. The front receives a ticket for them, as for a forwarded request (§3), and
  hands it back for the receipt.
- When the front refused, the front hands the signer the policy document it refused under together
  with its request for the receipt. The signer hashes that document itself. It MUST NOT accept a
  hash from the front, and it states no `detectors`, `caller_id` or `caller_key` for a refusal it
  did not make.

A front's refusal is the front's word, and so is the policy it names for it (§6). What the hash adds
is that the front is bound to one document: the tenant compares it with the document it holds.

## 5. Requiring attested requests

A policy (specs/10 §1) MAY set `require_attested_requests: true`. The signer then forwards a request
only when `caller_id` would be `attested`, and refuses any other with the reason code
`attestation_required`, a decision record `attestation_rejected` / `deny` with that decision, and a
receipt with `policy: block`. This is stronger than `require_attestation` (specs/04), which the front
checks and which a shared-secret attestation satisfies.

## 6. What this does not cover

- **The front still reads each request in the clear.** It can copy what it sees. It cannot change a
  request a caller attested without the receipt saying `asserted`, and with `require_attested_requests`
  it cannot have it forwarded at all. A later version may let callers encrypt to a key bound to the
  signer's hardware quote, so that the front forwards only ciphertext.
- **That the build named in the posture is the one running** is the signer's statement until a
  hardware quote names the same hash. Without one, `build` binds the signer to a build it can be
  checked against: a later audit that finds another binary has caught a false posture.
- **The masking found everything** is a question of the detectors' accuracy. Receipts name each
  detector and its version (specs/03 §1), so the accuracy measured for that version applies.
- **Callers the front authenticates by API key or a shared secret** stay `asserted`.
- **A refusal the front made** is the front's statement, with the reason and, from OAA 1.4, the
  policy it names (§4). A front can refuse a request no rule forbids. It cannot have a request
  forwarded that way, so nothing reaches a model through a false refusal, and a refusal that the
  policy it names gives no ground for shows when the tenant compares the two.

## 7. Vectors

`vectors/receipt-1.2.json`: a receipt with the OAA 1.2 fields, the policy document its `policy_hash`
is of, the request whose `sent_sha256` it states, and receipts a verifier must reject.
`vectors/posture-build.json`: a posture attestation with `build` and `front_build`.
`vectors/split-signer.json`: bodies and messages a signer must refuse to sign for a front, and
records it must refuse to write.
`vectors/receipt-1.4.json`: refusals that name their policy.
