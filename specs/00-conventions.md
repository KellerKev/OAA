# 00 — Conventions

Every other document in this set relies on the definitions here.

## 1. Requirement words

**MUST**, **MUST NOT**, **SHOULD**, **SHOULD NOT** and **MAY** are used as in RFC 2119 and RFC 8174,
and only when written in capitals.

## 2. Roles

| Role | What it is |
|---|---|
| **Gateway** | Sits between agents and models or tools, applies governance, and writes decision records. |
| **Agent** (client) | Sends inference requests and tool calls through a gateway. It may attest to what it checked before sending. [Wolfgang](https://github.com/KellerKev/wolfgang) is the reference agent. |
| **Launcher** | Starts an agent inside a sandbox and vouches for that sandbox (specs/05). |
| **Guard** | A service that judges requests and signs its verdicts (specs/11): run by the customer next to the customer's own model, or by the operator for the customer, which the control plane tells the gateway (`operated_by`, specs/11 §1) and the gateway's statements and receipts then show (`guard_hosted`, specs/02 §5, specs/03 §1). |
| **Control plane** | Tells a gateway which governance applies to which caller (specs/10). |
| **Verifier** | Anyone who checks records, receipts or attestations offline with a public key: an auditor, a customer or a regulator. |

These specifications name no product in their requirements. Where a text says **the reference
gateway**, it means Malgra, the gateway these formats were first implemented in; what it says there
(a setting's name, a limit, a version number) is a note about one implementation, never a
requirement.

### 2.1 Names on the wire

Until version 1.2 every HTTP header of these specifications began with `X-Malgra-`. From version 1.3
each has a neutral name that begins with `OAA-`, with the rest unchanged: `X-Malgra-Receipt` is
`OAA-Receipt`, `x-malgra-request-sig` is `oaa-request-sig`. The specifications use the neutral name
throughout. The two names carry the same value, and the change is made so that nobody has to
change at once:

- **Whoever sends** a header (a gateway on a response or to a guard, a client on a request) sends it
  under the neutral name, and SHOULD send it under the earlier name as well until its counterparts
  read the neutral one. An operator MAY switch the earlier names off.
- **Whoever receives** a header MUST accept it under either name. When both are present with
  different values, the message MUST be refused: one of them was added by someone else. Values
  are compared byte for byte. A gateway that records the refusal of a request records it as
  `request_rejected` with reason `header_conflict` (specs/01 §4), and limits how many such records
  it writes, as it does for refused credentials: anyone can send such a request.
- Inside the encrypted channel (specs/06 §4), the inner header names follow the same rule.

No signature covers a header's name, so nothing that was signed changes.

Some strings inside signed or derived values still contain `malgra` or `wolfgang`: the
key-derivation labels `malgra-tunnel-v3`, `malgra-tunnel-v3-cipher` and `malgra-tunnel-v3-mac`
(specs/08), check names such as `wolfgang.triage` (specs/04) and the seeds of test keys. They are
opaque labels; changing one would change keys or signed bodies, which is a breaking change (§7),
so they stay exactly as written.

## 3. Canonical JSON

Whenever a JSON value is hashed or signed, it is first serialised in **canonical form**, which is
the JSON Canonicalization Scheme of [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785) (JCS):

- object keys sorted by their UTF-16 code units;
- no whitespace between tokens;
- strings written as UTF-8: non-ASCII characters are not escaped. Only `"`, `\` and the control
  characters U+0000 to U+001F are escaped, with the short forms `\b \f \n \r \t` where they exist
  and lowercase `\u00XX` otherwise;
- numbers written as ECMAScript writes them: `1.0` becomes `1`, `1e-05` becomes `0.00001`, `1e21`
  becomes `1e+21`.

Four rules go with it:

- **Numbers are IEEE-754 doubles.** An integer outside ±(2^53 − 1) cannot be carried exactly: it
  is written as the nearest double (`9007199254740993` becomes `9007199254740992`), which is what
  the other side computes after parsing it. A producer that needs such a value exactly SHOULD send
  it as a string. `NaN` and infinities have no canonical form.
- **Numbers are parsed exactly.** A number read from JSON text MUST become the double nearest to
  its decimal digits. Some JSON parsers trade this for speed by default and read a long number
  (17 significant digits, a large exponent) one unit in the last place off; the canonical form of
  the parsed value is then not the one the sender hashed. Such a parser needs its exact mode.
- **No duplicate keys.** A JSON text that is signed or hashed MUST NOT contain an object with the
  same key twice, and a verifier MUST reject one: two parsers would read it differently. A gateway
  MUST also refuse a request body that repeats a key, attested or not, before any check reads it:
  its checks and the model could read different values (decision record `request_rejected`,
  reason `duplicate_keys`, specs/01 §4).
- **Strings are valid Unicode.** A lone surrogate has no canonical form.

Both sides always recompute the canonical form **from the parsed value**. The bytes that travelled on
the wire do not matter, so whitespace or key order added in transit cannot break a hash.

`canonical_sha256(v)` means the lowercase hex SHA-256 of the UTF-8 bytes of the canonical form of `v`.

Use an RFC 8785 implementation. A general JSON serialiser with sorted keys gives the same bytes for
most values, but not for all numbers, and not for keys outside the Basic Multilingual Plane.
`verifier/oaa_verify.py` contains a small implementation, checked against the examples in the RFC.

The vector `vectors/request-attestation.json` locks this down. Its body contains non-ASCII text, an
escaped quote, floats (one of them `1.0`) and nested objects, and every implementation MUST
reproduce its `canonical` string and its `prompt_sha256` exactly.

## 4. Encodings

- **hex**: lowercase base-16. Verifiers SHOULD accept uppercase; producers MUST emit lowercase.
- **base64url**: RFC 4648 §5 alphabet without padding. Verifiers MUST accept input with or without
  `=` padding.
- **base64**: the standard RFC 4648 §4 alphabet with padding. It is used only where a specification
  says so (specs/06).

## 5. Signatures and keys

- **Ed25519** (RFC 8032) signs decision records, posture attestations, receipts and sandbox vouchers.
  A public key travels as 64 hex characters (32 bytes) and a signature as 128 hex characters
  (64 bytes). Verifiers SHOULD use strict verification, which rejects non-canonical `S` values and
  small-order keys.
- **RS256** (RSASSA-PKCS1-v1_5 with SHA-256, in a JWS compact token) signs request attestations and
  guard tokens. RSA keys MUST be at least 2048 bits. Public keys travel as PEM SubjectPublicKeyInfo.
- **HS256** is allowed only where a specification says so. It needs a shared secret, so it proves
  nothing to a third party.

## 6. Time

All timestamps are integer Unix seconds (UTC). Where a specification allows clock leeway, it states
the amount.

## 7. Versioning

These specifications are version 1.5. Versions 1.0 to 1.2 called themselves final; from 1.3 on a
version is **stable**: nothing in it changes incompatibly, a later version only adds, and the
formats stay open to revision by a standards body before anything is called final (§7.1).

Version 1.5 (2026-12-23) adds, optionally: `policy.hash` in the governance statement for
a caller, the `canonical_sha256` its receipts' `policy_hash` names, and `policy.document`, the
policy object itself, for a credential allowed to read it (specs/02 §5); a receipt's `policy_hash`
is then checked against the statement (specs/03 §2 step 6). It fixes the document `policy_hash` is
of: every field of the specs/10 §1 `policy` object with defaults filled, and no other field
(specs/03 §1). It adds `require_attestation_tools` to the policy object (specs/10 §1). A 1.4
verifier ignores the statement's new fields. Receipts signed before a gateway computes `policy_hash`
this way carry a hash of an earlier, implementation-defined document, which cannot be recomputed
from a 1.5 document; such a receipt is older than any 1.5 statement and is not compared with it
(specs/02 §5).

Version 1.4 (2026-12-23) adds, all optionally: `policy_hash` on the receipt of a refusal, `detectors`
on the receipt of a refusal that a blocking personal-data rule made, and `caller_id` and
`caller_key` on a refusal whose caller the signer identified (specs/03 §1, §5; specs/15 §4).
Everything in 1.3 is unchanged. A 1.3 verifier reads such a receipt as a 1.3 refusal with fields it
already knows the format of; a 1.4 verifier also refuses a refusal that names bytes sent to a
provider (specs/03 §2 step 7).

Version 1.3 (2026-12-21) adds, all optionally:

- the ledger as a Merkle tree, with checkpoints, cosignatures and a witness protocol in the C2SP
  formats, and inclusion and consistency proofs (specs/16); `tree_peaks` on a `ledger_pruned` record
  (specs/12 §4);
- a key committed in advance: the record `key_committed`, the fields `possession` and
  `next_pubkey_sha256` on a `key_rotated` record, and a rotation that reports a compromise
  (`compromised`, `vouched_through_seq`; specs/01 §7.4 and §7.5);
- a COSE envelope for receipts and decision records (specs/17);
- neutral header names (§2.1).

Everything in 1.2 is unchanged, and a 1.2 verifier reads 1.3 evidence as 1.2: it ignores the new
fields, verifies a `key_committed` record as any other record, and does not know the new documents.
What it cannot do is enforce a commitment (specs/01 §7.4): only a 1.3 verifier refuses a rotation
that breaks one.

Version 1.2 (2026-12-18) added, all optionally: the
receipt fields `caller_id`, `caller_key`, `policy_hash`, `detectors` and `sent_sha256` (specs/03 §1); the
posture's `build` (specs/02 §1); the policy option `require_attested_requests` and its refusal
`attestation_required`; the records `core_started` and `core_stopped` (specs/01 §4); and specs/15, a
signer apart from the gateway. Everything in 1.1 is unchanged, and a 1.1 verifier reads 1.2 evidence
as 1.1.

Version 1.1 (2026-12-16) added specs/14: the receipt's `records` field and the witness
documents (checkpoint and cosignature, told apart by `kind`). Everything in 1.0
(2026-12-15) is unchanged, and a 1.0 verifier reads 1.1 evidence as 1.0.

Formats that travel as tokens carry their own marker: `v1.`
for receipts, `sbx1.` for vouchers together with `"v": 1` in the voucher body, and
`protocol_version` in SMCP. A verifier MUST reject a marker it does not know.

Decision records, posture attestations, request attestations, the control-plane payload and guard
tokens carry no marker of their own: they are the 1.0 formats. A change to one of them that an
existing verifier would misread will introduce a version field, whose absence means 1.0.

New optional fields MAY appear in any signed body. Verifiers MUST ignore fields they do not know,
and MUST still include them when hashing or verifying, because the signature covers them.

### 7.1 What "stable" means

- A stable version is safe to implement: evidence made under it stays verifiable by every later
  1.x verifier, and its vectors never change.
- It is not a claim that the design is finished. These formats have one
  author, who also wrote the implementations that exist; review by others has only begun. Where a standards body takes up
  a format, the version that results may differ, and will carry its own marker.
- Formats that already exist in an open standard are used as they are and not redefined here: RFC
  8785 (canonical JSON), RFC 8032 (Ed25519), RFC 6962 and RFC 9162 (the Merkle tree), the C2SP
  specifications signed-note, tlog-checkpoint, tlog-cosignature and tlog-witness (checkpoints and
  witnesses), RFC 9052 (COSE) and RFC 9943 (the shape of a SCITT Signed Statement).
