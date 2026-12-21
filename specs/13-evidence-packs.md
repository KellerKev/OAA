# 13 — Evidence packs

An auditor is often handed one document rather than a ledger: a report about one tenant that an
**issuer** (usually the operator's control plane) put together, with the counts and settings the
auditor asked for. An **evidence pack** is such a document with a **seal**. The issuer has the
gateway write the pack's hash as a decision record on the tenant's chain, and puts that signed record
into the pack. Whoever holds the pinned instance key (specs/01 §1) can then establish, offline, that
the pack is unchanged since it was issued, when it was issued and for which tenant, and can check the
gateway posture the pack carries.

The seal vouches for the pack as issued, not for what it says. Apart from the gateway's posture, the
content is the issuer's statement.

## 1. Pack

A pack is one JSON object (specs/00 §3: UTF-8, no object with a repeated key). Two top-level members
are defined here. Every other member is the issuer's content, in any shape the issuer chooses.

| Member | | Meaning |
|---|---|---|
| `seal` | REQUIRED | An object. `seal.record` is the sealing record (§2) exactly as the gateway returned it. Other members of `seal` (a link to the operator's keys document, a note to the reader) are informative: no hash or signature covers them, and a verifier MUST NOT take a key from them. |
| `gateway_posture` | OPTIONAL | The gateway's posture attestation document (specs/02 §1, `{attestation, sig, pubkey}`) as the gateway served it, unchanged. Absent or `null`: the pack carries no posture. |

The pack's hash is

```
pack_sha256 = canonical_sha256(the pack without its top-level member seal)
```

It covers every other member, `gateway_posture` included, so a posture cannot be swapped for another
one after sealing.

```jsonc
{
  "kind": "example-evidence-pack",          // the issuer's content: any members, any shape
  "facts": { "records": 2, "refused": 1 },
  "gateway_posture": { "attestation": { … "ledger": { "next_seq": 5, … }, "config_hash": "…" },
                       "sig": "…", "pubkey": "…" },
  "seal": {
    "record": { "seq": 5, "ts": 1767240060, "action": "evidence_pack_issued", "result": "ok",
                "tenant": "42", "tseq": 2, "agent_id": "control-plane",
                "pack_sha256": "<canonical_sha256 of everything above>", …, "hash": "…", "sig": "…" },
    "keys": "https://gateway.example/.well-known/oaa-instance-keys.json"   // informative
  }
}
```

## 2. Sealing

The issuer computes `pack_sha256` and asks the gateway to seal it for one tenant. The pack itself
never reaches the gateway, only its hash. (the reference gateway: `POST /admin/evidence {"tenant": "<t>",
"sha256": "<64 lowercase hex>"}` on its control interface, answered with `{"record": {…}}`.)

The gateway writes one decision record (specs/01 §2) and returns it exactly as written:

| Field | Value |
|---|---|
| `action` | `evidence_pack_issued` |
| `result` | `ok` |
| `tenant` | the tenant the pack was issued for; the record is on that tenant's chain (`tseq`, `tprev`, specs/01 §5.3) |
| `pack_sha256` | the hash the issuer gave, 64 lowercase hex: a field of its own, beside `detail` |
| `agent_id` | who asked for the seal (the reference gateway: `control-plane`) |
| `decision`, `detail` | `null` |

The record is an ordinary decision record: it is hashed, chained and signed like every other one,
and it appears in the tenant's export (specs/01 §6). A gateway MUST return a seal only for a record
it wrote (specs/01 §3: on stable storage, the chain advanced). Without a ledger, without an instance
key, or when the write failed, there is no seal. The gateway signs nothing else for a pack.

The issuer puts the record into the pack as `seal.record`. It SHOULD check the record first (§4 steps
2 to 5, with the operator's published key), so that a pack never leaves with a seal that does not
verify.

A pack that carries a posture has it in place before its hash is computed. The posture therefore
describes the gateway at a ledger position before the seal: its `ledger.next_seq` is at most the
seal's `seq`, and its `ts` at most the seal's `ts`.

## 3. What a seal proves

- The pack, in its canonical form, is the one whose hash the gateway wrote at that point of the
  tenant's chain. It has not changed since, and it was issued no later than the record's `ts`, for
  that tenant.
- A posture inside the pack was signed by the gateway (specs/02) and describes it at a ledger
  position no later than the seal.

It does not prove:

- that what the issuer wrote is true or complete. Whoever holds the tenant's records (specs/01 §5.3)
  can check counts in the pack against them;
- that the issuer sealed only this pack. Each seal is a record on the tenant's chain, so a complete
  slice of the tenant's records shows every pack sealed for it;
- anything without a pinned key. The record's `hash` is unkeyed: anyone can compute a record and a
  hash that match a pack. Only the signature, checked with a key the verifier pinned beforehand,
  makes it a seal.

## 4. Verifying

The verifier holds the pack and the instance key it pinned (specs/01 §1), never a key taken from the
pack. A verifier MUST refuse to check a pack without a pinned key. It reports such a pack as not
verified, never as "hash only".

1. Parse the pack. It MUST be a JSON object without a repeated key (specs/00 §3), and `seal.record`
   MUST be an object.
2. `seal.record.action` MUST be `evidence_pack_issued`.
3. `canonical_sha256` of the pack without `seal` MUST equal `seal.record.pack_sha256`.
4. The record MUST verify as a decision record (specs/01 §5.1 steps 4 and 5): `canonical_sha256` of
   the record without `hash` and `sig` equals its `hash`, and `sig` is a valid signature over
   `ascii(hash)` with the pinned key.
5. `seal.record.tenant` MUST be a non-empty string. A verifier that was told which tenant the pack is
   about MUST check that it is this one.
6. If `gateway_posture` is present and not `null`: it MUST verify as a posture attestation with the
   pinned key (specs/02 §2 steps 1 to 3). The instance key signs other values too (receipts,
   governance statements, records), and a signed value without `ledger` and `config_hash` is not a
   posture. Its `ledger.next_seq` MUST NOT be greater than the record's `seq`, and its `ts` MUST NOT be
   greater than the record's `ts`.
7. With a ledger (a full ledger, a slice, or the tenant's own records in tenant mode, specs/01 §5),
   verified as that mode requires: a ledger whose every record carries the seal's `tenant` is the
   tenant's own chain, any other a ledger or a slice. It MUST hold a record with the seal's `seq`, and
   that record's `hash` MUST equal the seal's `hash`. A ledger that ends before the seal's `seq` was cut short. With
   a posture, specs/02 §2 steps 4 to 6 apply against the same ledger.

The seal is signed with the key in force at its `seq`, and the posture with the key in force when it
was made (specs/01 §7). A verifier that pinned an earlier key follows the gateway's rotation records
to the key in force first (specs/01 §7.1). The reference verifier checks the seal and the posture with
the one key it is given; a pack whose posture predates a rotation that its seal follows does not verify
there, and its issuer SHOULD take a new posture.

The reference verifier makes these checks with
`oaa_verify.py pack <pack> --pubkey <hex> [--tenant <id>] [--ledger <file>]`.

## 5. Vectors

`vectors/evidence-pack/`: a pack with the gateway's posture, one without (`null`), one edited after
sealing, one whose posture is a receipt body signed by the same key, one whose posture claims a later
ledger position than its seal; the ledger that holds the four seals, the tenant's slice of it, and the
ledger cut before the first seal. `expected.json` states the outcome of each case, including the pack
checked against another key and for another tenant.
