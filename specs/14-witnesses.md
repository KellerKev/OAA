# 14 — Witnesses and complete records

> Added in OAA 1.1. A 1.0 verifier ignores `records` (specs/00 §7); the checkpoint and cosignature are new documents.
>
> OAA 1.3 adds a second kind of witness in specs/16, which checks what the one below cannot (§3.1,
> last paragraph): that each checkpoint extends the one before. This document calls its own kind a
> **position witness**. Both stay valid; a new deployment SHOULD use the tree witnesses of specs/16,
> alone or with these.

A signed ledger proves that its records are unaltered (specs/01 §5.4). It cannot prove that a record
was written at all, and a receipt (specs/03 §4) protects only the party that holds it. This document
adds two things that narrow what is left:

- **A receipt counts its records** (§1). The gateway signs, on every receipt, how many records of
  that request the head it pins already holds. A gateway that serves a request without recording it
  must sign that, or sign a count the ledger cannot back.
- **Witnesses** (§2 to §5). The gateway regularly signs a **checkpoint** of its ledger head, and
  independent **witnesses** countersign it with their own clock. A ledger shown later must agree with
  every checkpoint a witness countersigned, so a rewrite or a split view is caught by anyone, not only
  by those who kept receipts. A checkpoint holds a position and a hash: no record content leaves the
  gateway.

Neither makes a gateway write records it chose not to write. Together they leave that choice in one
place: a gateway must either record a request or sign, on a receipt the caller holds, that it did not.

## 1. The receipt counts its records

A receipt (specs/03 §1) gains one field:

| Field | Type | Meaning |
|---|---|---|
| `records` | integer | Only with `ledger_seq`: the number of decision records that carry this request's `req` and have a `seq` up to and including `ledger_seq`. |

A gateway that sets `req` and `ledger_seq` on a receipt MUST set `records`. A late record of the
request (`late=1`, specs/03 §1) comes after `ledger_seq` and is not counted.

Two rules make the count mean something:

- A refusal is always recorded (specs/03 §5): a receipt with `policy: block` MUST have `records` of
  at least 1.
- A caller whose governance statement says `audit.passes: true` (specs/02 §5) has every allowed
  request recorded: each of its receipts MUST have `records` of at least 1.

**Checking.** In full mode (specs/01 §5.1), and in tenant mode (§5.3) for a receipt of that tenant,
the verifier counts the records with the receipt's `req` and a `seq` up to `ledger_seq`. The count
MUST equal `records`. Fewer means a recorded decision is missing; more means the receipt understates
them. In slice mode the count is not checkable. After a recorded deletion (specs/12), a receipt whose
request's records may lie before the first retained record is counted as before the retained ledger.

A receipt with `records: 0` where the two rules above require at least 1 is the gateway's signed
statement that it served a request it was bound to record and did not. A verifier reports it, with or
without a ledger.

Every record a request produces carries the tenant its caller belongs to, when the caller has one
(specs/10), so the tenant's own slice holds all of them.

## 2. Checkpoint

A checkpoint is the gateway's signed statement of where its ledger stands.

```jsonc
{
  "checkpoint": {
    "kind": "checkpoint",
    "log": "gw.example.org/gw-1",     // the ledger's name, chosen by the operator; never changes
    "seq": 4182,                      // the head record's seq
    "hash": "<the head record's hash>",
    "ts": 1767225630
  },
  "sig": "<hex ed25519 over canonical(checkpoint), with the instance key>",
  "pubkey": "<instance public key, hex>"
}
```

- `log` names one ledger, across key rotations. An operator with several instances gives each its
  own. It SHOULD start with a domain the operator controls.
- `sig` is made with the instance key in force when the checkpoint is signed: the key after the head
  record, as for a receipt (specs/01 §7.2). A verifier accepts either key for a checkpoint whose head
  is a rotation record.
- `kind` keeps a checkpoint apart from everything else the instance key signs: a record is signed as
  a 64-character hex string, a posture attestation has `ledger` and `config_hash`, a receipt `route`
  and `policy`, a statement `kind: "governance"`.

A gateway MUST NOT sign two checkpoints of one `log` with the same `seq` and different `hash`. Two
such checkpoints, both verifying with the instance key, prove that the gateway showed two different
ledgers.

## 3. Witness

A witness is a service run by someone other than the operator. It keeps, for each log it witnesses,
the instance key it pinned and the latest checkpoint it countersigned. It does not see records.

On receiving a checkpoint, a witness:

1. Looks up `log`. A log it does not witness is refused.
2. Checks `sig` with the pinned key, following rotations (specs/01 §7.1) from the key it pinned
   to the checkpoint's `pubkey`.
3. Checks `ts` against its own clock: no more than 300 seconds apart.
4. Compares with the latest checkpoint it countersigned for that log:
   - a lower `seq`: refused as `stale`;
   - the same `seq` and a different `hash`: refused as `conflict`. The witness keeps both
     checkpoints and publishes them (§4): they are the proof of a split view;
   - the same `seq` and `hash`, or a higher `seq`: accepted.
5. Writes the checkpoint as its new latest to stable storage, then returns a cosignature.

```jsonc
{
  "cosignature": {
    "kind": "cosignature",
    "witness": "witness.example.net",   // the witness's name
    "ts": 1767225631,                   // the witness's own clock
    "checkpoint": { … },                // the checkpoint as signed by the gateway
    "checkpoint_sig": "<the gateway's sig>",
    "checkpoint_pubkey": "<the gateway's pubkey>"
  },
  "sig": "<hex ed25519 over canonical(cosignature), with the witness key>",
  "pubkey": "<witness public key, hex>"
}
```

### 3.1 Submission

A witness names one HTTPS URL that takes checkpoints. The gateway sends `POST` with
`Content-Type: application/json` and a body of at most 256 KiB: the checkpoint document of §2,
and, once its key was rotated, `"rotations"`: its `key_rotated` records (specs/01 §7.1), oldest
first, so that the witness can follow them from the key it pinned. The witness answers:

| Status | Body | When |
|---|---|---|
| 200 | the cosignature | accepted (step 4) |
| 409 | `{"error": "stale" \| "conflict" \| "clock", "message": …}` | step 4, step 3 |
| 403 | `{"error": "unknown_log" \| "bad_key" \| "bad_signature", "message": …}` | steps 1 and 2 |
| 400 | `{"error": "malformed", "message": …}` | not a checkpoint document |

A gateway MUST check a cosignature before it keeps it: the witness's key is the one it pinned for
that witness, and the cosignature is of exactly the checkpoint it sent.

A cosignature says: this witness saw the gateway commit to this head no later than `ts`, and had seen
no other history of that log up to then. It carries the gateway's own signature, so it can be checked
with the two public keys alone.

A witness does not check that the new head extends the old one; it cannot without the records. The
verifier does (§5): one ledger has to agree with every countersigned checkpoint, and a ledger forked
between two of them cannot. Until someone verifies a ledger against both, a position witness can
have countersigned two histories at two different positions without knowing. The tree witness of
specs/16 cannot: it countersigns a checkpoint only with a proof that it extends the last one.

## 4. Running witnesses

- A gateway SHOULD send a checkpoint to each of its witnesses at least every 300 seconds while its
  ledger grows, and at least once a day while it does not. A cosignature's age then shows how long
  the ledger has gone unwitnessed.
- A gateway SHOULD serve its latest checkpoint and the cosignatures it holds for it at
  `GET /v1/checkpoint`, to anyone, without a credential. A gateway records a witness's refusal as
  `witness_refused` (`decision`: the witness's error code; `detail`: `witness=<name> seq=<n>`).
- A witness SHOULD publish, for each log, its latest cosignature and every conflict it refused, and
  SHOULD publish who it is at `https://<witness domain>/.well-known/oaa-witness.json`:
  `{"witness": <name>, "pubkey": <hex>, "logs": [<log names>], "submit": <path of the POST>}`.
- A witness's state is what lets it refuse a history that goes back. A witness that restores its state
  from a backup has forgotten what it countersigned since; it SHOULD say so where it publishes, with
  the time of the backup.
- A ledger restored from a backup (specs/01 §3.1) goes back, and its witnesses refuse its checkpoints
  (`stale`, then `conflict`) until it passes the head they hold. That refusal is correct: the restore
  is a rewrite. The gateway records each refusal, and the operator tells its witnesses, who MAY then
  accept the log anew from the `ledger_restored` record on, keeping the earlier head published. Two
  cosignatures that disagree across such a restore are explained by the `ledger_restored` record
  between them, as receipts are (specs/01 §5.4); a verifier reports them, with the restore.
- The posture attestation (specs/02) MAY list the witnesses in `ledger.witnesses` (names and public
  keys). That list is configuration and is covered by `config_hash`.
- An evidence pack (specs/13) MAY carry the cosignatures of the checkpoint nearest its seal.
- The relying party decides which witnesses it trusts and how many cosignatures it requires. A
  witness run by the operator, or by anyone the operator controls, adds nothing.

## 5. Verifying a ledger against cosignatures

1. Verify the ledger (specs/01 §5).
2. Verify each cosignature: `kind` MUST be `cosignature`; `sig` MUST verify over
   `canonical(cosignature)` with a witness key the verifier trusts; `checkpoint.kind` MUST be
   `checkpoint`; `checkpoint_sig` MUST verify over `canonical(checkpoint)` with the instance key in
   force at `checkpoint.seq` (§2).
3. Across all cosignatures of one `log`: two with the same `checkpoint.seq` and different
   `checkpoint.hash` prove a split view. This needs no ledger.
4. For each cosignature: the ledger MUST contain the record at `checkpoint.seq` with exactly
   `checkpoint.hash`. A ledger that ends before it was cut short; a different hash means the ledger was
   changed after the witness saw it. That record's `ts` MUST NOT be later than the cosignature's `ts`
   plus 300 seconds: a record cannot be newer than the time a witness already held its hash.
5. In slice mode, a checkpoint whose record is not in the slice is reported as not checkable.

The reference verifier makes these checks with
`oaa_verify.py witnessed <ledger> --pubkey <hex> --cosignatures <file> --witness <name>=<hex>`.

## 6. What this proves

With §1, a receipt holder knows that the ledger holds exactly as many records of its request as the
gateway said, or has the gateway's signature saying it recorded nothing. With witnesses, a ledger
cannot be rewritten or cut short before the latest countersigned checkpoint, or shown differently to
different readers, without the contradiction being provable by anyone who holds a cosignature and
the ledger. With the tree witnesses of specs/16 the witness itself refuses the second history, and a
receipt's head can be checked against a witnessed checkpoint without the ledger.

It does not prove that a request whose caller kept no receipt was recorded. An agent that needs that
SHOULD refuse a response without a receipt, and keep its receipts.

## 7. Vectors

`vectors/witness/`: a ledger, checkpoints and cosignatures over it from two witnesses, a
cosignature of a forked head, receipts that count their records, and `expected.json` with the outcome
of each check.
