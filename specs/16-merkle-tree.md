# 16 — The ledger as a Merkle tree

> Added in OAA 1.3. Everything here is optional, and nothing in a record or a receipt changes. A
> 1.2 verifier does not know these documents and ignores `tree_peaks` (specs/00 §7).

A witness of specs/14 countersigns one position of a ledger and its hash. It refuses to go back, and
it refuses a second hash for the position it countersigned last. It cannot tell whether the next
position it is shown continues the history it saw: that needs the records, which a witness never
has. A gateway can therefore show a witness one history at position 100 and another at position
200, and only someone who later verifies a whole ledger against both cosignatures finds out.

This document closes that gap with a structure that already exists for it. The ledger's record
hashes are the leaves of a **Merkle tree**. A checkpoint commits to the tree's root, and a gateway
that asks a witness for a cosignature must prove, with a handful of hashes and no record, that the
new tree **extends** the one the witness cosigned before. A witness then never signs two
histories of a ledger, whatever positions they are shown at.

Nothing here is a new format. The tree is that of RFC 6962 and RFC 9162. The checkpoint, the
cosignature and the witness protocol are those of C2SP: [signed-note](https://c2sp.org/signed-note),
[tlog-checkpoint](https://c2sp.org/tlog-checkpoint), [tlog-cosignature](https://c2sp.org/tlog-cosignature)
and [tlog-witness](https://c2sp.org/tlog-witness). An OAA ledger is, to a witness, a transparency
log like any other: a witness that already serves such logs can serve an OAA ledger without
software of its own, and tools that read those formats read these.

```mermaid
flowchart LR
    subgraph Ledger
      r0["record 0"] --> r1["record 1"] --> r2["record 2"] --> r3["record 3"]
    end
    r0 -. hash .-> l0["leaf 0"]
    r1 -. hash .-> l1["leaf 1"]
    r2 -. hash .-> l2["leaf 2"]
    r3 -. hash .-> l3["leaf 3"]
    l0 --> n01["node"]
    l1 --> n01
    l2 --> n23["node"]
    l3 --> n23
    n01 --> root["root"]
    n23 --> root
    root --> cp["checkpoint: log name, size 4, root<br/>signed by the gateway"]
    cp --> w["witness: cosigns only what<br/>extends the tree it cosigned before"]
```

## 1. The tree

The tree is the Merkle tree of RFC 9162 §2.1 (the same as RFC 6962 §2.1) with SHA-256:

- the hash of an empty tree is `SHA-256("")`;
- a leaf hash is `SHA-256(0x00 || entry)`;
- an inner node is `SHA-256(0x01 || left || right)`, split at the largest power of two smaller
  than the number of leaves.

**The entry of leaf `i` is the 32 bytes of the `hash` of the record with `seq` `i`** (the hex
string of specs/01 §2, decoded). Every record is a leaf, the gateway's own records included. The
tree of a ledger whose head has `seq` `n` has **size** `n + 1`.

The hash chain and the tree commit to the same records in two ways. The chain (`prev`) lets a
verifier replay a ledger and a slice record by record; the tree lets a witness check that a ledger
only grew, and lets anyone check that one record is in it, with a few hashes each.

A gateway that deletes old records (specs/12) keeps their hashes, or the tree nodes over them, so
that it can still give the proofs of §4. A record's hash says nothing about its content.

## 2. Checkpoint

A tree checkpoint is a C2SP [tlog-checkpoint](https://c2sp.org/tlog-checkpoint): a signed note
whose text is three lines, each ended by a line feed (U+000A):

```
gateway.example/gw-test-1
13
XmyUwTpMVIB/xLx2UkDxoqpEYxapfBPOU0q9MLefCj4=

— gateway.example/gw-test-1 fPTTJbowDTtqbxGFZd2P1ceotUVrZCt+Nha1AIF63GRH/MLBbcjHvVGOGYTsMQq+YLqdkxdejjQ8E+nxRNZDIonuOAI=
— w1.example/witness sHdRgwAAAABpVbvuAZs/5A6SSUlM1cI/vihWvViAaSmgehJYzFOqxvLMVZexBsBPjiWqqCJjucQcBnScjPHBHSPUBTfZdT+IO2rqBQ==
— w2.example/witness SLeyxAAAAABpVbvv7SOetQTCCwzPI1HkrBBV5RMQLFlW33HuXI2X5iEv1Ph8lNoaBtc/6nYZSrUI15PNtsgO3DzzYNulWLJABn7NDQ==
```

(This is `vectors/tree/checkpoint-13.txt`: the gateway's signature, then two witnesses'.)

- **Line 1, the origin**, is the ledger's **log name**: the `log` of specs/14 §2, one per ledger,
  the same across key rotations, and a new one after a restore from a backup (§8). It MUST contain a `.` and a `/` (a domain the operator controls,
  then a path, as in `gw.example.org/gw-1`), MUST NOT contain a space, a `+` or a control
  character, and MUST NOT be longer than 255 bytes.
- **Line 2** is the tree size in decimal, without leading zeros.
- **Line 3** is the root hash in base64 (RFC 4648 §4, with padding).
- A gateway MUST NOT add extension lines. A verifier MUST refuse a checkpoint that has any.

After an empty line come the signature lines. **The gateway signs the note text with its instance
key**, as an Ed25519 note signature (signature type `0x01` of signed-note): the line is `— `, the
log name, a space, and base64 of the 4-byte key ID followed by the 64-byte signature over the note
text. The key ID is the first four bytes of `SHA-256(log name || 0x0A || 0x01 || public key)`.

The key is the one in force after the head record (the record with `seq` = size − 1), as for a
receipt (specs/01 §7.2); a verifier accepts either key for a checkpoint whose head is a rotation
record, and no other key of the gateway's history: a key that was replaced before the head was
written did not sign its checkpoint. A gateway MUST NOT sign a checkpoint of size 0, and MUST NOT sign two checkpoints of one
log with the same size and different roots: two such checkpoints, both verifying with the instance
key, prove that the gateway showed two different ledgers.

What the instance key signs here cannot be mistaken for anything else it signs: a note text
contains line feeds, which canonical JSON never does and a 64-hex record hash does not, and its
first line is a log name, which no other signed message starts with (specs/15 §2).

**The verifier key.** Witnesses and tools of this ecosystem are configured with a ledger's key as a
signed-note verifier key: `<log name>+<key ID, 8 hex>+<base64(0x01 || public key)>`. It is derived
from the log name and the instance key alone; `oaa_verify.py vkey <log name> <instance key>`
prints it.

## 3. Witnesses

A tree witness is any service that implements [tlog-witness](https://c2sp.org/tlog-witness). It is
run by someone other than the operator, is configured with the verifier key of each ledger it
witnesses (§2), and keeps for each the size and root of the last checkpoint it cosigned. It never
sees a record.

The gateway sends `POST <witness>/add-checkpoint` with the size of the checkpoint the witness
cosigned last (`old <size>`), a **consistency proof** from that size to the new one (§4), an empty
line, and the new checkpoint. The witness:

1. refuses a log it does not witness (404), and a checkpoint that its key for that log did not
   sign (403);
2. refuses an `old` size larger than the checkpoint's (400), and one that is not the size it holds,
   saying which size it holds (409): it never goes back, and a gateway that lost track asks with
   `old 0`;
3. verifies the consistency proof against the root it holds, and refuses a checkpoint whose tree
   does not extend it, or that has the same size and another root (422). **This is the check a
   position witness cannot make**;
4. stores the new size and root, durably and atomically with the check, then answers with its
   **cosignature**: one signature line for the checkpoint.

A cosignature is a C2SP [tlog-cosignature](https://c2sp.org/tlog-cosignature). The Ed25519 form
(signature type `0x04`) is a signature line whose bytes are the key ID, the witness's time as 8
bytes big-endian (seconds), and an Ed25519 signature over

```
cosignature/v1
time <the same time, decimal>
<the checkpoint's note text>
```

It says: at that time, by the witness's own clock, this tree was the latest this witness had
cosigned for the log, and it extended every tree the witness cosigned before. A witness is known
by a name and a key; its verifier key is `<name>+<key ID>+<base64(0x04 || public key)>`.

Rules for the gateway and the operator:

- A gateway SHOULD send a checkpoint to each of its witnesses at least every 300 seconds while its
  ledger grows, and at least once a day while it does not. It MUST check a cosignature before it
  keeps it: the witness's key is the one it pinned, the signature is over exactly the checkpoint it
  sent, and the time is within 300 seconds of its own clock.
- A gateway records a witness's refusal as `witness_refused` (specs/14 §4), with the HTTP status as
  `decision`.
- **Key rotation.** A witness trusts the keys its operator configured. Before a rotation the
  gateway's operator gives each witness the next key's verifier key (the next key is published
  beforehand, specs/01 §7); the witness then accepts checkpoints signed with either, and drops the
  old one afterwards. A key that is committed in advance (specs/01 §7.4) can be given to witnesses
  at the time it is committed.
- An instance key MUST NOT be used as a witness key, and a verifier MUST refuse one that is given
  to it as a witness's. One key is one witness: a cosignature does not name its signer, so a
  verifier MUST NOT count the same key under two names.
- tlog-witness recommends ML-DSA-44 cosignatures (signature type `0x06`) and lets a witness answer
  with several signature lines. **OAA 1.3 counts Ed25519 cosignatures (type `0x04`) only**: a gateway
  pins an Ed25519 verifier key for each witness, and a verifier ignores other signature types, as it
  ignores signatures of keys it does not know. A witness that signs with ML-DSA-44 alone is
  therefore not counted yet; one that signs with both is.
- The posture attestation (specs/02) MAY list these witnesses' verifier keys (§3), as an array of
  strings, in `ledger.tree_witnesses`. `ledger.witnesses` keeps the shape specs/14 §4 gives it and
  names the position witnesses only. Both lists are configuration and are covered by `config_hash`.
- The relying party decides which witnesses it trusts and how many cosignatures it requires. A
  witness run by the operator, or by anyone the operator controls, adds nothing.

A position witness (specs/14) stays valid, and a gateway MAY have both kinds. Their cosignatures
are not interchangeable: a specs/14 cosignature fixes one position; a tree cosignature fixes the
whole history up to its size.

## 4. Proofs

Both proofs are RFC 9162's, a list of at most 63 hashes, and are verified as RFC 9162 §2.1.3.2 and
§2.1.4.2 say.

- An **inclusion proof** shows that the record with a given hash is leaf `seq` of the tree of a
  given size.
- A **consistency proof** shows that the tree of a later size has the tree of an earlier size as
  its first leaves: nothing before was changed, removed or put in another order. From size 0, and
  between a size and itself, the proof is empty (in the second case the roots must be equal).

## 5. What a gateway serves

To anyone, without a credential:

| Request | Answer |
|---|---|
| `GET /v1/tree/checkpoint` | the latest checkpoint as a signed note (`text/plain; charset=utf-8`), with the gateway's signature line and every cosignature it holds for it |
| `GET /v1/tree/inclusion?seq=<n>&size=<m>` | `{"log": <log name>, "seq": n, "size": m, "hash": <hex hash of record n>, "proof": [<hex hashes>]}` |
| `GET /v1/tree/consistency?old=<m>&new=<n>` | `{"log": <log name>, "old": m, "new": n, "proof": [<hex hashes>]}` |

`size` and `new` default to the size of the latest checkpoint. A gateway answers for every `seq`
since 0, including records it has deleted (§6). These answers disclose record hashes and nothing
else. A gateway MAY also publish its tree as [tlog-tiles](https://c2sp.org/tlog-tiles).

**A receipt without the ledger.** A receipt pins a head (`ledger_seq`, `ledger_hash`, specs/03 §4).
Its holder asks for the inclusion proof of that `seq` in the latest cosigned checkpoint and checks:
the receipt verifies; the proof is of exactly that `seq` and hash; the checkpoint is signed by the
gateway and cosigned by witnesses the holder trusts. The holder then knows that the history its
response was governed under is the one the witnesses hold, and has not downloaded a record.
Together with the receipt's `records` count (specs/14 §1), a gateway that later shows a ledger
without that request's records contradicts a tree its witnesses cosigned.

## 6. Retention

A deletion (specs/12) removes records from the front of the ledger and leaves the tree as it was:
sizes and roots do not change, and the gateway keeps the hashes it needs for §4.

A verifier that holds only the retained records cannot hash the deleted leaves. The
`ledger_pruned` record therefore states what stands for them:

| Field | Value |
|---|---|
| `tree_peaks` | the roots, in hex, of the perfect subtrees that cover leaves 0 to `through_seq`, largest first: one for each 1-bit of `through_seq + 1` |

A verifier starts the tree from the `tree_peaks` of the deletion the file starts after (the
`ledger_pruned` record whose `through_seq` is one less than the first record's `seq`), adds the
retained records' hashes, and compares roots as in §7. Peaks that are wrong give roots that agree
with no checkpoint.

A gateway that keeps a tree MUST write `tree_peaks` on every `ledger_pruned` record. A ledger whose
records were deleted before their hashes were kept (under OAA 1.2 or earlier, by a gateway without
a tree) cannot have this tree for its history: it uses position witnesses (specs/14), or the
operator starts a new ledger under a new log name.

## 7. Verifying a ledger against checkpoints

Given a full ledger, checkpoints (from the gateway, from witnesses, or kept by anyone), the pinned
instance key and the witness keys the verifier trusts:

1. Verify the ledger (specs/01 §5).
2. Build the tree, a leaf per record, from seq 0 or from `tree_peaks` (§6), and note the root at
   every size a checkpoint names.
3. For each checkpoint of this log: its gateway signature MUST verify with the instance key in
   force at its head (§2). Each cosignature of a trusted witness MUST verify; signatures of keys
   the verifier does not know are ignored, and a signature line that names a known key and does
   not verify makes the checkpoint invalid.
4. Two checkpoints of the same size with different roots prove a split view. This needs no ledger.
5. The root of the ledger's tree at the checkpoint's size MUST equal the checkpoint's root. A
   ledger shorter than the size was cut short; another root means the ledger was changed after the
   checkpoint was signed.

   Steps 4 and 5 accuse the gateway on the strength of its signature. A checkpoint signed with a
   key the gateway has **since replaced** carries that strength only when a trusted witness
   cosigned it before the rotation record's `ts`: otherwise whoever kept the old private key can
   sign it at any time. A verifier reports such a checkpoint, when it disagrees, as proving
   nothing, and does not fail on it.
6. The head record's `ts` MUST NOT be later than a cosignature's time plus 300 seconds: a record
   cannot be newer than the time a witness already held the tree that contains it.
7. A checkpoint whose size ends inside a deleted part (§6) is counted as before the retained
   ledger: its signatures are checked, its root cannot be.
8. The verifier reports the largest checkpoint that passed and how many trusted witnesses cosigned
   it, and fails when the relying party asked for more.

Without the ledger, a holder of two checkpoints and a consistency proof between them (§5) checks
that the later tree extends the earlier one, as a witness does. Each checkpoint is checked as in
step 3, with the rotation records the verifier was given: signed with the key in force at its head,
which is the pinned key or one that rotation records lead to from it. A checkpoint signed with a
key that was reported compromised (specs/01 §7.5) counts only for a head the operator vouches for,
and only when a trusted witness cosigned it before that rotation.

The reference verifier makes these checks with `oaa_verify.py tree`, `inclusion` and `consistency`.

## 8. A restore from a backup

A ledger restored from a backup (specs/01 §3.1) goes back and continues differently: the tree
forks. Its witnesses refuse the next checkpoint, and that refusal is correct: 409 with the size
they hold, then 400 for as long as the restored tree is smaller than that size, and 422 once it is
not, because it does not extend the tree they cosigned. The gateway records each refusal.

A witness never cosigns a second history under one log name: its cosignature says that every later
one for that name is of a tree at least as large and consistent with it (tlog-cosignature), and
that promise is what a relying party relies on. **The restored ledger therefore continues under a
new log name**, which the operator gives to its witnesses as a new log and publishes with the
gateway's verifier key. The tree under the new name covers the whole restored ledger from `seq` 0.
What the witnesses hold under the old name stays as it is, and stays served.

A verifier checks the ledger against the checkpoints of each name separately. Under the new name
it is an ordinary ledger. Under the old name, a checkpoint that pinned records the restore lost
disagrees with the restored ledger. A verifier accepts that for exactly the checkpoints a
`ledger_restored` record explains: the checkpoint's size reaches past `restored_through_seq` (and
not past `lost_through_seq`, when the record states one), it carries a cosignature of a witness the
verifier trusts, and every such cosignature is older than the `ledger_restored` record. It reports
them as lost in the restore, as it does for receipts (specs/01 §5.4). A checkpoint of the lost
history that no trusted witness dated, or that one cosigned after the restore was recorded, is
explained by nothing and fails: the gateway could have signed it at any time.

## 9. What this proves

With one honest witness among those a relying party trusts:

- a ledger cannot be rewritten, reordered or cut short before the latest cosigned checkpoint, and
  **cannot be shown differently to the witness at different times**, because each cosignature
  required a proof of extension from the one before;
- a record's place in that history can be shown with a few hashes, without the ledger;
- after a key compromise, what was cosigned before it stays fixed (specs/01 §7.5).

It does not prove more than that:

- **A request that was never recorded and whose caller holds no receipt leaves nothing to find.**
  No log structure changes this. What OAA sets against it is the receipt (specs/03) and its count
  of records (specs/14 §1): a caller that requires a receipt holds the gateway's signature either
  on a head that includes its records, or on the statement that there are none.
- Witnesses that all collude with the operator can cosign anything. Two witnesses from different
  organisations are a minimum; the relying party chooses whom it trusts.
- Two witnesses can be shown two different trees. Each tree is then internally consistent, and the
  split shows when their checkpoints of one size are compared (§7 step 4), or when one ledger is
  verified against both. Relying parties and witnesses SHOULD exchange the checkpoints they hold.
- A witness's cosignature dates a tree; it does not judge the records in it.
- A checkpoint is worth what the key that signed it was worth at the time. One signed with a
  retired key that was not destroyed, or with a stolen one, can be made at any time; the
  cosignature of a witness, with the witness's own time, is what tells an old checkpoint from a
  new one (§7, specs/01 §7.5).

## 10. Vectors

`vectors/tree/`: a ledger of 13 records with checkpoints at three sizes cosigned by two witnesses;
inclusion and consistency proofs, valid and invalid; the same ledger rewritten and cut short; a
split view; a cosignature older than the head it covers; a checkpoint signed by another key and
one with an invalid cosignature; a ledger after a deletion with its `tree_peaks`, without them and
with wrong ones; a restored ledger with checkpoints of the old log name (from before the restore,
of the lost history, cosigned too late and not cosigned at all) and of the new one; a ledger across
a key rotation, with checkpoints checked without the ledger and one that the retired key signed
afterwards. `expected.json` states each outcome, the verifier keys of the log and the
witnesses, and two sets of values this repository did not make: the RFC 6962 roots of the
Certificate Transparency test leaves, and the example of c2sp.org/signed-note.

`witness/oaa_witness.py` implements the witness of §3 (`POST /add-checkpoint`), and
`verifier/retention_writer.py` the gateway's side: the tree, checkpoints and proofs.
