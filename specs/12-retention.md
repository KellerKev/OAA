# 12 — Retention: deleting old records

A ledger that grows for ever keeps personal data longer than its purpose needs, and an operator
that deletes from a hash chain without rules destroys what the chain proved. This part lets a
gateway delete records older than a stated period so that three things stay true:

- what remains verifies exactly as before, and is complete from the first record that remains;
- every deletion is itself a signed record, in the ledger and in each affected tenant's own chain;
- deleting a record that was younger than the stated period is detectable, from facts that were
  signed before the deletion.

## 1. The retention period

The operator states the period in the posture attestation, as `audit.retention_days` (specs/02).
Deleting is switched on separately, as `audit.prune`: a gateway deletes nothing unless `prune` is
true and `retention_days` is set. Both are configuration, so `config_hash` changes with them. An
operator can state a period first and switch deletion on later; until then the ledger is simply
longer than its period (§8).

- A gateway MUST NOT delete a record that is younger than `retention_days`.
- While `audit.retention_hold` is true the gateway MUST NOT delete anything (an investigation, a
  dispute, an authority's request). The hold is configuration: setting and lifting it changes
  `config_hash`.
- A hold, and `prune` set to false, also stop a deletion that was recorded and not finished (§4):
  the gateway leaves the ledger as it is, removes nothing and writes none of the deletion's
  records, and says at its start that a deletion is pending. The pending deletion stays on record,
  and a verifier reports it (§5.1 step 1). The next start with `prune` true and no hold completes it.
- The hold covers the operator's copies too (§8): while it is set, the operator deletes nothing
  from the records it copied out of the ledger either.
- A short period is not an error. The gateway states it like any other, and whoever relies on the
  records judges it against the rules that apply to them (the AI Act asks deployers and providers
  of high-risk systems for at least six months, Articles 19 and 26(6)).
- A tenant that must keep its records longer than the operator's period exports its own slice in
  time and keeps it. The slice verifies on its own (specs/01 §5.3).

## 2. What may be deleted

Only a prefix: every record with `seq` below one value, the **cut** `S`. A gateway MUST NOT delete
a record from the middle of the ledger, and MUST NOT delete one tenant's records and keep another's
from the same range.

The record at the cut stays, and it MUST itself be older than the period (§4). Because `ts` never
decreases along the ledger (§3), every record before it is then older as well; and because every
record says in its signed body when the one before it was written (`prev_ts`, §3), a record at the
cut whose `ts` was set back shows it in a record that remains (§5.1, §8).

How the ledger is stored is the gateway's choice, and this part does not depend on it: what is
deleted is a prefix, however the records are kept. A gateway that keeps its ledger in segments
(files that are closed and never change again; the reference gateway closes one per calendar
month) deletes whole segments: the cut is then the first record of the oldest segment it keeps,
and a segment goes only when the first record after it, the record at the cut, is older than the
period. How often to delete is the
operator's choice. Every deletion writes one record per tenant that loses records (§4), so
deleting monthly rather than daily keeps that small, at the price of keeping records up to that
much longer than the period.

## 3. What a gateway writes beforehand

A record cannot be changed once written. What a later verifier needs in order to judge a deletion
therefore has to be in the records from the start:

| Field | On | Meaning |
|---|---|---|
| `tprev_seq` | a record with `tseq` | The `seq` of that tenant's previous record; `null` when `tseq` is 0. |
| `tprev_ts` | a record with `tseq` | The `ts` of that tenant's previous record; `null` when `tseq` is 0. |
| `prev_ts` | every record | The `ts` of the record before it (`seq - 1`); `null` on the record with `seq` 0 (specs/01 §2). |

All three are inside the hashed and signed body. And: a gateway MUST NOT write a record whose `ts`
is less than the `ts` of the record before it. When the host clock steps back, the gateway repeats
the previous `ts` until the clock has caught up. A record **written under this section** is one that
carries `prev_ts`: a gateway that writes `prev_ts` writes the other two fields and keeps the `ts`
rule as well, and a verifier checks all of it (specs/01 §5.1 step 6, §5.3).

A cut MUST lie where every record from the cut on was written under this section, except under the
one-off rule of §3.1.

### 3.1 The older part (a one-off rule)

A ledger begun by a gateway that did not yet write these fields has an **older part**: every record
before the first record written under this section, that is the first record that carries
`prev_ts`. Call that record's `seq` `B`. (A ledger whose tenant records carry `tprev_seq` and
`tprev_ts` from some point on, but whose records carry no `prev_ts` before `B`, has those records in
its older part as well; their tenant fields are checked as usual.) Without a rule
for it, the older part could only go once its youngest record is past the period, and its oldest
records would be kept that much longer than the period states.

So that the period holds for the older part too, a deletion MAY remove records of the older part,
and its cut MAY lie inside it (`S <= B`), when:

1. the gateway reads the `ts` of **every** record of the older part it removes, and none is younger
   than the period. In the older part `ts` was never promised not to decrease, so the age of the
   record at the cut says nothing about the records before it;
2. the `ledger_pruned` record carries `older_part_end: B`, and each `tenant_pruned` record of that
   deletion carries `older_part: true`.

The rule is spent with the first deletion after which no record of the older part remains: every
later deletion follows §2 and §3 alone, and its records MUST NOT carry `older_part_end` or
`older_part`. A ledger begun under this section has no older part and never uses the rule.

What it costs: for the records removed from the older part, the fact that they were older than
the period rests on the gateway's check at the time of the deletion, not on records that remain
(§8). A verifier says so. It cannot be stretched to newer records: a record without `prev_ts` (or
without `tprev_seq` and `tprev_ts`) was signed without it and cannot gain or lose it later, and a
record at or after `B` that lacks them fails (§5.1).

## 4. The records of a deletion

A deletion with cut `S` writes, at the head of the ledger and **before any record is removed**:

**One `ledger_pruned` record** (`tenant` null):

| Field | Value |
|---|---|
| `action` | `ledger_pruned` |
| `through_seq` | `S - 1`: the last record deleted |
| `through_hash` | the `hash` of that record, which is the `prev` of the record at the cut |
| `cut_ts` | the `ts` of the record at the cut |
| `retention_days` | the period in force |
| `records` | how many records this deletion removes |
| `older_part_end` | only while §3.1 applies: `B`, the `seq` of the first record written under §3 |
| `tree_peaks` | OAA 1.3, for a gateway that keeps the ledger's tree (specs/16 §6): the tree hashes that stand for every record deleted so far |
| `next_pubkey_sha256` | OAA 1.3, when the key in use is committed to its successor (specs/01 §7.4): that commitment, so that it outlives the record that made it |

It MUST hold that `ts - cut_ts >= retention_days * 86400`: the record at the cut, and so every
record before it, was older than the period when the deletion was recorded.

**One `tenant_pruned` record for each tenant that loses a record**, on that tenant's chain (it has
`tseq`, `tprev`, `tprev_seq` and `tprev_ts` like any record of the tenant):

| Field | Value |
|---|---|
| `action` | `tenant_pruned` |
| `through_tseq` | the `tseq` of the tenant's last record deleted |
| `through_seq` | the same value as in the `ledger_pruned` record |
| `retention_days` | the period in force |
| `records` | how many of the tenant's records this deletion removes |
| `older_part` | only while §3.1 applies: `true` |

The other fields of both records (`agent_id`, `result`, …) are what the gateway writes on its own
records (`result` is `ok`); a verifier does not judge them.

All of these MUST be on stable storage (specs/01 §3) before the first record is removed. When the
ledger lost records it could not write (specs/01 §3), the `ledger_recovered` record comes first; a
gateway that cannot write it deletes nothing. Every `key_rotated` record in the part to be deleted
MUST be on stable storage outside that part (§6) before the part is removed; a gateway that cannot
make sure of that deletes nothing.

A gateway that stops in between finds, when it starts, a `ledger_pruned` record whose `through_seq`
is not below its first record. Unless a hold is set or `prune` is false (§1), it completes the
deletion before it serves: it first writes the `tenant_pruned` records still missing (the same
`through_seq`, one per tenant that loses a record and has none yet), then removes the records.

A tenant with no record at or after the cut has, after the deletion, exactly one: its
`tenant_pruned` record. That record carries the tenant's chain forward, so the gateway finds the
tenant's head in the ledger as before. When a later deletion would remove it, the gateway writes
the next one first. A tenant that stays silent therefore costs one record per period.

## 5. Verifying

### 5.1 A full ledger that starts after a deletion

A file whose first record has `seq = S > 0` is verified as specs/01 §5.1 from `S` on, with these
additions, checked in this order (step 1 before the records are replayed, so a file with no
`ledger_pruned` record for its start fails naming that start):

1. The file MUST contain a `ledger_pruned` record with `through_seq = S - 1` and `tenant` null.
   Call it `P`. A
   `ledger_pruned` record whose `through_seq` is `S` or more states a deletion that was not carried
   out yet (the gateway stopped in between, §4): the verifier reports it and judges the file by
   `P`. In a file that starts at `seq` 0, every `ledger_pruned` record is of that kind.
2. The first record's `prev` MUST equal `P.through_hash`, and its `ts` MUST equal `P.cut_ts`.
3. `P.ts - P.cut_ts >= P.retention_days * 86400`. The records before the cut are older still:
   where the first record carries `prev_ts`, specs/01 §5.1 step 6 has checked that it is not
   greater than the first record's `ts`, and that the `ts` never steps back from there on.
4. For each tenant, take its first record in the file, `R`, with `tseq = j`:
   - `j = 0`: `tprev` is 64 zeros, as before;
   - `j > 0`: the file MUST contain a `tenant_pruned` record `Q` of that tenant with
     `through_tseq = j - 1`. Then `Q.through_seq <= P.through_seq` (no tenant's deletion reaches
     past the ledger's), `R.tprev_seq <= Q.through_seq` (the record before `R` was inside the
     deleted range) and `Q.ts - R.tprev_ts >= Q.retention_days * 86400` (it was older than the
     period). `R` may be `Q` itself.
   - A first record with `j > 0` that lacks `tprev_seq` and `tprev_ts` fails: completeness cannot
     be established for that tenant. The exception is §3.1: when the record lies before `B` and `Q`
     carries `older_part: true`, the tenant passes on `Q` with `Q.through_seq <= P.through_seq`, and
     the verifier reports that the age of the records deleted before it rests on the gateway's
     check.
5. From each tenant's first record on, its chain runs without a gap, as before.
6. The older part (§3.1), when a `ledger_pruned` record in the file names one:
   - every `ledger_pruned` record that names it names the same `B`, and `B` is below that
     record's own `seq`;
   - a `ledger_pruned` record with `through_seq < B` names it (it removed records of the older
     part); once one has been recorded without it, no later one names it;
   - every record at or after `B` carries `prev_ts`, and every one of them that has a `tseq`
     carries `tprev_seq` and `tprev_ts`;
   - when the file's first record lacks `prev_ts`, the older part is still in the file and `B` is
     the `seq` of the first record that carries it: a `ledger_pruned` record that names another
     `B` fails.

A file from which more was removed than any `ledger_pruned` record states fails at step 1.

### 5.2 A tenant's slice

In tenant mode (specs/01 §5.3) a slice that starts at `tseq = j > 0` is **complete since the
deletion** when it contains that tenant's `tenant_pruned` record `Q` with `through_tseq = j - 1`
and step 4 of §5.1 holds. The tenant needs nothing outside its own slice for this. The verifier
reports the first `tseq`, the date of the deletion and the period.

When the slice's first record lacks `tprev_seq` and `tprev_ts`, `Q` MUST carry `older_part: true`
(§3.1); the verifier then reports that the age of the records deleted before it rests on the
gateway's check.

Without such a record, a slice that starts at `tseq > 0` is what it was before this part: a slice
that begins later, whose start proves nothing.

A tenant cannot see the ledger's cut, so in tenant mode a statement is checked against the period
and not against the cut: a slice that lacks a record which was older than the period, under a
statement that says so, passes. The full ledger does not (§5.1 step 4).

### 5.3 Receipts

A receipt whose `ledger_seq` is below the first record of the file pins a head that was deleted.
A verifier MUST report it as "before the retained ledger" and MUST NOT count it as a contradiction.
Receipts at or after the first record are checked as before (specs/03 §4), and so are the tenant
heads they pin.

## 6. Key rotation records

A verifier that pinned an earlier key needs the rotation records to reach the current one
(specs/01 §7). A gateway MUST keep every `key_rotated` record outside the part it deletes and go on
serving all of them at `GET /v1/instance-keys`. The verifier of a ledger that starts after a
rotation takes them from there, as the verifier of a slice does (specs/01 §7.2). The same holds for
its `key_committed` records (specs/01 §7.4).

## 7. The posture

The posture attestation (specs/02 §1) says how far back the ledger reaches and what the operator
has set:

- `ledger.first_seq`: the `seq` of the first record the gateway still holds, 0 while nothing was
  deleted;
- `audit.prune`: whether deletion is switched on (§1);
- `audit.retention_hold`: whether a hold stops it (§1).

`prune` and `retention_hold` are configuration and covered by `config_hash`; `first_seq` is not.

## 8. What this proves, and what it does not

It proves that the records in the file are complete from the cut on; that a deletion was recorded
when `P` says, under the period `P` names; and that the records it removed were older than that
period. The last point does not rest on the deletion's own claim: `cut_ts`, `prev_ts` and
`tprev_ts` are inside records that are still in the file. They were signed, and pinned by receipts,
before the deletion happened. An operator that decides after the fact to delete a young record has
to rewrite a record that remains, and that contradicts every receipt issued after it (specs/01
§5.4).

An operator that plans it while writing, by setting a record's `ts` back so that the record can
later serve as an old cut, has to set that record's `prev_ts` back as well, or the record shows the
step back itself (specs/01 §5.1 step 6). A `prev_ts` set back contradicts the record before it, and
does so for as long as that record exists: any verification of the full ledger before the deletion,
and anyone who holds a copy of that record (an export, a tenant's slice, a control plane's copy),
shows it. The same holds for a tenant's `tprev_ts`. What a verifier given only the file after the
deletion cannot catch is a gateway that wrote a false `ts` and a false `prev_ts` together and that
nobody checked before the deletion; a relying party that checks the full ledger, or keeps the
slices it exports, closes that gap.

Where the older part went in a deletion that does not name it (a gateway that breaks §3.1 rule 2),
a verifier given only the file after it cannot tell: once the older part is gone, nothing that
remains shows where it ended. What was removed from it rests, as under §3.1, on the gateway's check.

The one exception is the older part of §3.1: what was removed from it was older than the period
because the gateway checked each record, not because a remaining record shows it. Anyone who holds
a copy of the older part from before the deletion (an export, a receipt-pinned slice) can check
that its `ts` never stepped back, and the verifier names every tenant for which this applies.

It does not prove that the deleted records are gone. Copies exist wherever records were exported
to: a control plane that ingests them, backups, a tenant's own exports. An operator that states a
period MUST apply it to its own copies once `prune` is true (it MAY do so earlier: a copy may be
shorter than the ledger, never longer than the period), and SHOULD say how long its backups live.
A hold (§1) applies to those copies as well.

It does not prove that the operator deleted on time. A ledger that is longer than its period
verifies; the posture's `first_seq` and the first record's `ts` show how far back it reaches.

## 9. Open points

- **Erasing one tenant's records early** (an account that closes, an erasure request) is not
  covered: it would remove records from the middle. One way is a stub that keeps `seq`, `hash` and
  `sig` and drops the body, so that the chain still links; whether a bare hash and signature of a
  record about a person is acceptable to keep needs a legal view first.
- **A tenant that no longer exists** still gets a `tenant_pruned` record each period once its
  last record is deleted. The control plane would have to say that a tenant is closed (specs/10)
  for the gateway to stop; specs/10 has no such statement yet.

## 10. Vectors

`vectors/retention/` (written by `vectors/make_vectors.py` with the reference writer
`verifier/retention_writer.py`, signed with a test-only key; `expected.json` states the outcome of
each case):

| File | Case | Outcome |
|---|---|---|
| `ledger.jsonl` | three tenants over 400 days: A every 10 days, B only in the first 50, C from day 300 | full: verifies, nothing deleted |
| `pruned-once.jsonl` | the same after one deletion under a 180-day period | full: verifies from its first `seq`; as a slice too |
| `pruned-twice.jsonl` | after a second deletion 30 days later | full: verifies; judged by the newer deletion |
| `tenant-A-once.jsonl`, `tenant-A-twice.jsonl` | A's slice after each deletion | tenant: complete since the deletion |
| `tenant-C-once.jsonl` | C, which began after the cut | tenant: complete from `tseq` 0 |
| `tenant-B-twice.jsonl` | B, silent across both deletions | tenant: one record, its `tenant_pruned` |
| `cut-too-far.jsonl` | one more record removed than `ledger_pruned` states | full: fails, "more was removed than was recorded" |
| `pending.jsonl` | a deletion recorded and not carried out | full: verifies, with a note |
| `tenant-A-hides-young.jsonl` | A's slice signed again, its `tenant_pruned` claiming a record younger than the period | tenant: fails, "younger than the period"; as a slice it verifies |
| `no-tprev.jsonl` | a tenant's first remaining record without `tprev_seq`/`tprev_ts`, signed again | full: fails |
| `rotated-pruned.jsonl`, `rotated-instance-keys.json` | a key rotation inside the deleted part, served at `/v1/instance-keys` (§6) | full, first key pinned: verifies with the served rotations, fails without them |
| `older-part.jsonl` | 200 days written before the §3 fields, then a start and 200 days with them | full: verifies |
| `older-part-inside.jsonl`, `older-part-inside-tenant-B.jsonl` | a deletion that cuts inside the older part (§3.1), and B's slice | full and tenant: verify, with the §3.1 note |
| `older-part-past.jsonl` | monthly deletions through the older part and past it | full: verifies, no note (the rule is spent) |
| `older-part-clock-ahead.jsonl` | the old clock ran 30 days ahead once; the gateway stopped its cut before that record | full: verifies |
| `older-part-end-late.jsonl` | an `older_part_end` after its own record | full: fails |
| `older-part-unnamed.jsonl` | a deletion inside the older part that does not name it | full: fails |
| `ts-backdated.jsonl` | a record whose `ts` was set back 500 days, before any deletion | full: fails, "steps back" |
| `ts-backdated-cut.jsonl` | the same record, then used as the cut of a deletion under the period | full: fails, "steps back" |
| `prev-ts-false.jsonl` | a record whose `prev_ts` does not name the `ts` of the record before it | full: fails |
| `prev-ts-dropped.jsonl` | a record without `prev_ts` after records that carry it | full: fails |
| `restored.jsonl` | a ledger restored from a backup: a `ledger_restored` record, then new records under the same `seq`s as the lost ones | full: verifies, with a note |

Receipts: one pins a record of A that the first deletion removed, one a record that remains.
Against the full ledger both match; against `pruned-once.jsonl` and A's slice of it, one matches
and one is "before the retained ledger" (§5.3); against `cut-too-far.jsonl` the ledger fails.
Against `restored.jsonl` (`restored_receipts`): a receipt issued before the restore that pinned a
lost record is "lost in the restore" (specs/01 §5.4), one issued after the restore matches, and one
issued before the restore that pinned a record beyond `lost_through_seq` is a contradiction.

`verifier/tests/test_retention.py` runs the same rules against ledgers the reference writer builds
and prunes, including the forgeries an operator holding the key could try.
