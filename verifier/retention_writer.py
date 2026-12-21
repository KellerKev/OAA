# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kevin Keller
"""Reference writer for specs/12 (retention): what a gateway writes and deletes.

Appends records the way a gateway does, including the fields of specs/12 §3 (`tprev_seq`,
`tprev_ts`, `prev_ts`, a `ts` that never decreases), and deletes a prefix the way specs/12 §4 says
(`Writer.prune`), including the one-off rule of §3.1 for a ledger whose start was written before
those fields existed (`append(..., legacy=True)`), and restores from a backup the way specs/01 §3.1
says (`Writer.restore`). The vectors in vectors/retention/ are written
with it; the verifier is oaa_verify.verify_ledger.

OAA 1.3: with `tree=True` the writer keeps the ledger's Merkle tree (specs/16): a deletion states the
tree hashes of what it removes (`tree_peaks`), `Writer.checkpoint` signs the tree as a C2SP
checkpoint, and `Writer.inclusion` and `Writer.consistency` give the proofs a gateway serves. It
commits to its next key (`Writer.commit`) and rotates with the new key's own signature, as
specs/01 §7.4 says. `cosign` is what a witness adds to a checkpoint.
"""
from __future__ import annotations

from oaa_verify import (DAY, GENESIS_PREV, KEY_COMMITTED, LEDGER_PRUNED, LEDGER_RESTORED, NOTE_COSIGNATURE_ED25519,
                        NOTE_ED25519, TENANT_PRUNED, Tree, _b64, checkpoint_text, consistency_proof,
                        cosignature_message, inclusion_proof, key_commitment, note_key_id, possession_message,
                        record_hash)

BASE = {"agent_id": None, "caller": None, "decision": None, "detail": None, "handle": None,
        "on_behalf_of": None, "profile": None, "purpose": None, "req": None, "result": None,
        "role": None, "target": None, "tenant": None}


class PruneRefused(Exception):
    """The writer will not delete: the rule named in the message forbids it."""


def _pub(key) -> bytes:
    from cryptography.hazmat.primitives import serialization
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def sign_note(text: str, name: str, key) -> str:
    """One signature line of a signed note (c2sp.org/signed-note), ed25519."""
    sig = note_key_id(name, NOTE_ED25519, _pub(key)) + key.sign(text.encode("utf-8"))
    return f"\u2014 {name} {_b64(sig)}\n"


def cosign(note: str, witness_key, name: str, ts: int) -> str:
    """The checkpoint with a witness's cosignature line added (c2sp.org/tlog-cosignature)."""
    text = note[:note.rfind("\n\n") + 1]
    sig = (note_key_id(name, NOTE_COSIGNATURE_ED25519, _pub(witness_key)) + ts.to_bytes(8, "big")
           + witness_key.sign(cosignature_message(ts, text)))
    return note + f"\u2014 {name} {_b64(sig)}\n"


# ------------------------------------------------------------------------------ the writer
class Writer:
    """A ledger as a gateway holds it: the records it still has, and the heads it continues."""

    def __init__(self, key, tree: bool = False):
        self.key = key
        self.tree = tree                 # specs/16: keep the Merkle tree and state it on deletion
        self.hashes: list[bytes] = []    # every record's hash since seq 0: kept when records are deleted
        self.committed: str | None = None    # specs/01 §7.4: the commitment the key in use is under
        self.records: list[dict] = []
        self.next_seq = 0
        self.last_hash = GENESIS_PREV
        self.last_ts = 0
        self.heads: dict = {}     # tenant -> (next tseq, hash, seq, ts) of its last record
        self.legacy_written = False
        self.rotations: list[dict] = []           # specs/12 §6: kept, and served, after their part is gone
        self.older_part_end: int | None = None   # specs/12 §3.1: seq of the first record written under §3

    def append(self, ts: int, action: str, tenant: str | None = None, legacy: bool = False,
               forged_ts: bool = False, forged_prev_ts: int | None = None, possessor=None, **fields) -> dict:
        """legacy=True writes as a gateway did before specs/12 §3: no tprev_seq/tprev_ts/prev_ts, and ts
        may step back. The first record written without it after legacy ones marks the older part's end.

        forged_ts=True writes `ts` as given even when it is earlier than the record before it, and
        `forged_prev_ts` writes that value as `prev_ts`: what a dishonest writer does (for vectors)."""
        if legacy:
            if self.older_part_end is not None:
                raise ValueError("a gateway that writes the fields does not go back to not writing them")
            self.legacy_written = True
        else:
            if not forged_ts:
                ts = max(ts, self.last_ts)              # specs/12 §3: ts never decreases
            if self.legacy_written and self.older_part_end is None:
                self.older_part_end = self.next_seq
        rec = dict(BASE, **fields, ts=ts, action=action, tenant=tenant, seq=self.next_seq, prev=self.last_hash)
        if not legacy:
            # specs/01 §2: when the record before this one was written; null on the first record
            prev_ts = None if self.next_seq == 0 else self.last_ts
            rec["prev_ts"] = forged_prev_ts if forged_prev_ts is not None else prev_ts
        if tenant is not None:
            tseq, tprev, pseq, pts = self.heads.get(tenant, (0, GENESIS_PREV, None, None))
            rec.update(tseq=tseq, tprev=tprev)
            if not legacy:
                rec.update(tprev_seq=pseq, tprev_ts=pts)
        if possessor is not None:
            # specs/01 §7.4: the new key signs the whole rotation record, as far as it is written
            rec["possession"] = possessor.sign(possession_message(rec)).hex()
        h = record_hash(rec)
        rec["hash"] = h
        rec["sig"] = self.key.sign(h.encode("ascii")).hex()
        if tenant is not None:
            self.heads[tenant] = (rec["tseq"] + 1, h, rec["seq"], ts)
        self.records.append(rec)
        self.hashes.append(bytes.fromhex(h))
        self.next_seq, self.last_hash, self.last_ts = rec["seq"] + 1, h, ts   # a legacy ts may go back
        return rec

    def rotate(self, ts: int, new_key, old_pub: str, new_pub: str, possess: bool = False,
               next_pub: str | None = None, vouched_through_seq: int | None = None, **fields) -> dict:
        """A key rotation (specs/01 §7): signed with the old key; later records with the new one.
        OAA 1.3 (§7.4): with `possess` the new key signs for itself, `next_pub` commits to the key
        after it, and `vouched_through_seq` reports the old key as compromised (§7.5)."""
        if next_pub is not None:
            fields["next_pubkey_sha256"] = key_commitment(next_pub)
        self.committed = fields.get("next_pubkey_sha256")
        if vouched_through_seq is not None:
            fields.update(compromised=True, vouched_through_seq=vouched_through_seq)
        rec = self.append(ts, "key_rotated", result="ok", decision="rotate", agent_id="operator",
                          possessor=new_key if possess else None,
                          old_pubkey=old_pub, new_pubkey=new_pub, **fields)
        self.rotations.append(rec)
        self.key = new_key
        return rec

    def commit(self, ts: int, next_pub: str) -> dict:
        """specs/01 §7.4: the key in use commits to the key that will replace it."""
        self.committed = self.committed or key_commitment(next_pub)        # the first one stands
        return self.append(ts, KEY_COMMITTED, result="ok", decision="commit", agent_id="operator",
                           pubkey=_pub(self.key).hex(), next_pubkey_sha256=key_commitment(next_pub))

    # -------------------------------------------------------------- the tree (specs/16)
    def tree_root(self, size: int | None = None) -> bytes:
        t = Tree()
        for h in self.hashes[:self.next_seq if size is None else size]:
            t.add(h)
        return t.root()

    def checkpoint(self, origin: str, size: int | None = None, key=None) -> str:
        """The signed checkpoint of the first `size` records (all of them by default)."""
        size = self.next_seq if size is None else size
        text = checkpoint_text(origin, size, self.tree_root(size))
        return text + "\n" + sign_note(text, origin, key or self.key)

    def inclusion(self, origin: str, seq: int, size: int | None = None) -> dict:
        """What GET /v1/tree/inclusion answers (specs/16 §5)."""
        size = self.next_seq if size is None else size
        return {"log": origin, "seq": seq, "size": size, "hash": self.hashes[seq].hex(),
                "proof": [h.hex() for h in inclusion_proof(self.hashes, seq, size)]}

    def consistency(self, origin: str, old: int, new: int | None = None) -> dict:
        """What GET /v1/tree/consistency answers (specs/16 §5)."""
        new = self.next_seq if new is None else new
        return {"log": origin, "old": old, "new": new,
                "proof": [h.hex() for h in consistency_proof(self.hashes, old, new)]}

    def cut_for(self, now: int, retention_days: int) -> int | None:
        """The furthest cut the period allows: the last record that is itself older than the period,
        and, in the older part (where ts may step back), older than the period with all before it."""
        limit = now - retention_days * DAY
        cut = None
        for r in self.records:
            if r["ts"] > limit:
                if self.older_part_end is not None and r["seq"] < self.older_part_end:
                    break                               # nothing in the older part may pass a young record
                continue
            cut = r["seq"]
        return cut

    def prune(self, cut: int, now: int, retention_days: int, carry: bool = True) -> dict:
        """Delete every record with seq < cut (specs/12 §4). The deletion's own records are
        written first; only then are the old ones dropped."""
        first = self.records[0]["seq"]
        if not first < cut <= self.records[-1]["seq"]:
            raise PruneRefused("the cut is outside the records held, or deletes nothing")
        at_cut = self.records[cut - first]
        if max(now, self.last_ts) - at_cut["ts"] < retention_days * DAY:
            raise PruneRefused("the record at the cut is younger than the period")
        gone, kept = self.records[:cut - first], self.records[cut - first:]
        b = self.older_part_end
        older = b is not None and first < b              # specs/12 §3.1: this deletion removes older-part records
        if older:
            if any(r["seq"] < b and max(now, self.last_ts) - r["ts"] < retention_days * DAY for r in gone):
                raise PruneRefused("a record of the older part is younger than the period")
        legacy_kept = [r for r in kept if (r.get("tseq") is not None and "tprev_ts" not in r) or "prev_ts" not in r]
        if legacy_kept and not (older and all(r["seq"] < b for r in legacy_kept)):
            raise PruneRefused("a record from the cut on was written before specs/12 §3 (no prev_ts or tprev fields)")
        extra = {"older_part_end": b} if older else {}
        if self.tree:                    # specs/16 §6: the tree hashes of everything deleted so far
            t = Tree()
            for h in self.hashes[:cut]:
                t.add(h)
            extra["tree_peaks"] = [h.hex() for h in t.peaks()]
        if self.committed and carry:     # specs/01 §7.4: the commitment outlives the record that made it
            extra["next_pubkey_sha256"] = self.committed
        p = self.append(now, LEDGER_PRUNED, result="ok", through_seq=cut - 1, through_hash=gone[-1]["hash"],
                        cut_ts=at_cut["ts"], retention_days=retention_days, records=len(gone), **extra)
        lost: dict = {}
        for r in gone:
            if r.get("tseq") is not None:
                n, _ = lost.get(r["tenant"], (0, None))
                lost[r["tenant"]] = (n + 1, r["tseq"])
        for tenant in sorted(lost):
            n, through_tseq = lost[tenant]
            self.append(now, TENANT_PRUNED, tenant=tenant, result="ok", through_tseq=through_tseq,
                        through_seq=cut - 1, retention_days=retention_days, records=n,
                        **({"older_part": True} if older else {}))
        self.records = self.records[cut - first:]       # only now are the old records dropped
        return p

    def restore(self, through_seq: int, ts: int, lost_through_seq: int | None = None,
                lost_through_hash: str | None = None) -> dict:
        """specs/01 §3.1: the ledger as a backup held it, up to `through_seq`, then the record that says
        so. The records after it are gone; the chains go on from the backup's heads."""
        first = self.records[0]["seq"]
        self.records = self.records[:through_seq - first + 1]
        self.hashes = self.hashes[:through_seq + 1]
        last = self.records[-1]
        self.next_seq, self.last_hash, self.last_ts = last["seq"] + 1, last["hash"], last["ts"]
        self.heads = {}
        for r in self.records:
            if r.get("tseq") is not None:
                self.heads[r["tenant"]] = (r["tseq"] + 1, r["hash"], r["seq"], r["ts"])
        return self.append(ts, LEDGER_RESTORED, result="warn", agent_id="gateway",
                           restored_through_seq=through_seq, lost_through_seq=lost_through_seq,
                           lost_through_hash=lost_through_hash)

    def lines(self, tenant: str | None = None) -> list[str]:
        from oaa_verify import canonical
        return [canonical(r) for r in self.records if tenant is None or r.get("tenant") == tenant]
