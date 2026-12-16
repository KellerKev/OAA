# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kevin Keller
"""specs/12 (retention): the verifier against ledgers the reference writer wrote and pruned."""
import hashlib
import json
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import oaa_verify as mv  # noqa: E402
import retention_writer as rd  # noqa: E402

KEY = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"oaa draft vector: retention").digest())
PUB = KEY.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


def verify(lines, pub, tenant=None):
    return mv.verify_ledger(lines, pub, tenant=tenant)


T0 = 1767225600          # 2026-01-01
DAY = rd.DAY
PERIOD = 180


def day(n: int) -> int:
    return T0 + n * DAY


def fill(w: rd.Writer, first_day: int, last_day: int) -> None:
    """Tenant A calls every 10 days; B only in the first 50 days, then never again; C from day 300;
    the gateway's own records (no tenant) every 30 days."""
    for d in range(first_day, last_day + 1):
        if d % 30 == 0:
            w.append(day(d), "profiles_updated", result="ok", decision="resolver")
        if d % 10 == 0:
            w.append(day(d), "inference_allowed", tenant="A", result="ok", decision="allow")
        if d <= 50 and d % 10 == 5:
            w.append(day(d), "policy_block", tenant="B", result="deny", decision="injection")
        if d >= 300 and d % 10 == 3:
            w.append(day(d), "inference_allowed", tenant="C", result="ok", decision="allow")


@pytest.fixture()
def once():
    """400 days of records, then one deletion under a 180-day period."""
    w = rd.Writer(KEY)
    fill(w, 0, 400)
    w.prune(w.cut_for(day(400), PERIOD), day(400), PERIOD)
    return w


def resign(rec: dict) -> dict:
    """What an operator holding the key can do: change a record and sign it again."""
    rec = {k: v for k, v in rec.items() if k not in ("hash", "sig")}
    rec["hash"] = mv.record_hash(rec)
    rec["sig"] = KEY.sign(rec["hash"].encode("ascii")).hex()
    return rec


def relink(records: list) -> list:
    """Sign a whole list again so that it chains: prev, and each tenant's tprev, follow the new hashes."""
    out, heads = [], {}
    for r in records:
        r = dict(r)
        if out:
            r["prev"] = out[-1]["hash"]
        t = r.get("tenant")
        if t is not None and t in heads:
            r["tprev"] = heads[t]
        r = resign(r)
        if t is not None:
            heads[t] = r["hash"]
        out.append(r)
    return out


def lines_of(records) -> list:
    return [mv.canonical(r) for r in records]


def test_an_unpruned_ledger_is_a_1_0_ledger_with_three_more_fields():
    w = rd.Writer(KEY)
    fill(w, 0, 60)
    assert mv.verify_ledger(w.lines(), PUB).ok                   # the 1.0 verifier is not disturbed
    r = verify(w.lines(), PUB)
    assert r.ok and r.first_seq == 0 and r.pruned is None
    a = [x for x in w.records if x["tenant"] == "A"]
    assert a[0]["tprev_seq"] is None and a[0]["tprev_ts"] is None
    assert (a[1]["tprev_seq"], a[1]["tprev_ts"]) == (a[0]["seq"], a[0]["ts"])


def test_the_clock_stepping_back_does_not_move_ts_back():
    w = rd.Writer(KEY)
    w.append(day(5), "x")
    assert w.append(day(4), "x")["ts"] == day(5)


def test_after_a_deletion_the_rest_verifies_and_is_complete(once):
    r = verify(once.lines(), PUB)
    assert r.ok, r.error
    assert r.first_seq > 0 and r.pruned == (day(400), PERIOD)
    first = once.records[0]
    assert day(400) - first["ts"] >= PERIOD * DAY                # the record at the cut is itself old enough
    # without the deletion's record the same file is a ledger whose start is missing
    bare = [ln for ln in once.lines() if rd.LEDGER_PRUNED not in ln]
    assert "more was removed than was recorded" in verify(bare, PUB).error
    assert mv.verify_ledger(once.lines(), PUB, allow_gaps=True).ok           # as a slice it is just a slice


def test_every_tenant_that_lost_records_has_a_statement_in_its_own_chain(once):
    q = {r["tenant"]: r for r in once.records if r["action"] == rd.TENANT_PRUNED}
    assert set(q) == {"A", "B"}                                  # C began after the cut and lost nothing
    assert q["B"]["records"] == 5 and q["B"]["through_tseq"] == 4
    # A's slice: complete since the deletion, proven from the slice alone
    r = verify(once.lines("A"), PUB, tenant="A")
    assert r.ok, r.error
    assert r.tenant_range[0] == q["A"]["through_tseq"] + 1 and r.pruned == (day(400), PERIOD)
    # C never lost a record: complete from tseq 0
    r = verify(once.lines("C"), PUB, tenant="C")
    assert r.ok and r.tenant_range[0] == 0 and r.pruned is None


def test_a_silent_tenant_keeps_its_chain_through_its_statement(once):
    b = [r for r in once.records if r["tenant"] == "B"]
    assert len(b) == 1 and b[0]["action"] == rd.TENANT_PRUNED    # all that is left of B
    assert verify(once.lines("B"), PUB, tenant="B").ok
    # B calls again a year later: its chain goes on from the statement
    nxt = once.append(day(700), "inference_allowed", tenant="B", result="ok")
    assert (nxt["tseq"], nxt["tprev"], nxt["tprev_seq"]) == (b[0]["tseq"] + 1, b[0]["hash"], b[0]["seq"])
    assert verify(once.lines(), PUB).ok


def test_a_second_deletion_carries_the_silent_tenant_forward(once):
    fill(once, 401, 600)
    once.prune(once.cut_for(day(600), PERIOD), day(600), PERIOD)
    r = verify(once.lines(), PUB)
    assert r.ok, r.error
    assert r.pruned == (day(600), PERIOD)
    b = [x for x in once.records if x["tenant"] == "B"]
    assert len(b) == 1 and b[0]["through_tseq"] == 5            # the first statement was deleted, a new one stands
    for t in "ABC":
        assert verify(once.lines(t), PUB, tenant=t).ok


def test_the_writer_refuses_to_delete_what_is_younger_than_the_period():
    w = rd.Writer(KEY)
    fill(w, 0, 400)
    young = next(r["seq"] for r in w.records if r["ts"] > day(400) - PERIOD * DAY)
    with pytest.raises(rd.PruneRefused):
        w.prune(young, day(400), PERIOD)
    assert w.records[0]["seq"] == 0                              # and nothing was written or dropped
    assert not any(r["action"] == rd.LEDGER_PRUNED for r in w.records)


def test_removing_more_than_was_recorded_is_found(once):
    r = verify(once.lines()[1:], PUB)
    assert not r.ok and "more was removed than was recorded" in r.error


def test_a_record_left_out_after_the_cut_is_found(once):
    recs = list(once.records)
    victim = next(i for i, r in enumerate(recs) if r["tenant"] == "A" and i > 3)
    r = verify(lines_of(recs[:victim] + recs[victim + 1:]), PUB)
    assert not r.ok and "!= expected" in r.error


def test_a_deletion_recorded_with_too_short_an_age_is_found():
    """An operator holding the key writes a ledger_pruned record whose cut is too young."""
    w = rd.Writer(KEY)
    fill(w, 0, 400)
    cut = next(r["seq"] for r in w.records if r["ts"] > day(400) - 30 * DAY)      # 30 days old, not 180
    gone, kept = w.records[:cut], w.records[cut:]
    w.append(day(400), rd.LEDGER_PRUNED, result="ok", through_seq=cut - 1, through_hash=gone[-1]["hash"],
             cut_ts=kept[0]["ts"], retention_days=PERIOD, records=len(gone))
    r = verify(lines_of(w.records[cut:]), PUB)
    assert not r.ok and "younger than the period" in r.error
    # lying about cut_ts instead does not help: it is the ts of a record that is still there
    w2 = rd.Writer(KEY)
    fill(w2, 0, 400)
    w2.append(day(400), rd.LEDGER_PRUNED, result="ok", through_seq=cut - 1, through_hash=w2.records[cut - 1]["hash"],
              cut_ts=day(100), retention_days=PERIOD, records=cut)
    r = verify(lines_of(w2.records[cut:]), PUB)
    assert not r.ok and "not the record the deletion names" in r.error


def test_hiding_a_tenants_young_record_behind_its_statement_is_found(once):
    """After an honest deletion the operator drops tenant A's first two remaining records (the second
    is younger than the period) and rewrites A's tenant_pruned record to claim the deletion reached
    that far. Everything is signed again and chains. What gives it away is inside A's next record,
    written long before: where and when its predecessor was."""
    recs = list(once.records)
    mine = [k for k, r in enumerate(recs) if r["tenant"] == "A"]
    old, young = recs[mine[0]], recs[mine[1]]
    assert day(400) - old["ts"] >= PERIOD * DAY > day(400) - young["ts"]
    recs = [r for k, r in enumerate(recs) if k not in mine[:2]]
    for k, r in enumerate(recs):
        if r["action"] == rd.TENANT_PRUNED and r["tenant"] == "A":
            recs[k] = dict(r, through_tseq=young["tseq"], records=r["records"] + 2)
    # A's own slice, signed again by the operator: every hash and signature is good
    a_slice = relink([r for r in recs if r["tenant"] == "A"])
    assert mv.verify_ledger(lines_of(a_slice), PUB, allow_gaps=True).ok      # hashes, signatures, links: good
    r = verify(lines_of(a_slice), PUB, tenant="A")
    assert not r.ok and "after the deletion's cut" in r.error
    # and when the operator also moves the statement's cut past the hidden record, its age gives it away
    for k, x in enumerate(a_slice):
        if x["action"] == rd.TENANT_PRUNED:
            a_slice[k] = dict(x, through_seq=young["seq"])
    a_slice = relink(a_slice)
    r = verify(lines_of(a_slice), PUB, tenant="A")
    assert not r.ok and "younger than the period" in r.error


def test_a_tenant_record_that_was_old_enough_may_go_with_the_statement(once):
    """The record at the cut stays in the ledger as its anchor, but it is older than the period. A
    tenant's slice that lacks it, with a statement that says so, is not a slice that hides anything."""
    recs = list(once.records)
    first = next(k for k, r in enumerate(recs) if r["tenant"] == "A")
    assert day(400) - recs[first]["ts"] >= PERIOD * DAY
    hidden = recs.pop(first)
    for k, r in enumerate(recs):
        if r["action"] == rd.TENANT_PRUNED and r["tenant"] == "A":
            recs[k] = dict(r, through_tseq=hidden["tseq"], through_seq=hidden["seq"])
    a_slice = relink([r for r in recs if r["tenant"] == "A"])
    assert verify(lines_of(a_slice), PUB, tenant="A").ok


def test_a_first_record_without_the_fields_cannot_prove_completeness():
    w = rd.Writer(KEY)
    fill(w, 0, 400)
    for r in w.records[:200]:                                   # an older part, written before the fields existed
        r.pop("tprev_seq", None)
        r.pop("tprev_ts", None)
    w.records = relink(w.records)
    w.last_hash = w.records[-1]["hash"]
    for t in w.heads:
        last = [r for r in w.records if r["tenant"] == t][-1]
        w.heads[t] = (last["tseq"] + 1, last["hash"], last["seq"], last["ts"])
    with pytest.raises(rd.PruneRefused):                        # the writer will not cut inside that part
        w.prune(w.cut_for(day(400), PERIOD), day(400), PERIOD)


def test_the_retention_records_are_ordinary_records():
    """ledger_pruned and tenant_pruned are plain decision records: a 1.0 verifier reads them."""
    w = rd.Writer(KEY)
    fill(w, 0, 400)
    w.prune(w.cut_for(day(400), PERIOD), day(400), PERIOD)
    p = next(r for r in w.records if r["action"] == rd.LEDGER_PRUNED)
    assert p["tenant"] is None and "tseq" not in p
    assert json.loads(mv.canonical(p))["through_seq"] == w.records[0]["seq"] - 1


# ---------------------------------------------------------------- specs/12 §3.1: the older part
def older_ledger(last_day: int = 400, ahead: int = 0) -> rd.Writer:
    """Days 0-199 written by a gateway before the fields existed, then a gateway_started record and
    days 200 on with them. On day 20 the old gateway's clock ran `ahead` days ahead, once."""
    w = rd.Writer(KEY)
    for d in range(0, 200):
        ts = day(d + ahead) if d == 20 else day(d)
        if d % 10 == 0:
            w.append(ts, "inference_allowed", tenant="A", legacy=True, result="ok", decision="allow")
        if d % 10 == 5:
            w.append(ts, "policy_block", tenant="B", legacy=True, result="deny", decision="injection")
    w.append(day(200), "gateway_started", result="ok", agent_id="gateway")
    grow(w, 200, last_day)
    return w


def grow(w: rd.Writer, first_day: int, last_day: int) -> None:
    for d in range(first_day, last_day + 1):
        if d % 10 == 0:
            w.append(day(d), "inference_allowed", tenant="A", result="ok", decision="allow")


def test_monthly_deletions_may_start_inside_the_older_part():
    w = older_ledger(250)
    b = w.older_part_end
    w.prune(w.cut_for(day(250), PERIOD), day(250), PERIOD)      # 70 days into the older part
    assert w.records[0]["seq"] < b
    p = next(r for r in w.records if r["action"] == rd.LEDGER_PRUNED)
    assert p["older_part_end"] == b
    assert all(r["older_part"] is True for r in w.records if r["action"] == rd.TENANT_PRUNED)
    rep = verify(w.lines(), PUB)
    assert rep.ok, rep.error
    assert any("rests on the gateway's check" in n for n in rep.notes)
    for t in ("A", "B"):
        rep = verify(w.lines(t), PUB, tenant=t)
        assert rep.ok, (t, rep.error)
        assert rep.notes


def test_the_rule_is_spent_once_the_older_part_is_gone():
    w = older_ledger(250)
    last = 250
    for now in (250, 280, 310, 340, 370, 400, 430):
        grow(w, last + 1, now)
        last = now
        w.prune(w.cut_for(day(now), PERIOD), day(now), PERIOD)
        rep = verify(w.lines(), PUB)
        assert rep.ok, (now, rep.error)
    assert w.records[0]["seq"] > w.older_part_end
    assert "older_part_end" not in [r for r in w.records if r["action"] == rd.LEDGER_PRUNED][-1]
    assert not rep.notes                                        # from here on, the age is proven by what remains
    assert verify(w.lines("A"), PUB, tenant="A").ok


def test_in_the_older_part_every_deleted_record_is_checked_not_only_the_one_at_the_cut():
    w = older_ledger(215, ahead=30)                             # a record from day 20 says day 50
    young = next(r for r in w.records if r["ts"] == day(50) and r["seq"] < 10)
    cut = w.cut_for(day(215), PERIOD)
    assert cut <= young["seq"]                                  # the cut stops at the record that looks young
    with pytest.raises(rd.PruneRefused, match="older part is younger"):
        w.prune(young["seq"] + 2, day(215), PERIOD)
    w.prune(cut, day(215), PERIOD)
    assert verify(w.lines(), PUB).ok


def test_a_cut_past_the_boundary_also_checks_the_older_records_it_removes():
    w = older_ledger(390, ahead=280)                            # a record from day 20 says day 300
    at_cut = w.older_part_end + 2
    assert day(390) - w.records[at_cut]["ts"] >= PERIOD * DAY  # the record at the cut is old enough ...
    with pytest.raises(rd.PruneRefused, match="older part is younger"):
        w.prune(at_cut, day(390), PERIOD)                       # ... but one it would remove is not


def test_naming_the_older_part_does_not_excuse_a_record_that_has_the_fields():
    """The exemption covers only records that lack the fields; those were signed before the fields
    existed and cannot be made so later. A record with them is checked as always."""
    w = older_ledger(250)
    w.prune(w.cut_for(day(250), PERIOD), day(250), PERIOD)
    b = w.older_part_end
    recs = [dict(r) for r in w.records]
    # claim the older part ends later than it does, so that records with the fields fall inside it
    for r in recs:
        if r["action"] == rd.LEDGER_PRUNED:
            r["older_part_end"] = r["seq"] + 5
    rep = verify(lines_of(relink(recs)), PUB)
    assert not rep.ok and "ends after the record itself" in rep.error
    for r in recs:
        if r["action"] == rd.LEDGER_PRUNED:
            r["older_part_end"] = b
    assert verify(lines_of(relink(recs)), PUB).ok


def test_a_record_after_the_older_part_without_the_fields_is_found():
    w = older_ledger(250)
    w.prune(w.cut_for(day(250), PERIOD), day(250), PERIOD)
    recs = [dict(r) for r in w.records]
    victim = next(r for r in recs if r["seq"] > w.older_part_end and r.get("tseq") is not None
                  and r["action"] != rd.TENANT_PRUNED)
    victim.pop("tprev_seq"), victim.pop("tprev_ts")
    rep = verify(lines_of(relink(recs)), PUB)
    assert not rep.ok and "after the older part" in rep.error


def test_a_deletion_inside_the_older_part_that_does_not_say_so_is_found():
    w = older_ledger(250)
    w.prune(w.cut_for(day(250), PERIOD), day(250), PERIOD)
    grow(w, 251, 280)
    w.prune(w.cut_for(day(280), PERIOD), day(280), PERIOD)
    recs = [dict(r) for r in w.records]
    later = [r for r in recs if r["action"] == rd.LEDGER_PRUNED][-1]
    assert later["through_seq"] < w.older_part_end
    later.pop("older_part_end")
    rep = verify(lines_of(relink(recs)), PUB)
    assert not rep.ok and "does not say so" in rep.error


def test_a_tenant_record_without_the_fields_is_not_excused_unless_its_statement_says_older_part():
    w = older_ledger(250)
    w.prune(w.cut_for(day(250), PERIOD), day(250), PERIOD)
    recs = [dict(r) for r in w.records]
    for r in recs:
        if r["action"] == rd.TENANT_PRUNED:
            r.pop("older_part")
    forged = relink(recs)
    assert not verify(lines_of(forged), PUB).ok
    assert not verify(lines_of([r for r in forged if r["tenant"] == "B"]), PUB, tenant="B").ok


# ----------------------------------------------------------------------- prev_ts (specs/01 §5.1 step 6)
def own_records(w: rd.Writer, first_day: int, last_day: int) -> None:
    """The gateway's own records: no tenant, so no tenant chain can vouch for their ts."""
    for d in range(first_day, last_day + 1):
        w.append(day(d), "config_changed", result="ok", detail=f"config_hash={d:064x} prior=none cause=reload")


def test_every_record_names_the_ts_of_the_one_before():
    w = rd.Writer(KEY)
    fill(w, 0, 40)
    assert w.records[0]["prev_ts"] is None
    assert all(b["prev_ts"] == a["ts"] for a, b in zip(w.records, w.records[1:]))
    assert verify(w.lines(), PUB).ok


def test_a_backdated_record_cannot_serve_as_an_old_cut():
    """A deletion whose cut record was dated back: 21 records over 20 days, one dated 500 days back,
    then a deletion that cuts at it under a 400-day period. Without prev_ts this verified; now the cut
    record shows itself."""
    w = rd.Writer(KEY)
    own_records(w, 0, 20)
    forged = w.append(day(20) - 500 * DAY, "config_changed", result="ok", forged_ts=True)
    own_records(w, 21, 21)
    r = verify(w.lines(), PUB)
    assert not r.ok and "ts steps back" in r.error
    w.prune(forged["seq"], day(25), 400)          # the writer itself is fooled: the cut looks old
    assert w.records[0] is forged
    r = verify(w.lines(), PUB)
    assert not r.ok and "ts steps back" in r.error, r.error
    r = mv.verify_ledger(w.lines(), PUB, allow_gaps=True)
    assert not r.ok and "ts steps back" in r.error


def test_a_false_prev_ts_is_seen_while_the_record_before_it_exists():
    """specs/12 §8: a writer that sets ts and prev_ts back together contradicts the record before
    it; a full verification before the deletion, or a copy of that record, shows it. After the
    deletion, from the file alone, it does not (the limit §8 states)."""
    w = rd.Writer(KEY)
    own_records(w, 0, 20)
    back = day(20) - 500 * DAY
    forged = w.append(back, "config_changed", result="ok", forged_ts=True, forged_prev_ts=back - 60)
    own_records(w, 21, 21)
    r = verify(w.lines(), PUB)
    assert not r.ok and "prev_ts does not name" in r.error
    before = list(w.records)
    w.prune(forged["seq"], day(25), 400)
    assert verify(w.lines(), PUB).ok              # the file alone cannot tell
    # whoever kept the record before the cut (an export, a copy) can
    held = [before[forged["seq"] - 1]] + w.records
    r = mv.verify_ledger([mv.canonical(x) for x in held], PUB, allow_gaps=True)
    assert not r.ok and "prev_ts does not name" in r.error


def test_tprev_ts_is_never_later_than_the_record():
    w = rd.Writer(KEY)
    fill(w, 0, 30)
    recs = [dict(r) for r in w.records]
    k = [i for i, r in enumerate(recs) if r["tenant"] == "A"][2]
    recs[k]["tprev_ts"] = recs[k]["ts"] + 1
    r = mv.verify_ledger(lines_of(relink(recs)), PUB, allow_gaps=True)
    assert not r.ok and "tprev_ts is later" in r.error, r.error


def test_prev_ts_is_null_only_on_the_first_record():
    w = rd.Writer(KEY)
    own_records(w, 0, 3)
    recs = [dict(r) for r in w.records]
    recs[2]["prev_ts"] = None
    r = verify(lines_of(relink(recs)), PUB)
    assert not r.ok and "prev_ts" in r.error


def test_the_first_record_with_prev_ts_is_where_the_older_part_ends():
    w = rd.Writer(KEY)
    for d in range(0, 200):
        if d % 10 == 0:
            w.append(day(d), "inference_allowed", tenant="A", legacy=True)
    fill(w, 200, 250)
    w.prune(w.cut_for(day(250), PERIOD), day(250), PERIOD)
    assert verify(w.lines(), PUB).ok
    recs = [dict(r) for r in w.records]
    p = next(r for r in recs if r["action"] == mv.LEDGER_PRUNED)
    p["older_part_end"] += 1
    r = verify(lines_of(relink(recs)), PUB)
    assert not r.ok and "first record with prev_ts" in r.error, r.error


def test_a_deletion_record_names_no_tenant(once):
    recs = [dict(r) for r in once.records]
    p = next(r for r in recs if r["action"] == mv.LEDGER_PRUNED)
    p["tenant"] = "A"
    r = verify(lines_of(relink(recs)), PUB)
    assert not r.ok and "names a tenant" in r.error


# --------------------------------------------------------------- restore (specs/01 §3.1, §5.4)
def receipt_for(rec: dict, ts: int | None = None) -> str:
    import base64
    body = {"ledger_hash": rec["hash"], "ledger_seq": rec["seq"], "ts": rec["ts"] if ts is None else ts,
            "ver": "1.0.0", "instance": None, "policy": "allow", "route": "frontier"}
    c = mv.canonical(body).encode()
    return f"v1.{base64.urlsafe_b64encode(c).rstrip(b'=').decode()}.{KEY.sign(c).hex()}"


def test_receipts_that_pinned_a_lost_record_are_counted_as_lost_not_as_contradictions():
    w = rd.Writer(KEY)
    own_records(w, 0, 30)
    lost = w.records[25]
    head = w.records[-1]
    w.restore(20, day(31), lost_through_seq=head["seq"], lost_through_hash=head["hash"])
    own_records(w, 32, 40)
    r = verify(w.lines(), PUB)
    assert r.ok and any("restored from a backup" in n for n in r.notes), r.notes
    a = mv.audit_receipts(w.lines(), [receipt_for(lost)], PUB)
    assert a.ok and a.lost_in_restore == 1
    # issued after the restore: the same seq now holds another record, and that is a contradiction
    a = mv.audit_receipts(w.lines(), [receipt_for(lost, ts=day(33))], PUB)
    assert not a.ok and a.lost_in_restore == 0
    # the restore record stated the lost head; a receipt that pinned another hash there is not lost
    a = mv.audit_receipts(w.lines(), [receipt_for(dict(head, hash="cd" * 32))], PUB)
    assert not a.ok


def test_a_restore_record_must_follow_the_restored_part():
    w = rd.Writer(KEY)
    own_records(w, 0, 10)
    w.restore(5, day(11))
    recs = [dict(r) for r in w.records]
    recs[-1]["restored_through_seq"] = 4
    r = verify(lines_of(relink(recs)), PUB)
    assert not r.ok and "restored_through_seq" in r.error


# --------------------------------------------------------------- posture against the ledger (specs/02 §2)
def posture(w: rd.Writer, config_hash: str, upto: int | None = None, first_seq: int = 0) -> dict:
    head = w.records[-1] if upto is None else next(r for r in w.records if r["seq"] == upto)
    body = {"config_hash": config_hash, "ledger": {"next_seq": head["seq"] + 1, "head_hash": head["hash"],
                                                   "first_seq": first_seq, "key_rotations": 0},
            "pubkey": PUB, "ts": head["ts"], "version": "1.0.0", "instance_id": None}
    return {"attestation": body, "pubkey": PUB, "sig": KEY.sign(mv.canonical(body).encode()).hex()}


def test_a_posture_is_bound_to_the_ledger_and_states_the_hash_the_ledger_named():
    w = rd.Writer(KEY)
    w.append(day(0), "gateway_started", detail="version=1 config_hash=" + "a" * 64 + " prior=first")
    own_records(w, 1, 3)                          # config_changed to {3:064x} last
    doc = posture(w, f"{3:064x}")
    body = mv.verify_posture(doc, PUB)
    assert mv.check_posture_ledger(body, w.lines(), PUB) == []
    with pytest.raises(mv.VerifyError, match="config_hash is not the one"):
        mv.check_posture_ledger(mv.verify_posture(posture(w, "b" * 64), PUB), w.lines(), PUB)
    # an older posture states the hash in force then
    older = mv.verify_posture(posture(w, f"{1:064x}", upto=1), PUB)
    assert mv.check_posture_ledger(older, w.lines(), PUB) == []
    # bound to a record the ledger does not hold as its head
    bad = posture(w, f"{3:064x}")
    bad["attestation"]["ledger"]["head_hash"] = "0" * 64
    bad["sig"] = KEY.sign(mv.canonical(bad["attestation"]).encode()).hex()
    with pytest.raises(mv.VerifyError, match="not the head"):
        mv.check_posture_ledger(mv.verify_posture(bad, PUB), w.lines(), PUB)
    with pytest.raises(mv.VerifyError, match="starts at seq"):
        mv.check_posture_ledger(mv.verify_posture(posture(w, f"{3:064x}", first_seq=2), PUB), w.lines(), PUB)
    with pytest.raises(mv.VerifyError, match="before the posture's head"):
        mv.check_posture_ledger(body, w.lines()[:2], PUB)


def test_without_config_changed_records_a_mismatch_is_a_note():
    w = rd.Writer(KEY)
    w.append(day(0), "gateway_started", detail="version=1 config_hash=" + "a" * 64 + " prior=first")
    w.append(day(1), "inference_allowed", tenant="A")
    notes = mv.check_posture_ledger(mv.verify_posture(posture(w, "b" * 64), PUB), w.lines(), PUB)
    assert notes and "did not write them" in notes[0]
