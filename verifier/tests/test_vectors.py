# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kevin Keller
"""The verifier against every vector in ../../vectors."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
VEC = ROOT / "vectors"
sys.path.insert(0, str(ROOT / "verifier"))
import oaa_verify as mv  # noqa: E402


def load(name):
    return json.loads((VEC / name).read_text(encoding="utf-8"))


def lines(name):
    return (VEC / "ledger" / name).read_text(encoding="utf-8").splitlines()


LEDGER = load("ledger/expected.json")
PUB = LEDGER["instance_pubkey"]


@pytest.mark.parametrize("case,expect", LEDGER["cases"].items())
def test_ledger_cases(case, expect):
    name = case.split(" ")[0]
    r = mv.verify_ledger(lines(name), PUB, allow_gaps=expect["mode"] == "slice")
    assert r.ok is expect["ok"], r.error
    if expect["ok"]:
        assert r.entries == expect["entries"]
        if "head_hash" in expect:
            assert (r.head_seq, r.head_hash) == (expect["head_seq"], expect["head_hash"])
    else:
        assert f"seq {expect['error_at_seq']}" in r.error
        if "error" in expect:
            assert expect["error"] in r.error


def test_ledger_wrong_key_fails_signatures_but_not_chain():
    other = "11" * 32
    assert not mv.verify_ledger(lines("valid.jsonl"), other).ok
    assert mv.verify_ledger(lines("valid.jsonl"), None).ok


def test_ledger_non_ascii_is_hashed_raw():
    rec = json.loads(lines("valid.jsonl")[4])
    assert "Zürich" in rec["detail"]
    assert mv.record_hash(rec) == rec["hash"]


def test_receipt():
    v = load("receipt.json")
    assert mv.verify_receipt(v["receipt"], v["instance_pubkey"]) == v["body"]
    ver, b64, sig = v["receipt"].split(".")
    forged = mv.b64url_decode(b64).replace(b'"route":"frontier"', b'"route":"local"')
    import base64
    bad = f"{ver}.{base64.urlsafe_b64encode(forged).rstrip(b'=').decode()}.{sig}"
    with pytest.raises(mv.VerifyError):
        mv.verify_receipt(bad, v["instance_pubkey"])


def test_private_answer_receipt_binds_its_request_and_names_the_model():
    v = load("receipt.json")
    pa = v["private_answer"]
    facts = mv.verify_receipt(pa["receipt"], v["instance_pubkey"], request=pa["request"])
    assert facts == pa["body"] and facts["route"] == "guard" and facts["model"] == "acme-llm-7b"
    with pytest.raises(mv.VerifyError, match="not for this request"):
        mv.verify_receipt(pa["receipt"], v["instance_pubkey"], request={**pa["request"], "model": "other"})
    # an old-shape receipt has no request_sha256: it does not verify for a known request (03 §5)
    with pytest.raises(mv.VerifyError, match="not for this request"):
        mv.verify_receipt(v["receipt"], v["instance_pubkey"], request=pa["request"])


def test_receipt_for_a_body_nothing_could_read_says_not_scanned():
    # specs/03 §1: an audio upload is not scanned, and its receipt says so rather than `none`
    v = load("receipt.json")
    ns = v["not_scanned"]
    facts = mv.verify_receipt(ns["receipt"], v["instance_pubkey"])
    assert facts == ns["body"] and facts["pii"] == "not_scanned" and facts["request_sha256"] is None
    # a known JSON request does not match a receipt without request_sha256 (03 §5)
    with pytest.raises(mv.VerifyError, match="not for this request"):
        mv.verify_receipt(ns["receipt"], v["instance_pubkey"], request={"model": "whisper-1"})


AUDIT = json.loads((VEC / "receipt-audit.json").read_text())


def test_late_record_comes_after_the_receipts_and_does_not_break_them():
    # specs/03 §1: a record written about a request after its response left carries `late=1` and
    # its `req`; the receipt pinned the head before it, so the audit still matches
    led = lines("late-record.jsonl")
    late = json.loads(led[-1])
    assert "late=1" in late["detail"].split() and late["req"] == json.loads(led[2])["req"]
    pinned = max(p["ledger_seq"] for p in AUDIT["pinned"])
    assert late["seq"] > pinned
    assert led[:-1] == lines("valid.jsonl")
    r = mv.audit_receipts(led, AUDIT["receipts"], AUDIT["instance_pubkey"])
    assert r.ok and r.checked == 3, r.problems


@pytest.mark.parametrize("case,expect", AUDIT["cases"].items())
def test_receipt_audit_cases(case, expect):
    lines = (VEC / case).read_text().splitlines()
    r = mv.audit_receipts(lines, AUDIT["receipts"], AUDIT["instance_pubkey"], allow_gaps=expect["mode"] == "slice")
    assert r.ok is expect["ok"], r.problems
    if expect.get("ledger_fails"):
        assert r.problems and r.problems[0].startswith("ledger does not verify")
        return
    assert r.checked == expect["checked"]
    assert r.not_checkable == expect.get("not_checkable", 0)
    named = sorted(int(p.split(":")[0].split()[1]) for p in r.problems)
    assert named == expect.get("problem_receipts", [])


def test_rewritten_ledger_verifies_on_its_own_and_only_receipts_catch_it():
    """The key holder can rewrite and re-sign a ledger; a receipt that pinned the old head shows it."""
    lines = (VEC / "ledger/rewritten.jsonl").read_text().splitlines()
    assert mv.verify_ledger(lines, AUDIT["instance_pubkey"]).ok
    assert not mv.audit_receipts(lines, AUDIT["receipts"], AUDIT["instance_pubkey"]).ok


def test_receipt_without_a_pinned_head_is_skipped():
    old = json.loads((VEC / "receipt.json").read_text())["receipt"]
    lines = (VEC / "ledger/valid.jsonl").read_text().splitlines()
    r = mv.audit_receipts(lines, [old], AUDIT["instance_pubkey"])
    assert r.ok and r.skipped == 1 and r.checked == 0


def test_sandbox_voucher_with_key_and_proofs():
    v = json.loads((VEC / "sandbox-voucher-bound.json").read_text())
    body = mv.verify_voucher(v["voucher"], {v["launcher_id"]: v["launcher_pubkey"]}, now=v["verify_at"])
    assert body == v["body"] and len(body["cnf"]) == 64 and body["image"].startswith("sha256:")
    for p in v["proofs"]:
        assert mv.sandbox_proof_message(p["jti"], p["prompt_sha256"], p["mcp"]).decode() == p["message"]
        claims = {"jti": p["jti"], "prompt_sha256": p["prompt_sha256"], "mcp": p["mcp"],
                  "env": {"sandbox": {"voucher": v["voucher"], "proof": p["proof"]}}}
        assert mv.verify_sandbox_proof(body, claims) is True
        # the proof belongs to one attestation: another jti, body or tool call fails
        for change in ({"jti": "0" * 32}, {"prompt_sha256": "0" * 64}, {"mcp": [{"tool": "other"}]}):
            with pytest.raises(mv.VerifyError, match="sandbox proof invalid"):
                mv.verify_sandbox_proof(body, dict(claims, **change))
        with pytest.raises(mv.VerifyError, match="carries no proof"):
            mv.verify_sandbox_proof(body, dict(claims, env={"sandbox": {"voucher": v["voucher"]}}))
    # a voucher without a sandbox key asks for no proof
    plain = json.loads((VEC / "sandbox-voucher.json").read_text())["body"]
    assert mv.verify_sandbox_proof(plain, {"jti": "x"}) is False


def test_posture_attestation():
    doc = load("posture-attestation.json")["document"]
    assert mv.verify_posture(doc, PUB)["ledger"]["next_seq"] == 5
    with pytest.raises(mv.VerifyError):
        mv.verify_posture(doc, "22" * 32)
    tampered = json.loads(json.dumps(doc))
    tampered["attestation"]["subsystems"]["policy"]["action"] = "log"
    with pytest.raises(mv.VerifyError):
        mv.verify_posture(tampered, PUB)


def test_sandbox_voucher():
    v = load("sandbox-voucher.json")
    keys = {v["launcher_id"]: v["launcher_pubkey"]}
    assert mv.verify_voucher(v["voucher"], keys, now=v["verify_at"]) == v["body"]
    with pytest.raises(mv.VerifyError, match="expired"):
        mv.verify_voucher(v["voucher"], keys, now=v["body"]["exp"])
    with pytest.raises(mv.VerifyError, match="not registered"):
        mv.verify_voucher(v["voucher"], {"other": v["launcher_pubkey"]}, now=v["verify_at"])
    with pytest.raises(mv.VerifyError, match="lifetime"):
        mv.verify_voucher(v["voucher"], keys, max_age_secs=3600, now=v["verify_at"])


def test_request_attestation():
    v = load("request-attestation.json")
    assert mv.canonical(v["body"]) == v["canonical"]
    assert mv.canonical_sha256(v["body"]) == v["prompt_sha256"]
    now = v["claims"]["iat"] + 10
    claims = mv.verify_request_attestation(v["attestation_jwt"], v["body"], public_key_pem=v["rsa_public_key_pem"],
                                           audience=[v["claims"]["aud"]], now=now, max_token_age=120)
    assert claims["jti"] == v["claims"]["jti"]
    changed = dict(v["body"], temperature=0.2)
    with pytest.raises(mv.VerifyError, match="prompt_sha256"):
        mv.verify_request_attestation(v["attestation_jwt"], changed, public_key_pem=v["rsa_public_key_pem"], now=now)
    with pytest.raises(mv.VerifyError, match="aud"):
        mv.verify_request_attestation(v["attestation_jwt"], v["body"], public_key_pem=v["rsa_public_key_pem"],
                                      audience=["elsewhere"], now=now)
    with pytest.raises(mv.VerifyError, match="expired"):
        mv.verify_request_attestation(v["attestation_jwt"], v["body"], public_key_pem=v["rsa_public_key_pem"],
                                      now=v["claims"]["exp"] + 31)


def test_tool_call_attestation():
    """specs/04 §4 step 5, second branch: a tool call's attestation binds the tool and its arguments
    through mcp[], has no prompt_sha256, and carries a sandbox proof over its jti and mcp[]."""
    v = load("request-attestation-tool.json")
    launchers = {v["launcher_id"]: v["launcher_pubkey"]}
    kw = dict(public_key_pem=v["rsa_public_key_pem"], audience=[v["claims"]["aud"]], now=v["verify_at"],
              max_token_age=120, subject=v["claims"]["sub"])
    assert mv.canonical_sha256(v["arguments"]) == v["args_sha256"]
    claims = mv.verify_request_attestation(v["attestation_jwt"], tool=v["tool"], arguments=v["arguments"],
                                           launchers=launchers, **kw)
    assert claims == v["claims"] and "prompt_sha256" not in claims
    bound = load("sandbox-voucher-bound.json")["proofs"][1]
    assert (claims["jti"], claims["mcp"], claims["env"]["sandbox"]["proof"]) == (bound["jti"], bound["mcp"], bound["proof"])
    for case in v["refuse"]:
        token = v["attestation_jwt"] if case["attestation_jwt"] == "same" else case["attestation_jwt"]
        with pytest.raises(mv.VerifyError, match=case["error"]):
            if "body" in case:
                mv.verify_request_attestation(token, case["body"], **kw)
            else:
                mv.verify_request_attestation(token, tool=case["tool"], arguments=case["arguments"], **kw)
    # the proof is checked against this attestation's own jti and mcp[]
    other = load("sandbox-voucher-bound.json")["proofs"][0]
    import copy
    swapped = copy.deepcopy(v["claims"])
    swapped["env"]["sandbox"]["proof"] = other["proof"]
    with pytest.raises(mv.VerifyError, match="sandbox proof"):
        mv.verify_sandbox_proof(mv.verify_voucher(swapped["env"]["sandbox"]["voucher"], launchers, now=v["verify_at"]),
                                swapped)
    with pytest.raises(mv.VerifyError, match="not registered"):
        mv.verify_request_attestation(v["attestation_jwt"], tool=v["tool"], arguments=v["arguments"],
                                      launchers={"someone-else": v["launcher_pubkey"]}, **kw)
    with pytest.raises(mv.VerifyError, match="either"):
        mv.verify_request_attestation(v["attestation_jwt"], v["arguments"], tool=v["tool"], arguments=v["arguments"], **kw)


def test_cli_tool_call_attestation(tmp_path):
    v = load("request-attestation-tool.json")
    (tmp_path / "pub.pem").write_text(v["rsa_public_key_pem"])
    (tmp_path / "args.json").write_text(json.dumps(v["arguments"], ensure_ascii=False), encoding="utf-8")
    (tmp_path / "other.json").write_text(json.dumps({"q": "Zurich"}))
    base = ["request-attestation", v["attestation_jwt"], "--key", str(tmp_path / "pub.pem"),
            "--now", str(v["verify_at"]), "--tool", v["tool"]]
    launcher = ["--launcher", f"{v['launcher_id']}={v['launcher_pubkey']}"]
    assert mv.main(base + ["--args", str(tmp_path / "args.json")] + launcher) == 0
    assert mv.main(base + ["--args", str(tmp_path / "other.json")]) == 1
    assert mv.main(base + ["--args", str(tmp_path / "args.json"), "--body", str(tmp_path / "args.json")]) == 1


EVIDENCE = load("evidence-pack/expected.json")


@pytest.mark.parametrize("case,expect", EVIDENCE["cases"].items())
def test_evidence_pack_cases(case, expect):
    name = case.split(" ")[0]
    key = EVIDENCE["other_pubkey"] if expect.get("pubkey") == "other" else EVIDENCE["instance_pubkey"]
    text = (VEC / "evidence-pack" / name).read_text(encoding="utf-8")
    tenant = expect.get("expect_tenant")

    def run():
        info = mv.verify_pack(text, key, tenant)
        if "ledger" in expect:
            ledger = (VEC / "evidence-pack" / expect["ledger"]).read_text(encoding="utf-8").splitlines()
            mv.check_pack_ledger(info, ledger, key)
        return info
    if not expect["ok"]:
        with pytest.raises(mv.VerifyError, match=expect["error"]):
            run()
        return
    info = run()
    for k in ("tenant", "seq", "tseq", "pack_sha256"):
        if k in expect:
            assert info[k] == expect[k]
    if "posture" in expect:
        assert (info["posture"] is not None) is expect["posture"]


def test_evidence_pack_needs_a_pinned_key_and_a_real_seal():
    text = (VEC / "evidence-pack" / "pack.json").read_text(encoding="utf-8")
    key = EVIDENCE["instance_pubkey"]
    with pytest.raises(mv.VerifyError, match="pinned"):
        mv.verify_pack(text, "")
    pack = json.loads(text)
    with pytest.raises(mv.VerifyError, match="no seal"):
        mv.verify_pack(json.dumps({k: v for k, v in pack.items() if k != "seal"}), key)
    # another signed record of the same ledger is not a seal, even with the pack's hash beside it
    ledger = [json.loads(l) for l in (VEC / "evidence-pack" / "ledger.jsonl").read_text().splitlines()]
    with pytest.raises(mv.VerifyError, match="is not evidence_pack_issued"):
        mv.verify_pack(json.dumps(dict(pack, seal={"record": ledger[3]})), key)
    # a seal whose record was edited to name the pack's hash no longer matches its own hash
    forged = dict(ledger[3], action="evidence_pack_issued", pack_sha256=pack["seal"]["record"]["pack_sha256"])
    with pytest.raises(mv.VerifyError, match="does not match its hash"):
        mv.verify_pack(json.dumps(dict(pack, seal={"record": forged})), key)
    # the members of seal beside record are not covered by anything: changing them changes nothing
    loose = dict(pack, seal=dict(pack["seal"], keys="https://elsewhere.example/keys.json", note="x"))
    assert mv.verify_pack(json.dumps(loose), key)["seq"] == pack["seal"]["record"]["seq"]
    # a duplicate key makes the pack mean two things
    dup = text.replace('"kind":', '"kind": "other", "kind":', 1)
    with pytest.raises(mv.VerifyError, match="duplicate"):
        mv.verify_pack(dup, key)


def test_cli_pack(tmp_path):
    e = VEC / "evidence-pack"
    key = EVIDENCE["instance_pubkey"]
    assert mv.main(["pack", str(e / "pack.json"), "--pubkey", key, "--ledger", str(e / "ledger.jsonl")]) == 0
    assert mv.main(["pack", str(e / "pack.json"), "--pubkey", key, "--tenant", "42",
                    "--ledger", str(e / "tenant-42.jsonl")]) == 0
    assert mv.main(["pack", str(e / "pack-edited.json"), "--pubkey", key]) == 1
    assert mv.main(["pack", str(e / "pack.json"), "--pubkey", EVIDENCE["other_pubkey"]]) == 1
    with pytest.raises(SystemExit):                 # no pinned key: refused before anything is read
        mv.main(["pack", str(e / "pack.json")])


def test_smcp_v3():
    v = load("smcp-v3.json")
    cipher, mac = mv.smcp_keys(v["secret_key"], v["kdf_salt"])
    assert (cipher.hex(), mac.hex()) == (v["cipher_key_hex"], v["mac_key_hex"])
    e = v["envelope"]
    assert mv.smcp_signature(mac, e["id"], e["type"], e["timestamp"], e["payload"]) == v["signature"]


def test_vectors_regenerate_identically(tmp_path):
    """make_vectors.py is deterministic: running it must not change a byte."""
    before = {p: p.read_bytes() for p in VEC.rglob("*") if p.is_file() and p.suffix in (".json", ".jsonl")}
    subprocess.run([sys.executable, str(VEC / "make_vectors.py")], check=True)
    after = {p: p.read_bytes() for p in before}
    assert before == after


def test_cli_exit_codes():
    cli = [sys.executable, str(ROOT / "verifier" / "oaa_verify.py"), "ledger"]
    ok = subprocess.run(cli + [str(VEC / "ledger" / "valid.jsonl"), "--pubkey", PUB], capture_output=True)
    bad = subprocess.run(cli + [str(VEC / "ledger" / "tampered.jsonl"), "--pubkey", PUB], capture_output=True)
    assert (ok.returncode, bad.returncode) == (0, 1)


def test_strict_ed25519_refuses_small_order_keys():
    # the identity point: with a matching forged signature it would verify any message
    assert mv._small_order(bytes([1] + [0] * 31))
    assert not mv.ed25519_ok("01" + "00" * 31, b"anything", "01" + "00" * 63)
    real = PUB
    assert not mv._small_order(bytes.fromhex(real))


def test_signed_values_are_not_interchangeable():
    """One instance key signs receipts and posture attestations: neither passes as the other."""
    receipt = json.loads((VEC / "receipt.json").read_text())
    posture = json.loads((VEC / "posture-attestation.json").read_text())["document"]
    import base64
    canon = mv.canonical(posture["attestation"]).encode()
    fake_receipt = "v1." + base64.urlsafe_b64encode(canon).decode().rstrip("=") + "." + posture["sig"]
    with pytest.raises(mv.VerifyError, match="not a receipt"):
        mv.verify_receipt(fake_receipt, posture["pubkey"])
    b64, sig = receipt["receipt"].split(".")[1:]
    with pytest.raises(mv.VerifyError, match="not a posture attestation"):
        mv.verify_posture({"attestation": receipt["body"], "sig": sig, "pubkey": receipt["instance_pubkey"]},
                          receipt["instance_pubkey"])


def test_posture_needs_a_pinned_key():
    doc = json.loads((VEC / "posture-attestation.json").read_text())["document"]
    with pytest.raises(mv.VerifyError, match="pinned"):
        mv.verify_posture(doc, "")


def test_duplicate_keys_and_empty_ledgers_are_refused():
    lines = (VEC / "ledger/valid.jsonl").read_text().splitlines()
    dup = list(lines)
    dup[3] = '{"decision":"allowed",' + dup[3][1:]
    with pytest.raises(mv.VerifyError, match="duplicate"):
        mv.verify_ledger(dup, PUB)
    assert not mv.verify_ledger([], PUB).ok
    upper = [json.dumps(dict(json.loads(l), hash=json.loads(l)["hash"].upper())) for l in lines]
    assert mv.verify_ledger(upper).ok                    # uppercase hex is accepted (specs/00 §4)


def test_cli_fails_cleanly_on_malformed_input(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    assert mv.main(["attestation", str(bad), "--pubkey", PUB]) == 1
    assert mv.main(["voucher", "sbx1.e30.00", "--launcher", "no-equals-sign"]) == 1
    assert mv.main(["attestation", str(VEC / "posture-attestation.json"), "--pubkey", PUB]) == 0


def test_numbers_are_doubles():
    """specs/00 §3: an integer a double cannot hold exactly is written as the nearest double, and
    the number examples of RFC 8785 Appendix B come out as the RFC gives them."""
    import struct
    assert mv.canonical([2 ** 53 - 1, 2 ** 53 + 1, -(2 ** 53) - 1, 2 ** 64 - 1]) == \
        "[9007199254740991,9007199254740992,-9007199254740992,18446744073709552000]"
    with pytest.raises(mv.VerifyError):
        mv.canonical(10 ** 400)
    rfc = {"0000000000000001": "5e-324", "7fefffffffffffff": "1.7976931348623157e+308",
           "4340000000000000": "9007199254740992", "4430000000000000": "295147905179352830000",
           "44b52d02c7e14af5": "9.999999999999997e+22", "44b52d02c7e14af6": "1e+23",
           "444b1ae4d6e2ef4f": "999999999999999900000", "444b1ae4d6e2ef50": "1e+21",
           "3eb0c6f7a0b5ed8c": "9.999999999999997e-7", "3eb0c6f7a0b5ed8d": "0.000001",
           "41b3de4355555557": "333333333.33333343", "becbf647612f3696": "-0.0000033333333333333333",
           "43143ff3c1cb0959": "1424953923781206.2"}
    for bits, want in rfc.items():
        assert mv.canonical(struct.unpack(">d", bytes.fromhex(bits))[0]) == want


# --- tenant chains (specs/01 §5.3) -------------------------------------------------------------

TENANT = json.loads((VEC / "tenant-chain" / "expected.json").read_text())


def _tenant_lines(name):
    return (VEC / "tenant-chain" / name.split(" ")[0]).read_text().splitlines()


@pytest.mark.parametrize("case,expect", TENANT["ledger_cases"].items())
def test_tenant_chain_ledger_cases(case, expect):
    mode = expect["mode"]
    r = mv.verify_ledger(_tenant_lines(case), TENANT["instance_pubkey"], allow_gaps=mode != "full",
                         tenant=TENANT["tenant"] if mode == "tenant" else None)
    assert r.ok == expect["ok"], r.error
    if expect["ok"]:
        assert r.entries == expect["entries"]
        if "tenant_range" in expect:
            assert list(r.tenant_range) == expect["tenant_range"]
    else:
        assert expect["error"] in r.error


@pytest.mark.parametrize("case,expect", TENANT["audit_cases"].items())
def test_tenant_head_audit_cases(case, expect):
    mode = expect["mode"]
    r = mv.audit_receipts(_tenant_lines(case), TENANT["receipts"], TENANT["instance_pubkey"],
                          allow_gaps=mode != "full", tenant=TENANT["tenant"] if mode == "tenant" else None)
    assert r.ok == expect["ok"], r.problems
    if expect.get("ledger_fails"):
        assert r.problems[0].startswith("ledger does not verify")
        return
    assert r.tenant_checked == expect["tenant_checked"]
    if "checked" in expect:
        assert r.checked == expect["checked"]
    if "problem" in expect:
        assert any(expect["problem"] in p for p in r.problems), r.problems


def test_an_omitted_tenant_record_is_invisible_without_the_tenant_chain():
    """What the tenant chain adds: the same slice, one genuine record left out. Every record in it
    verifies, so the plain slice check passes; the tenant's own chain does not link."""
    lines = _tenant_lines("tenant-42-omitted.jsonl")
    assert mv.verify_ledger(lines, TENANT["instance_pubkey"], allow_gaps=True).ok
    r = mv.verify_ledger(lines, TENANT["instance_pubkey"], tenant="42")
    assert not r.ok and "tseq 2 to 2 missing" in r.error
    # the receipts pin the tenant head: the first two pin records that are present, the third the head
    for receipt, pin in zip(TENANT["receipts"], TENANT["pinned"]):
        facts = mv.verify_receipt(receipt, TENANT["instance_pubkey"])
        assert (facts["tenant_seq"], facts["tenant_hash"]) == (pin["tenant_seq"], pin["tenant_hash"])
    # records without tseq (a gateway that keeps no tenant chains): completeness cannot be claimed
    old = (VEC / "ledger" / "tenant-42-slice.jsonl").read_text().splitlines()
    r = mv.verify_ledger(old, LEDGER["instance_pubkey"], tenant="42")
    assert not r.ok and "completeness cannot be established" in r.error


def test_where_and_when_the_previous_record_was_is_checked():
    """specs/01 §5.3: tprev_seq and tprev_ts, wherever a record carries them."""
    recs = [json.loads(l) for l in _tenant_lines("ledger.jsonl")]
    t42 = [r for r in recs if r["tenant"] == "42"]
    assert (t42[0]["tprev_seq"], t42[0]["tprev_ts"]) == (None, None)
    assert (t42[1]["tprev_seq"], t42[1]["tprev_ts"]) == (t42[0]["seq"], t42[0]["ts"])
    # the older form, without the two fields, verifies as before
    assert mv.verify_ledger(_tenant_lines("before-links.jsonl"), TENANT["instance_pubkey"]).ok
    # in a slice the previous record may be missing: the fields are then only checked for sense
    assert mv.verify_ledger(_tenant_lines("tenant-42-later.jsonl"), TENANT["instance_pubkey"], tenant="42").ok

    def unsigned(rec, **change):       # no key given: the hash chain and the fields are what is checked
        rec = {k: v for k, v in dict(rec, **change).items() if k not in ("hash", "sig")}
        return mv.canonical(dict(rec, hash=mv.record_hash(rec)))

    r = mv.verify_ledger([unsigned(t42[0], tprev_seq=0)], allow_gaps=True)
    assert not r.ok and "first record names a previous record" in r.error
    r = mv.verify_ledger([unsigned(t42[2], tprev_seq=t42[2]["seq"])], allow_gaps=True)
    assert not r.ok and "do not name an earlier record" in r.error
    r = mv.verify_ledger([unsigned(t42[2], tprev_ts=None)], allow_gaps=True)
    assert not r.ok and "do not name an earlier record" in r.error


def test_an_allowed_call_names_the_model_that_answered():
    recs = [json.loads(l) for l in _tenant_lines("ledger.jsonl")]
    allowed = [r for r in recs if r["action"] == "inference_allowed"]
    assert allowed and all(r["detail"].split()[-1].startswith("model=") for r in allowed)


def test_cli_tenant_mode():
    base = [sys.executable, str(ROOT / "verifier" / "oaa_verify.py")]
    ok = subprocess.run(base + ["ledger", str(VEC / "tenant-chain" / "tenant-42.jsonl"), "--pubkey",
                                TENANT["instance_pubkey"], "--tenant", "42"], capture_output=True, text=True)
    assert ok.returncode == 0 and "complete from tseq 0 to 3" in ok.stdout
    bad = subprocess.run(base + ["ledger", str(VEC / "tenant-chain" / "tenant-42-omitted.jsonl"), "--pubkey",
                                 TENANT["instance_pubkey"], "--tenant", "42"], capture_output=True, text=True)
    assert bad.returncode == 1 and "left out" in bad.stdout


def test_request_attestation_token_type():
    """specs/04 §1: an attestation is typed oaa-att+jwt; JWT or no type is accepted, anything else
    is a token made for another purpose."""
    import base64
    import hashlib
    import hmac as _hmac
    body = {"a": 1}

    def token(typ):
        header = {"alg": "HS256"}
        if typ is not None:
            header["typ"] = typ
        claims = {"sub": "agent", "iat": 1767225600, "exp": 1767225700, "jti": "t1",
                  "prompt_sha256": mv.canonical_sha256(body)}
        enc = lambda o: base64.urlsafe_b64encode(json.dumps(o, separators=(",", ":")).encode()).rstrip(b"=").decode()
        signing = f"{enc(header)}.{enc(claims)}"
        sig = _hmac.new(b"s" * 32, signing.encode(), hashlib.sha256).digest()
        return signing + "." + base64.urlsafe_b64encode(sig).rstrip(b"=").decode()

    for typ in ("oaa-att+jwt", "JWT", None):
        assert mv.verify_request_attestation(token(typ), body, hmac_secret="s" * 32, now=1767225650)["sub"] == "agent"
    with pytest.raises(mv.VerifyError, match="not a request attestation"):
        mv.verify_request_attestation(token("at+jwt"), body, hmac_secret="s" * 32, now=1767225650)


# --- key rotation (specs/01 §8) ------------------------------------------------------------------

ROT = json.loads((VEC / "key-rotation" / "expected.json").read_text())
ROT_DOC = json.loads((VEC / "key-rotation" / "instance-keys.json").read_text())


def _rot_lines(name):
    return (VEC / "key-rotation" / name.split(" ")[0]).read_text().splitlines()


@pytest.mark.parametrize("case,expect", ROT["ledger_cases"].items())
def test_key_rotation_ledger_cases(case, expect):
    mode = expect["mode"]
    r = mv.verify_ledger(_rot_lines(case), ROT["keys"][expect["pin"]], allow_gaps=mode != "full",
                         tenant=ROT["tenant"] if mode == "tenant" else None,
                         rotations=ROT_DOC["rotations"] if expect.get("rotations") else None)
    assert r.ok == expect["ok"], r.error
    if expect["ok"]:
        assert r.entries == expect["entries"]
        if "keys" in expect:
            assert len(r.keys) == expect["keys"] and r.keys[0] == ROT["keys"]["first"]
        if "tenant_range" in expect:
            assert list(r.tenant_range) == expect["tenant_range"]
    else:
        assert expect["error"] in r.error


@pytest.mark.parametrize("case,expect", ROT["audit_cases"].items())
def test_receipts_issued_under_each_key_audit(case, expect):
    mode = expect["mode"]
    r = mv.audit_receipts(_rot_lines(case), ROT["receipts"], ROT["keys"][expect["pin"]], allow_gaps=mode != "full",
                          tenant=ROT["tenant"] if mode == "tenant" else None,
                          rotations=ROT_DOC["rotations"] if expect.get("rotations") else None)
    assert r.ok == expect["ok"], r.problems
    assert r.tenant_checked == expect["tenant_checked"]
    if "checked" in expect:
        assert r.checked == expect["checked"]


def test_a_rotation_record_is_evidence_on_its_own():
    first, second, third = (ROT["keys"][k] for k in ("first", "second", "third"))
    rots = [mv.rotation_of(r) for r in ROT_DOC["rotations"]]
    assert [(r.old, r.new) for r in rots] == [(first, second), (second, third)]
    assert mv.key_history(first, rots)[0] == [first, second, third]
    assert mv.key_history(second, rots)[2] == 1
    # a step missing, a return to an earlier key, a stranger's pin
    with pytest.raises(mv.VerifyError, match="key history"):
        mv.key_history(first, rots[1:])
    with pytest.raises(mv.VerifyError, match="used before"):
        mv.key_history(first, rots + [mv.Rotation(99, third, first)])
    with pytest.raises(mv.VerifyError, match="key history"):
        mv.key_history(ROT["keys"]["stranger"], rots)
    # altered in any way, a rotation record is no evidence
    tampered = dict(ROT_DOC["rotations"][0], new_pubkey=ROT["keys"]["stranger"])
    with pytest.raises(mv.VerifyError, match="hash mismatch"):
        mv.rotation_of(tampered)
    # each key signs exactly its own stretch: the record after a rotation does not verify with the old key
    recs = [json.loads(l) for l in _rot_lines("ledger.jsonl")]
    assert mv.ed25519_ok(first, recs[3]["hash"].encode(), recs[3]["sig"])           # the rotation: old key
    assert mv.ed25519_ok(second, recs[4]["hash"].encode(), recs[4]["sig"])
    assert not mv.ed25519_ok(first, recs[4]["hash"].encode(), recs[4]["sig"])


def test_cli_follows_rotations():
    base = [sys.executable, str(ROOT / "verifier" / "oaa_verify.py")]
    doc = str(VEC / "key-rotation" / "instance-keys.json")
    ok = subprocess.run(base + ["keys", doc, "--pubkey", ROT["keys"]["first"]], capture_output=True, text=True)
    assert ok.returncode == 0 and "2 rotation(s) followed" in ok.stdout and ROT["keys"]["third"] in ok.stdout
    mid = subprocess.run(base + ["keys", doc, "--pubkey", ROT["keys"]["second"]], capture_output=True, text=True)
    assert mid.returncode == 0 and "1 rotation(s) followed" in mid.stdout
    bad = subprocess.run(base + ["keys", doc, "--pubkey", ROT["keys"]["stranger"]], capture_output=True, text=True)
    assert bad.returncode == 1 and "key history" in bad.stdout
    led = subprocess.run(base + ["ledger", str(VEC / "key-rotation" / "tenant-42.jsonl"), "--pubkey",
                                 ROT["keys"]["first"], "--tenant", "42", "--rotations", doc],
                         capture_output=True, text=True)
    assert led.returncode == 0 and "2 rotation(s) followed" in led.stdout and "complete from tseq 0 to 3" in led.stdout


# --- encrypted channel version 2 (specs/06 §5) ---------------------------------------------------

def test_channel_v2_vector():
    """Recompute the version 2 handshake and open every sealed message, from the specification's
    formulas alone."""
    import hashlib
    import hmac as _hmac
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    v = load("channel-v2.json")
    h, label = v["handshake"], "oaa-channel-2"
    sid, nonce = h["session_id"], h["client_nonce"]
    # the secret is proven over the nonce and the time
    assert h["proof_message"] == f"{label} handshake\n{nonce}\n{h['ts']}"
    assert h["proof"] == _hmac.new(h["pre_shared_secret"].encode(), h["proof_message"].encode(), hashlib.sha256).hexdigest()
    # the instance key signs the session, not the RSA key alone
    assert h["signed_message"] == f"{label}\n{sid}\n{h['public_key']}"
    assert mv.ed25519_ok(h["server_pubkey"], h["signed_message"].encode(), h["server_sig"])
    assert not mv.ed25519_ok(h["server_pubkey"], h["public_key"].encode(), h["server_sig"])
    # one key per direction, from the transcript
    transcript = f"{label}\n{sid}\n{nonce}\n{h['public_key']}\n{h['server_pubkey']}"
    assert h["transcript"] == transcript
    salt = hashlib.sha256(transcript.encode()).digest()
    assert salt.hex() == h["salt_hex"]
    ikm = bytes.fromhex(h["wrapped_secret_bytes_hex"])
    derive = lambda d: HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=f"{label} {d}".encode()).derive(ikm)
    k_c2s, k_s2c = derive("c2s"), derive("s2c")
    assert (k_c2s.hex(), k_s2c.hex()) == (h["k_c2s_hex"], h["k_s2c_hex"]) and k_c2s != k_s2c
    assert h["confirm"] == _hmac.new(k_s2c, f"{label} confirm".encode(), hashlib.sha256).hexdigest()

    def open_(key, sealed_hex, aad):
        blob = bytes.fromhex(sealed_hex)
        return AESGCM(key).decrypt(blob[:12], blob[12:], aad)

    req = v["request"]
    req_nonce = bytes.fromhex(req["nonce_hex"])
    assert req["aad"] == f"{label}\n{sid}\nc2s"
    assert open_(k_c2s, req["sealed_hex"], req["aad"].encode()).decode() == req["plaintext"]
    assert bytes.fromhex(req["sealed_hex"])[:12] == req_nonce

    def aad_response(index, last):
        return f"{label}\n{sid}\ns2c\n".encode() + req_nonce + index.to_bytes(4, "big") + bytes([int(last)])

    frames = [v["unary_response"]] + v["stream_response"]
    for f in frames:
        assert bytes.fromhex(f["aad_hex"]) == aad_response(f["index"], f["last"])
        assert open_(k_s2c, f["sealed_hex"], aad_response(f["index"], f["last"])).decode() == f["plaintext"]
    stream = v["stream_response"]
    assert [f["last"] for f in stream] == [False, False, True] and stream[-1]["plaintext"] == ""
    # nothing opens out of its place
    for wrong in (lambda: open_(k_s2c, stream[1]["sealed_hex"], aad_response(0, False)),          # reordered
                  lambda: open_(k_s2c, stream[1]["sealed_hex"], aad_response(1, True)),           # passed off as the end
                  lambda: open_(k_s2c, req["sealed_hex"], req["aad"].encode()),                   # turned around
                  lambda: open_(k_c2s, stream[0]["sealed_hex"], aad_response(0, False)),
                  lambda: open_(k_s2c, stream[0]["sealed_hex"],
                                f"{label}\n{sid}\ns2c\n".encode() + bytes(12) + (0).to_bytes(4, "big") + b"\x00")):
        with pytest.raises(InvalidTag):
            wrong()


# --- governance statement for callers (specs/02 §5) ----------------------------------------------

def test_governance_statement_vector():
    v = load("governance-statement.json")
    pub = v["instance_pubkey"]
    for name, case in v["cases"].items():
        st = mv.verify_statement(case["document"], pub, now=1767225700)
        assert mv.keeps_private_turns(st) is case["keeps_private_turns"], name
    floor = v["cases"]["device with a floor"]["document"]["statement"]
    assert floor["private_turns"]["floor"] == "private" and floor["untrusted_scan"] == "off"
    assert set(floor["agent"]) == {"id", "key_fp"} and len(floor["agent"]["key_fp"]) == 16
    doc = v["cases"]["forwards"]["document"]
    # a statement edited to say the opposite, an old one, another key's, another kind of signed value
    edited = {**doc, "statement": {**doc["statement"], "private_turns": v["cases"]["refuses"]["document"]["statement"]["private_turns"]}}
    with pytest.raises(mv.VerifyError, match="signature invalid"):
        mv.verify_statement(edited, pub)
    with pytest.raises(mv.VerifyError, match="not recent"):
        mv.verify_statement(doc, pub, now=1767225600 + 3600)
    with pytest.raises(mv.VerifyError, match="different key"):
        mv.verify_statement(doc, "ab" * 32)
    posture = load("posture-attestation.json")
    posture = posture.get("document", posture)
    with pytest.raises(mv.VerifyError):
        mv.verify_statement({"statement": posture["attestation"], "sig": posture["sig"], "pubkey": posture["pubkey"]}, pub)
    with pytest.raises(mv.VerifyError):
        mv.verify_posture({"attestation": doc["statement"], "sig": doc["sig"], "pubkey": doc["pubkey"]}, pub)


# --- control-plane payload (specs/10 §3) and customer guard (specs/11) ---------------------------

def test_control_plane_payload_vector():
    v = load("control-plane-payload.json")
    for name, case in v["cases"].items():
        call = lambda: mv.verify_payload(case["body"].encode("utf-8"), case["signature"], v["control_plane_pubkey"],
                                         now=v["verify_at"], last_issued=v["last_accepted_issued_at"])
        if case["ok"]:
            assert call()["profiles"], name
        else:
            with pytest.raises(mv.VerifyError, match=case["error"]):
                call()
    # the shape cases are a gateway's to accept or reject (specs/10 §1, §3); their signatures all
    # verify, so a payload refused for its shape was not refused for its signature
    shapes = v["shape_cases"]
    assert sum(c["ok"] for c in shapes.values()) == 1 and len(shapes) >= 5
    for name, case in shapes.items():
        doc = mv.verify_payload(case["body"].encode("utf-8"), case["signature"], v["control_plane_pubkey"],
                                now=v["verify_at"], last_issued=v["last_accepted_issued_at"])
        entry = next(iter(doc["profiles"].values()))
        assert entry["require_sandbox"] is True and "42" in doc["account_rules"], name


def test_governance_statement_15_policy_vector():
    """OAA 1.5: the policy a statement names for its caller, and receipts held against it."""
    v = load("governance-statement-1.5.json")
    pub, now, h = v["instance_pubkey"], v["verify_at"], v["policy_hash"]
    assert mv.canonical_sha256(v["policy"]) == h
    # the document is the whole specs/10 §1 object, filled from the profile's policy, and nothing else
    assert mv.policy_object(v["profile_policy"]) == v["policy"] and mv.policy_object(v["policy"]) == v["policy"]
    assert set(v["policy"]) == set(mv.POLICY_DEFAULTS) | {"sandbox"} and "judge_model" not in v["policy"]
    assert v["policy"]["rules"]["injection"]["enabled"] is True and v["policy"]["require_attestation_tools"] is False
    named = {n: mv.statement_policy(mv.verify_statement(c, pub, now=now)) for n, c in v["cases"].items()}
    assert named == {"hash only": (h, None), "hash and document": (h, v["policy"]), "names no policy": (None, None)}
    for case in v["reject"]:
        with pytest.raises(mv.VerifyError, match=case["error"]):
            mv.verify_statement(case["document"], pub, now=now)
    # a 1.4 verifier's view: the signature of every one of them is valid
    for case in v["reject"]:
        body = case["document"]["statement"]
        assert mv.ed25519_ok(pub, mv.canonical(body).encode("utf-8"), case["document"]["sig"]), case["reason"]
    stated = v["cases"]["hash only"]["statement"]
    for r in v["receipts"]:
        facts = mv.verify_receipt(r["receipt"], pub)
        if "error" in r:
            with pytest.raises(mv.VerifyError, match=r["error"]):
                mv.receipt_against_statement(facts, stated)
        else:
            assert mv.receipt_against_statement(facts, stated) == r["result"], r["reason"]
    # the receipt naming the stated policy also verifies against the document itself (specs/03 §2 step 6)
    mv.verify_receipt(v["receipts"][0]["receipt"], pub, request=v["request"], policy=v["policy"])


def test_a_required_sandbox_is_stated_as_a_required_attestation():
    st = load("governance-statement.json")["cases"]["required sandbox"]["document"]["statement"]
    assert st["policy"]["require_attestation"] is True and st["policy"]["enabled"] is False


def test_customer_guard_vector():
    v = load("customer-guard.json")
    req = v["request"]
    body = req["body"].encode("utf-8")
    assert mv.guard_request_message(req["path"], req["headers"]["x-malgra-tenant"], req["headers"]["x-malgra-request-ts"],
                                    req["headers"]["x-malgra-request-nonce"], body).decode() == req["signed_message"]
    mv.verify_guard_request(req["path"], req["headers"], body, v["gateway_pubkey"], now=v["verify_at"])
    for change in ({"x-malgra-tenant": "43"}, {"x-malgra-request-ts": str(int(req["headers"]["x-malgra-request-ts"]) + 1)}):
        with pytest.raises(mv.VerifyError):
            mv.verify_guard_request(req["path"], {**req["headers"], **change}, body, v["gateway_pubkey"], now=v["verify_at"])
    with pytest.raises(mv.VerifyError):
        mv.verify_guard_request("/v1/chat/completions", req["headers"], body, v["gateway_pubkey"], now=v["verify_at"])
    with pytest.raises(mv.VerifyError, match="not recent"):
        mv.verify_guard_request(req["path"], req["headers"], body, v["gateway_pubkey"], now=v["verify_at"] + 3600)
    request = json.loads(body)["request"]
    kw = dict(audience=v["audience"], guard_id=v["guard_id"], now=v["verify_at"])
    check = mv.verify_guard_verdict(v["verdict"], request, v["guard_public_key_pem"], **kw)
    assert check["labels"]["private"] is True and check["verdict"] == "allow"
    for name, case in v["refused_verdicts"].items():
        with pytest.raises(mv.VerifyError, match=case["error"]):
            mv.verify_guard_verdict(case["envelope"], request, v["guard_public_key_pem"], **kw)


# --- encrypted channel version 3 (specs/06 §6) ---------------------------------------------------

def test_channel_v3_vector():
    """Open the HPKE cipher with the handshake's X25519 key and the transcript as info, recompute
    the keys, and open the sealed envelope and the answer, from the specification alone."""
    import base64
    import hashlib
    import hmac as _hmac
    import json as _json
    import pytest
    from cryptography.hazmat.primitives import hashes, hpke, serialization
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    v = load("channel-v3.json")
    h, label = v["handshake"], "oaa-channel-3"
    sid, nonce = h["session_id"], h["client_nonce"]
    assert h["proof_message"] == f"{label} handshake\n{nonce}\n{h['ts']}"
    assert h["proof"] == _hmac.new(h["pre_shared_secret"].encode(), h["proof_message"].encode(), hashlib.sha256).hexdigest()
    sk = X25519PrivateKey.from_private_bytes(bytes.fromhex(h["kem_private_key_hex"]))
    assert sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex() == h["kem_public_key"]
    # the instance key signs the X25519 key for this session
    assert h["signed_message"] == f"{label}\n{sid}\n{h['kem_public_key']}"
    assert mv.ed25519_ok(h["server_pubkey"], h["signed_message"].encode(), h["server_sig"])
    transcript = f"{label}\n{sid}\n{nonce}\n{h['kem_public_key']}\n{h['server_pubkey']}"
    assert h["transcript"] == transcript
    suite = hpke.Suite(hpke.KEM.X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM)
    cipher = base64.b64decode(h["cipher"])
    ikm = suite.decrypt(cipher, sk, info=transcript.encode())
    assert ikm.hex() == h["secret_bytes_hex"] and len(ikm) == 32
    # bound to this handshake: another info (another session, version 2's label) does not open it
    for other in (transcript.replace(sid, "another-session"), transcript.replace(label, "oaa-channel-2")):
        with pytest.raises(Exception):
            suite.decrypt(cipher, sk, info=other.encode())
    salt = hashlib.sha256(transcript.encode()).digest()
    derive = lambda d: HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=f"{label} {d}".encode()).derive(ikm)
    k_c2s, k_s2c = derive("c2s"), derive("s2c")
    assert (k_c2s.hex(), k_s2c.hex(), salt.hex()) == (h["k_c2s_hex"], h["k_s2c_hex"], h["salt_hex"])
    assert h["confirm"] == _hmac.new(k_s2c, f"{label} confirm".encode(), hashlib.sha256).hexdigest()
    req = v["request"]
    blob = bytes.fromhex(req["sealed_hex"])
    assert req["aad"] == f"{label}\n{sid}\nc2s" and blob[:12].hex() == req["nonce_hex"]
    env = _json.loads(AESGCM(k_c2s).decrypt(blob[:12], blob[12:], req["aad"].encode()))
    assert env["headers"]["authorization"].startswith("Bearer ") and "x-malgra-attestation" in env["headers"]
    assert base64.b64decode(env["body_b64"]).decode() == req["body"]
    f = v["unary_response"]
    aad = f"{label}\n{sid}\ns2c\n".encode() + bytes.fromhex(req["nonce_hex"]) + (0).to_bytes(4, "big") + b"\x01"
    assert bytes.fromhex(f["aad_hex"]) == aad
    rb = bytes.fromhex(f["sealed_hex"])
    assert AESGCM(k_s2c).decrypt(rb[:12], rb[12:], aad).decode() == f["plaintext"]


# --- SMCP 4.0 (specs/08 §9) -----------------------------------------------------------------------

def test_smcp_v4_vector():
    """Recompute the SMCP 4.0 handshake and open every message from the formulas of specs/08 §9."""
    import base64
    import hashlib
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    v = load("smcp-v4.json")
    h, a = v["hello"], v["answer"]
    t = "\n".join(["smcp-4", h["client_id"], h["nonce"], h["eph"], ",".join(h["versions"]),
                   a["node_id"], a["nonce"], a["eph"], a["server_key"]])
    assert t == v["transcript"] and a["client_nonce"] == h["nonce"]
    assert mv.ed25519_ok(a["server_key"], ("smcp-4 server\n" + t).encode(), a["sig"])
    assert not mv.ed25519_ok(a["server_key"], t.encode(), a["sig"])
    p = v["client_proof"]
    assert mv.ed25519_ok(p["client_key"], ("smcp-4 client\n" + t).encode(), p["client_sig"])
    c_eph = X25519PrivateKey.from_private_bytes(bytes.fromhex(v["keys"]["client_ephemeral_private_hex"]))
    shared = c_eph.exchange(X25519PublicKey.from_public_bytes(bytes.fromhex(a["eph"])))
    assert shared.hex() == v["shared_secret_hex"]
    salt = hashlib.sha256(t.encode()).digest()
    k = {d: HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=f"smcp-4 {d}".encode()).derive(shared)
         for d in ("c2s", "s2c")}
    assert (k["c2s"].hex(), k["s2c"].hex(), salt.hex()[:32]) == (v["k_c2s_hex"], v["k_s2c_hex"], v["session_id"])
    seqs = {"c2s": 0, "s2c": 0}
    for m in v["messages"]:
        e, d = m["envelope"], m["direction"]
        aad = f"smcp-4 {d}\n{v['session_id']}\n{e['id']}\n{e['type']}\n{int(e['timestamp'])}\n{e['seq']}"
        assert aad == m["aad"] and e["seq"] == seqs[d] and e["encrypted"] is True and e["signature"] is None
        seqs[d] += 1
        blob = base64.b64decode(e["payload"]["ct"])
        assert AESGCM(k[d]).decrypt(blob[:12], blob[12:], aad.encode()).decode() == m["plaintext"]
        other = "s2c" if d == "c2s" else "c2s"
        try:
            AESGCM(k[other]).decrypt(blob[:12], blob[12:], aad.encode())
            raise AssertionError("opened with the other direction's key")
        except Exception as exc:
            assert not isinstance(exc, AssertionError)


# --- the operator's published keys (specs/01 §1) ----------------------------------------------

def test_the_gateway_is_checked_against_the_operators_document():
    import json as _j
    doc = (VEC / "key-rotation" / "instance-keys.json").read_text()
    assert mv.check_operator_keys(doc, doc)["status"] == "agrees"
    # several instances, keyed by id
    multi = _j.dumps({"instances": {"gw-1": _j.loads(doc), "gw-2": {"current": "ab" * 32, "rotations": []}}})
    assert mv.check_operator_keys(multi, doc, "gw-1")["status"] == "agrees"
    with pytest.raises(mv.VerifyError, match="several instances"):
        mv.check_operator_keys(multi, doc)
    # the operator's document stops before the last rotation: the gateway's key still follows from it
    d = _j.loads(doc)
    behind = {"current": d["rotations"][0]["new_pubkey"], "rotations": d["rotations"][:1]}
    r = mv.check_operator_keys(_j.dumps(behind), doc)
    assert r["status"] == "operator document behind" and r["rotations"] == len(d["rotations"]) - 1
    # a key the operator never published
    with pytest.raises(mv.VerifyError, match="does not follow"):
        mv.check_operator_keys(_j.dumps({"current": "cd" * 32, "rotations": []}), doc)
    # an operator document whose rotations do not lead to its current key
    with pytest.raises(mv.VerifyError, match="current key is not where"):
        mv.check_operator_keys(_j.dumps({"current": "cd" * 32, "rotations": d["rotations"]}), doc)



def test_the_operator_announces_the_next_key():
    import json as _j
    doc = _j.loads((VEC / "key-rotation" / "instance-keys.json").read_text())
    op = dict(doc, next="ab" * 32)
    r = mv.check_operator_keys(_j.dumps(op), _j.dumps(doc))
    assert r["status"] == "agrees" and r["next"] == "ab" * 32
    with pytest.raises(mv.VerifyError, match="not a new key"):
        mv.check_operator_keys(_j.dumps(dict(doc, next=doc["current"])), _j.dumps(doc))


# ------------------------------------------------------------------ retention (specs/12)
RET = load("retention/expected.json")


def _ret_lines(name):
    return (VEC / "retention" / name).read_text(encoding="utf-8").splitlines()


def _ret_rotations():
    return mv.load_rotations((VEC / "retention" / "rotated-instance-keys.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("case,expect", RET["ledger_cases"].items())
def test_retention_ledger_cases(case, expect):
    name = case.split(" ")[0]
    rotations = _ret_rotations() if expect.get("rotations") else None
    r = mv.verify_ledger(_ret_lines(name), RET["instance_pubkey"], allow_gaps=expect["mode"] == "slice",
                         tenant=expect.get("tenant"), rotations=rotations)
    assert r.ok is expect["ok"], r.error
    if not expect["ok"]:
        assert expect["error"] in r.error, r.error
        return
    for k in ("entries", "first_seq"):
        if k in expect:
            assert getattr(r, k) == expect[k], k
    if "pruned" in expect:
        assert r.pruned == (tuple(expect["pruned"]) if expect["pruned"] else None)
    if "tenant_range" in expect:
        assert r.tenant_range == tuple(expect["tenant_range"])
    if "note" in expect:
        assert any(expect["note"] in n for n in r.notes), r.notes
    if "notes" in expect:
        assert len(r.notes) == expect["notes"], r.notes


@pytest.mark.parametrize("case,expect", RET["audit_cases"].items())
def test_retention_receipts_before_and_after_the_cut(case, expect):
    r = mv.audit_receipts(_ret_lines(case), RET["receipts"], RET["instance_pubkey"], tenant=expect.get("tenant"))
    assert r.ok is expect["ok"], r.problems
    if expect.get("ledger_fails"):
        assert "ledger does not verify" in r.problems[0]
        return
    assert (r.checked, r.tenant_checked, r.before_retained) == (
        expect["checked"], expect["tenant_checked"], expect["before_retained"])


def test_cli_reports_the_deletion_and_its_period():
    out = subprocess.run([sys.executable, str(ROOT / "verifier" / "oaa_verify.py"), "ledger",
                          str(VEC / "retention" / "pruned-once.jsonl"), "--pubkey", RET["instance_pubkey"]],
                         capture_output=True, text=True)
    assert out.returncode == 0, out.stdout
    assert "retention: starts at seq" in out.stdout and "180 days" in out.stdout
    out = subprocess.run([sys.executable, str(ROOT / "verifier" / "oaa_verify.py"), "ledger",
                          str(VEC / "retention" / "cut-too-far.jsonl"), "--pubkey", RET["instance_pubkey"]],
                         capture_output=True, text=True)
    assert out.returncode == 1 and "more was removed than was recorded" in out.stdout


def test_retention_receipts_across_a_restore():
    case = RET["restored_audit"]
    r = mv.audit_receipts(_ret_lines(case["file"]), RET["restored_receipts"], RET["instance_pubkey"])
    assert r.ok is case["ok"]
    assert (r.checked, r.lost_in_restore, len(r.problems)) == (case["checked"], case["lost_in_restore"], case["problems"])


def test_posture_vector_against_its_ledger():
    body = mv.verify_posture(load("posture-attestation.json")["document"], PUB)
    notes = mv.check_posture_ledger(body, (VEC / "ledger" / "valid.jsonl").read_text().splitlines(), PUB)
    assert any("cannot be checked" in n for n in notes)
    out = subprocess.run([sys.executable, str(ROOT / "verifier" / "oaa_verify.py"), "attestation",
                          str(VEC / "posture-attestation.json"), "--pubkey", PUB,
                          "--ledger", str(VEC / "ledger" / "valid.jsonl")], capture_output=True, text=True)
    assert out.returncode == 0 and "bound to the ledger" in out.stdout, out.stdout


# ------------------------------------------------------------- OAA 1.2 (specs/02, 03, 15)
R12 = load("receipt-1.2.json")


def test_receipt_12_fields():
    f = mv.verify_receipt(R12["receipt"], R12["instance_pubkey"], R12["request"], R12["policy"],
                          bytes.fromhex(R12["sent_hex"]))
    assert (f["caller_id"], f["caller_key"]) == ("attested", "pinned")
    assert [d["name"] for d in f["detectors"]] == ["builtin", "custom"]
    assert mv.verify_receipt(R12["asserted"], R12["instance_pubkey"])["caller_id"] == "asserted"
    t = mv.verify_receipt(R12["token"], R12["instance_pubkey"])
    assert (t["caller_id"], t["caller_key"]) == ("token", "resolver")


def test_receipt_12_policy_and_sent_bytes_are_checked():
    with pytest.raises(mv.VerifyError, match="policy_hash"):
        mv.verify_receipt(R12["receipt"], R12["instance_pubkey"], policy=R12["wrong_policy"])
    with pytest.raises(mv.VerifyError, match="sent_sha256"):
        mv.verify_receipt(R12["receipt"], R12["instance_pubkey"], sent=b"other bytes")
    # an older receipt names neither: asked to check them, the verifier says so
    with pytest.raises(mv.VerifyError, match="no policy_hash"):
        mv.verify_receipt(load("receipt.json")["receipt"], load("receipt.json")["instance_pubkey"], policy=R12["policy"])


@pytest.mark.parametrize("case", R12["reject"], ids=lambda c: c["reason"])
def test_receipt_12_bad_fields_are_rejected(case):
    with pytest.raises(mv.VerifyError):
        mv.verify_receipt(case["receipt"], R12["instance_pubkey"])


# ------------------------------------------------------------- OAA 1.4 draft (specs/03 §1, §5)
R14 = load("receipt-1.4.json")


def test_a_refusal_names_its_policy():
    f = mv.verify_receipt(R14["refusal"], R14["instance_pubkey"], R14["request"], R14["policy"])
    assert (f["route"], f["policy"], f["rule"]) == ("none", "block", "injection")
    assert f["policy_hash"] == mv.canonical_sha256(R14["policy"]) and "sent_sha256" not in f and "caller_id" not in f
    assert f == R14["body"]
    with pytest.raises(mv.VerifyError, match="not of this policy document"):
        mv.verify_receipt(R14["refusal"], R14["instance_pubkey"], policy=R14["wrong_policy"])


def test_a_refusal_names_the_caller_the_signer_identified():
    f = mv.verify_receipt(R14["caller_refusal"], R14["instance_pubkey"], R14["request"], R14["policy"])
    assert (f["route"], f["caller_id"], f["caller_key"]) == ("none", "token", "pinned")
    assert f["policy_hash"] == mv.canonical_sha256(R14["policy"]) and "sent_sha256" not in f


def test_a_pii_refusal_names_its_detectors():
    f = mv.verify_receipt(R14["pii_refusal"], R14["instance_pubkey"], R14["pii_request"], R14["policy"])
    assert f["rule"] == "pii_block" and [d["name"] for d in f["detectors"]] == ["builtin", "custom"]


def test_a_refusal_before_any_policy_names_none():
    f = mv.verify_receipt(R14["no_policy"], R14["instance_pubkey"], R14["request"])
    assert f["rule"] == "caller_unknown" and "policy_hash" not in f
    with pytest.raises(mv.VerifyError, match="names no policy_hash.*a refusal names it from OAA 1.4"):
        mv.verify_receipt(R14["no_policy"], R14["instance_pubkey"], policy=R14["policy"])
    # an answer without policy_hash gets the plain message
    with pytest.raises(mv.VerifyError, match="check the policy against$"):
        mv.verify_receipt(load("receipt.json")["receipt"], load("receipt.json")["instance_pubkey"], policy=R14["policy"])


@pytest.mark.parametrize("case", R14["reject"], ids=lambda c: c["reason"])
def test_receipt_14_bad_refusals_are_rejected(case):
    with pytest.raises(mv.VerifyError):
        mv.verify_receipt(case["receipt"], R14["instance_pubkey"])


def test_earlier_refusals_still_verify():
    # a refusal of version 1.3 or earlier names no policy: it verifies as before
    tc = json.loads((ROOT / "vectors" / "tenant-chain" / "expected.json").read_text())
    refusals = [r for r in _receipts_in(tc) if _body(r).get("route") == "none"]
    assert refusals, "the tenant-chain vectors hold a refusal"
    for r in refusals:
        assert "policy_hash" not in _body(r)


def test_cli_refusal_against_its_policy(tmp_path):
    pol = tmp_path / "policy.json"
    pol.write_text(json.dumps(R14["policy"]))
    cmd = [sys.executable, str(ROOT / "verifier" / "oaa_verify.py"), "receipt", R14["refusal"],
           "--pubkey", R14["instance_pubkey"], "--policy", str(pol)]
    assert subprocess.run(cmd, capture_output=True).returncode == 0
    pol.write_text(json.dumps(R14["wrong_policy"]))
    assert subprocess.run(cmd, capture_output=True).returncode != 0


def _body(receipt: str) -> dict:
    return json.loads(mv.b64url_decode(receipt.split(".")[1]))


def _receipts_in(v):
    if isinstance(v, str):
        if v.startswith("v1.") and v.count(".") == 2:
            yield v
    elif isinstance(v, dict):
        for x in v.values():
            yield from _receipts_in(x)
    elif isinstance(v, list):
        for x in v:
            yield from _receipts_in(x)


def test_posture_names_its_build():
    p = load("posture-build.json")
    body = mv.verify_posture(p, R12["instance_pubkey"])
    mv.check_posture_build(body, bytes.fromhex(p["binary_hex"]))
    with pytest.raises(mv.VerifyError, match="build.sha256"):
        mv.check_posture_build(body, bytes.fromhex(p["front_binary_hex"]))
    with pytest.raises(mv.VerifyError, match="no build"):
        mv.check_posture_build(mv.verify_posture(load("posture-attestation.json"), R12["instance_pubkey"]), b"x")


def test_cli_receipt_12(tmp_path):
    pol, sent = tmp_path / "policy.json", tmp_path / "sent.bin"
    pol.write_text(json.dumps(R12["policy"]))
    sent.write_bytes(bytes.fromhex(R12["sent_hex"]))
    cmd = [sys.executable, str(ROOT / "verifier" / "oaa_verify.py"), "receipt", R12["receipt"],
           "--pubkey", R12["instance_pubkey"], "--policy", str(pol), "--sent", str(sent)]
    assert subprocess.run(cmd, capture_output=True).returncode == 0
    pol.write_text(json.dumps(R12["wrong_policy"]))
    assert subprocess.run(cmd, capture_output=True).returncode != 0
