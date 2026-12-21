# 01 — Decision records (the signed ledger)

A gateway writes one **decision record** for each governance event: a block, a masking, an allowed
call, a key change. The records form a hash chain, and each one is signed with the gateway's
**instance key** (ed25519). Anyone who holds the instance public key can check offline that no record
was altered, reordered or inserted after it was written.

## 1. Instance key

The gateway has one long-lived ed25519 key. A gateway MUST keep the private key outside anything it
logs or exports. The key can be replaced without every verifier pinning anew: the ledger records the
change itself (§7).

Verifiers pin the public key, so they need it from somewhere other than the gateway they are about
to check:

- The operator MUST publish the instance public key, and every rotation (§7), through a channel it
  controls that does not depend on the gateway, in the form of §7.1 (plus `next`, below). It SHOULD be the document
  `https://<operator domain>/.well-known/oaa-instance-keys.json`; a deployment without such a
  domain (an isolated network, say) uses another channel its verifiers can reach, and says which.
  The operator SHOULD show the key on a page people read as well. While a rotation is prepared (§7), the document also
  names the key that comes next, as `"next": "<hex>"`; it is not yet a key of the ledger. A gateway serving several instances lists each, keyed
  by instance id: `{"instances": {"<instance_id>": <the §7.1 document>}}`.
- That place is the channel of §7.3: a key announced after a compromise is announced there.
- When the current key is committed to its successor (§7.4), the document states the commitment as
  `"next_pubkey_sha256": "<hex>"`. A verifier that pins a key from the document pins the commitment
  with it.
- A gateway MUST serve `GET /v1/instance-keys` (§7.1) to anyone, without a credential. A verifier
  that has pinned a key from the operator's document can then follow rotations from the gateway.
- A verifier SHOULD pin from the operator's published document, and check that the gateway's
  `current` key agrees with it, or follows from it by rotations.

## 2. Record

A record is a JSON object written as one line of a file (JSON Lines), in `seq` order.

| Field | Type | Meaning |
|---|---|---|
| `seq` | integer | Position in the ledger, starting at 0 and increasing by 1. |
| `ts` | integer | When the event happened (specs/00 §6). |
| `action` | string | What happened (§4). |
| `result` | string or null | `ok`, `warn`, `deny`, `error`, or `withheld` (a part of the request was removed and the rest served, specs/10 §7). |
| `decision` | string or null | The specific outcome: a rule name, a masking mode, a rejection reason. |
| `detail` | string or null | Facts about the event: mostly space-separated `key=value` pairs (counts, kinds, tiers), some a short fixed sentence. **Never request content, never a secret.** |
| `tenant` | string or null | The account the caller belongs to, when known (specs/10). |
| `profile` | string or null | The governance profile the request ran under (specs/10). |
| `caller` | string or null | `sha256:` followed by the first 16 hex characters of SHA-256 of the caller's credential. It is enough to group one caller's records, but it is neither the credential nor the full lookup hash. |
| `req` | string or null | A random 16-hex id shared by every record that one request produced. |
| `agent_id`, `role`, `on_behalf_of`, `handle`, `target`, `purpose` | string or null | Identity and tool context, where the event has them. |
| `prev` | string | The `hash` of record `seq - 1`. The first record (`seq` 0) uses 64 zeros. |
| `prev_ts` | integer or null | The `ts` of record `seq - 1`; `null` on the first record (`seq` 0). |
| `tseq` | integer | Only on a record with a `tenant`: its position among **that tenant's** records, starting at 0 and increasing by 1 (§5.3). |
| `tprev` | string | Only with `tseq`: the `hash` of that tenant's previous record. The tenant's first record uses 64 zeros. |
| `tprev_seq` | integer or null | Only with `tseq`: the `seq` of that tenant's previous record. `null` when `tseq` is 0. |
| `tprev_ts` | integer or null | Only with `tseq`: the `ts` of that tenant's previous record. `null` when `tseq` is 0. |
| `hash` | string | `canonical_sha256` of the record without `hash` and `sig` (specs/00 §3). |
| `sig` | string | ed25519 signature, made with the instance key, over the **ASCII bytes of the hex `hash` string** (64 bytes), not over the raw digest. |

A gateway MAY add fields. Every field other than `hash` and `sig` is covered by `hash`, so a verifier
needs no list of fields: it removes `hash` and `sig`, canonicalises what remains, and hashes it.

Writers SHOULD include all the fields above, using `null` where one does not apply, so that every
record has the same shape.

`tprev_seq` and `tprev_ts` say where and when the tenant's previous record was, inside a record
that is signed when it is written. A tenant's slice then shows how far apart its records sit in the
ledger, and a later reader can judge a statement about an earlier record from a record it still
holds. Records written before a gateway kept the two fields carry neither.

`prev_ts` does the same for the ledger as a whole: every record states, inside its signed body, when
the record before it was written. A record whose `ts` was set back shows it in its own body, and a
reader can check the order of the ledger in time at every record it holds, also after the records
before it were deleted (specs/12). A gateway MUST write `prev_ts` on every record. Records written
before a gateway kept it carry none; once a ledger has a record with `prev_ts`, every later record
has one.

## 3. Writing

1. Build the record with `seq` set to the previous `seq + 1` (or 0), `prev` set to the previous
   `hash` (or 64 zeros) and `prev_ts` set to the previous record's `ts` as it was written (or
   `null`).
2. `hash = canonical_sha256(record)`.
3. `sig = hex(ed25519_sign(instance_key, ascii(hash)))`.
4. Append `canonical(record with hash and sig)` and a newline.

The record becomes the chain head only once it is written: a record that could not be written is
not the `prev` of the next one, and no receipt pins it (specs/03 §1). Written means on stable
storage: the writer flushes the record to the device (for example `fsync`/`fdatasync`) before the
chain advances, so a host crash cannot lose a record a receipt already pinned. A writer MAY offer
to skip this for test setups; it MUST NOT be skipped in production. A partly written line is
removed again, so the next record starts on a line of its own; that includes one an earlier
process left when it stopped mid-write, which the writer removes when it starts (a last line that
is a whole record and only lacks its newline gets the newline instead). After a restart the writer
continues the chain from the last whole record of the file.

A record's `ts` MUST NOT be less than the `ts` of the record before it. When the host clock steps
back, the writer repeats the previous `ts` until the clock has caught up, so the order of the ledger
is also its order in time. A verifier checks this through `prev_ts` (§5.1).

A writer counts the records it could not write. The first time it can write again it MUST first
write a `ledger_recovered` record (§4) that says how many were lost and since when, so that the gap
is itself on record. A gateway MAY be set to serve no request it cannot record: while the ledger
cannot be written it then refuses every governed request with HTTP 503 and the code
`audit_unavailable`, before any model or tool is contacted. The request during which the ledger
first failed is still served; the refusal starts with the next one. Which of the two a gateway
does is part of its posture (specs/02 §1).

### 3.1 A ledger restored from a backup

A ledger restored from a backup lacks the records written after the backup was made, and the
gateway would go on from the backup's last record: the `seq`s of the lost records would be given
again to new ones, and every receipt that pinned a lost record would seem contradicted. So the
first record a gateway writes on a restored ledger MUST be a `ledger_restored` record (`tenant`
null) that says so:

| Field | Value |
|---|---|
| `action` | `ledger_restored` |
| `restored_through_seq` | the `seq` of the last record of the restored ledger: `seq - 1` |
| `lost_through_seq` | the `seq` of the last record the gateway had written before the loss, as far as the operator knows it (from the last receipt, posture or export it holds); `null` when it does not know |
| `lost_through_hash` | that record's `hash`, or `null` |

Records after it continue the chain from it, so the restored ledger verifies as before. The record
does not bring the lost records back and does not prove how many there were; it puts the loss on
record, at a point that receipts issued afterwards pin. How a verifier judges receipts that pinned a
lost record is §5.4. A restore is something the operator does (the gateway cannot tell a restored
file from one that was never longer), so the operator tells the gateway before it starts again; an
operator that restores without doing so leaves receipts that the ledger contradicts.

## 4. Record vocabulary

`action` names in use. A verifier MUST NOT reject a record because it does not know its action. A
record written about a request after its response has gone carries the token `late=1` in its
`detail`; the request's receipt does not cover it (specs/03 §1).

The `detail` column gives the keys and tokens every gateway writes. The set is open: a gateway MAY
add keys of its own (never content, never a secret), and a reader MUST ignore keys it does not know.
A `decision` or `result` the table does not list for an action is read in the same way.

| `action` | `result` | `decision` | `detail` |
|---|---|---|---|
| `policy_block` | `deny` | the rule name | `severity=<s> tier=pattern\|judge\|judge_unavailable\|regex\|account_prompt\|account_answer`; the account tiers are a tenant's own prompt and answer rules (specs/10 §7), named `account.<name>`. An answer refused past the hold limit (`account.answer_too_long`) adds `held_limit=<bytes>` |
| `policy_block` | `withheld` | the rule name | as above, plus `withheld=<n>`: the parts withheld from the model (specs/10 §7); for an account answer rule that replaced matches in the answer, `redacted=<n>` instead |
| `policy_flagged` | `warn` | the rule or detector | as above |
| `pii_tokenized` | `ok` | `tokenize`, `redact`, `warn` or `mixed` | `redactions=<n> kinds=<K1>,<K2>`, plus `actions=<K>=<a>,…` when `mixed` |
| `pii_blocked` | `deny` | `block` or `mixed` | as above: counts and kinds only, never values |
| `inference_allowed` | `ok` | `allow` | `policy=on\|off pii=<…> route=local\|frontier model=<name>`; `pii` is one token (`none`, `not_scanned` for a body nothing could read such as audio, or the summary with commas). `model` is the model that answered, as in the receipt (specs/03 §1), with whitespace and control characters replaced by `_` and cut at 128 characters; left out when unknown |
| `request_rejected` | `deny` | `duplicate_keys` | a request body that repeats a key inside one object, refused before any check read it (specs/00 §3) |
| `request_rejected` | `deny` | `header_conflict` | OAA 1.3: a request that carries a header under both of its names with different values, refused before anything read either (specs/00 §2.1) |
| `private_answer_verified` | `ok` | `allow` | guard id, `operated_by=customer\|operator`, the model that answered, `stream=0\|1`: a private turn answered by a guard (specs/11 §3) |
| `attestation_verified` | `ok` | `allow` | `prompt_sha256=… checks=<n> spans=<n> mcp=<n> sandbox=<label> key=resolver\|global`, plus `launcher=<id>` and triage labels when present |
| `attestation_rejected` | `deny` | the reason code (specs/04 §6) | the reason |
| `attested_private_blocked` | `deny` | `attested_private_no_local` | a request attested as private had no local model to run on (specs/04 §3) |
| `own_model_unavailable` | `deny` | `own_model_unavailable` | a caller asked for its account's own model and none could answer the turn (specs/11 §3); a short fixed sentence says why |
| `guard_verified`, `guard_block`, `guard_unavailable`, `guard_rejected` | | | guard id, verdict, `private`, PII kinds and counts (specs/11 §5) |
| `client_flag_cleared`, `client_flag_allowed` | `ok` | `customer_guard` (the customer's guard cleared the flag; not a refusal code) or `allow` | the client's flag: check name, version and score (specs/04 §8) |
| `client_flag_blocked` | `deny` | `client_flag_unverified` | as above |
| `client_refusal` | `deny` | the refusing check's name | check version and score, `text_sha256`, `chars`, `ts`, `prev` (specs/04 §9) |
| `client_refusal_rejected` | `deny` | the reason code | the reason |
| `mcp_tool_call` | `ok`, `deny`, or `error` (the tool answered with an error) | `allowed`, `denied` or `blocked` | the PII summary of the arguments when values were masked (as in `inference_allowed`), `pii_in_result` when the result held PII, or the reason of a refusal; `target` names the server, `purpose` the tool |
| `mcp_tool_drift` | `deny` | `blocked` | a tool definition changed since it was pinned |
| `tool_egress_block`, `tool_egress_warn` | | | finding kinds only |
| `governance_downgrade` | | | a posture weaker than the strict profile requires |
| `profiles_updated` | `ok` | `resolver` | `version=<v> entries=<n> definitions=<m> definitions_fp=<16 hex>`; the reference gateway adds `agent_keys=<n> launchers=<n> account_rules=<n>` (counts only) |
| `profiles_update_rejected` | `error` | | a payload arrived and was refused: shape, field, signature or limit, never payload content. Written once per distinct reason |
| `profiles_poll_failed` | `error` | `resolver` | the control plane could not be reached; no payload arrived. Written once when polls start failing, not for every failed poll. The reason may name the address polled; it never carries the poll's credential |
| `key_rotated` | `ok` | | the instance key changed (§7): `old_pubkey`, `new_pubkey` |
| `key_committed` | `ok` | | OAA 1.3: the key in use committed to its successor (§7.4): `pubkey`, `next_pubkey_sha256` |
| `mcp_tenant_server` | `error` | `unavailable` | a tenant's tool server could not be connected; `target` names it |
| `mcp_tenant_trust` | `ok` | | a tenant's tool server key was trusted by the operator; `target` names it |
| `mcp_tenant_trust` | `ok` | `pins_forgotten` | the operator dropped the pinned tool definitions of a tenant's server, so that they are pinned anew: `<n> pin(s)` |
| `auth_failed` | `deny` | `unknown_credential`, `missing_credential`, `admin_credential`, `agent_token_invalid`, `agent_token_missing` or `resolver_stale` | `suppressed=<n>`; `caller` when a credential was presented (§4.1) |
| `auth_failed` | `deny` | `flood` | `refused=<n> callers=<m>` (§4.1) |
| `gateway_started` | `ok` | | `version=<v> config_hash=<64 hex\|none> prior=clean\|unclean\|first fsync=on\|off on_failure=serve\|refuse` (§4.1) |
| `ledger_pruned` | `ok` | | a deletion of the records before a cut, written before anything is removed; its fields are specs/12 §4 |
| `tenant_pruned` | `ok` | | on a tenant's chain: that tenant's records the same deletion removes (specs/12 §4) |
| `ledger_restored` | `warn` | | the ledger was restored from a backup and lost the records after it (§3.1) |
| `gateway_stopped` | `ok` | | `reason=signal`: the gateway was told to stop and stopped in order |
| `core_started` | `ok` | | the signer apart from the gateway started (OAA 1.2, specs/15 §3): its version in `detail` |
| `core_stopped` | `ok` | | the signer apart from the gateway was told to stop (specs/15 §3) |
| `config_changed` | `ok` | | `config_hash=<64 hex\|none> prior=<64 hex\|none> cause=control_plane\|reload\|patch` (§4.1) |
| `audit_exported` | `ok` | | `tenant=<t\|*> action=<a\|*> seq=<first>-<last> records=<n> exports=<k>`; `caller` is the credential that read (§4.1) |
| `ledger_recovered` | `warn` | | `lost=<n> since_ts=<ts>`: records that could not be written, and the `ts` the first of them would have carried (§3) |
| `admin_config_patch` | `ok` | | `sections=<s1>,<s2>`: configuration sections changed through the control interface |
| `admin_reload` | `ok` | | the gateway read its configuration again |
| `cred_vend` | `ok` or `deny` | `allowed` or `denied` | a short-lived credential for a tool was issued to an agent, or refused: `agent_id`, `on_behalf_of`, `purpose`, `target`, `role`, and `handle` when issued |
| `evidence_pack_issued` | `ok` | | the seal of an evidence pack, on the tenant's chain: the record carries `pack_sha256` as a field of its own, and `agent_id` names who asked for the seal (specs/13 §2) |

### 4.1 Records about the gateway itself

These records have no `tenant` and are on no tenant chain.

- **`gateway_started`** is written once the ledger is open, before the gateway serves. `prior`
  says how the ledger was left: `clean` when its last record is a `gateway_stopped` (key rotations
  after it do not count), `first` for an empty ledger, `unclean` otherwise: the gateway before it
  stopped without saying so. A stop and the next start are therefore both on record, and a missing
  stop shows as `unclean`.
- **`config_changed`** is written whenever the `config_hash` the gateway runs under (specs/02 §1)
  changes after the start: the control plane sent other governance, or a reload or a change through
  the control interface applied a section. It names the new hash, the one before it and the cause;
  nothing is written when a reload leaves the hash as it was. With `gateway_started` it puts every
  `config_hash` a posture attestation can state on the ledger: the hash in a posture is the one in
  the last `gateway_started` or `config_changed` record before the posture's `ledger.next_seq`.
- **`auth_failed`** records a caller the gateway refused for its credential, or because its map of
  callers is too old to trust (`resolver_stale`, specs/10 §3). So that refusals cannot
  fill the ledger, a gateway writes at most one such record per caller and reason in 60 seconds and
  at most 30 in 60 seconds in all. Further refusals of the same caller are counted and reported as
  `suppressed` in one more record for that caller once the 60 seconds have passed; refusals beyond
  the overall limit are counted and reported in one record with the decision `flood`. The records and their counts add up to the
  number of refusals.
- **`audit_exported`** records that records were read through the export (§6), and by which
  credential. A gateway writes at most one per credential and filter (`tenant`, `action`) in 24
  hours: the first export in that time is recorded at once, the later ones are counted, and the
  next record covers them (`exports`, the sum of `records`, the whole `seq` range; `seq=-` when
  nothing was read). The 24 hours run from the last such record in the ledger, also across a
  restart. A gateway that stops while it has exports counted writes them in one more record, which
  starts the next 24 hours. It is never on
  a tenant chain, so that a tenant's export does not change that tenant's head.

Older ledgers carry earlier spellings, which a verifier reads as follows: before version 1.53 of the reference gateway a
poll that reached no control plane was also written as `profiles_update_rejected`; before its version
1.52 a record of any action could carry `success`, `blocked`, `denied` or `warning` as its `result`
(seen on `mcp_tool_call`, `mcp_tenant_trust`, `admin_reload`, `admin_config_patch`, `cred_vend` and
`governance_downgrade`), meaning `ok`, `deny`, `deny` and `warn`; before its version 1.58 no
`config_changed` was written, so a hash the control plane or a reload set appears only in postures.
None of this affects the chain.

## 5. Verifying

### 5.1 Full ledger

Read the lines in order and skip blank ones. For each record:

1. It MUST be a JSON object with a string `hash` and a non-negative integer `seq`.
2. `seq` MUST equal the previous `seq + 1`, or 0 for the first record. (A file whose first record
   has `seq` above 0 is what a recorded deletion left: specs/12 §5.1.)
3. `prev` MUST equal the previous record's `hash`, or 64 zeros when `seq` is 0.
4. `canonical_sha256(record without hash and sig)` MUST equal `hash`.
5. With a public key: `sig` MUST be a valid ed25519 signature over `ascii(hash)`.
6. Time: where the record carries `prev_ts`, it MUST be `null` when `seq` is 0 and a non-negative
   integer otherwise, it MUST NOT be greater than the record's own `ts`, and it MUST equal the
   previous record's `ts`. Once a record carries `prev_ts`, every later record MUST carry it. So a
   `ts` that steps back fails at the record where it does, from the first record with `prev_ts` on.

The first failure stops verification and is reported with its `seq`. Success yields the head
(`seq`, `hash`) and the number of entries. A `ledger_restored` record (§3.1) MUST name the record
before it as `restored_through_seq`; the verifier reports the loss it states.

### 5.2 A slice

A filtered export (for example one tenant's records, §6) is not a contiguous chain. In slice mode:

- `seq` MUST increase strictly, but MAY jump;
- `prev` is checked only where two records in the slice have adjacent `seq`s, and on a record whose
  `seq` is 0;
- step 6 is checked on every record that carries `prev_ts`, except that `prev_ts` is compared with
  the previous record's `ts` only where the two have adjacent `seq`s; once a record in the slice
  carries `prev_ts`, every later record in it MUST carry it;
- steps 4 and 5 are unchanged, so an altered or forged record fails exactly as in a full ledger.

On its own, slice mode cannot detect a record left out of the slice. The tenant chain (§5.3) can.

### 5.3 Tenant chains

A tenant usually sees only its own records, and in a slice the global chain has gaps by design. So
that a tenant can still establish that nothing of its own is missing, a gateway SHOULD give every
record that names a `tenant` two more fields: `tseq`, the record's position among that tenant's
records, and `tprev`, the `hash` of that tenant's previous record. Both are inside the hashed and
signed body, and both are assigned in the same step as `seq` and `prev`, so the order of a tenant's
records is the order of the ledger. One tenant's records thereby form a chain of their own.

In **tenant mode** a verifier is given a file that is meant to be everything the ledger holds for
one tenant, from some record of that tenant on:

- every record MUST name that tenant;
- `tseq` MUST increase by exactly 1 from record to record, and each `tprev` MUST equal the `hash`
  of the record before it. A record with `tseq` 0 MUST carry 64 zeros as `tprev`;
- the rules of §5.2 apply to `seq`, `prev`, `hash` and `sig`.

A slice from which a record was left out fails here, although every record in it is genuine. The
verifier reports the first and the last `tseq` it covered. A complete history starts at `tseq` 0; and
the last `tseq` MUST reach the tenant head pinned by the tenant's latest receipt (`tenant_seq` and
`tenant_hash`, specs/03), otherwise the slice was cut short.

In full mode (§5.1) a verifier MUST check every tenant's chain as well: it starts at `tseq` 0 (in a
file that starts after a deletion, where specs/12 §5.1 step 4 says) and runs without a gap. A ledger that was renumbered and signed again without one tenant's record
therefore fails even though its global chain is intact. In slice mode (§5.2) `tprev` is checked
wherever two records of a tenant in the slice have adjacent `tseq`s.

Where a record carries `tprev_seq` and `tprev_ts`, a verifier checks them in every mode: at `tseq`
0 both MUST be `null`; otherwise both MUST be non-negative integers, `tprev_seq` MUST be less than
the record's `seq`, `tprev_ts` MUST NOT be greater than the record's `ts`, and where the tenant's
previous record is in the file they MUST equal its `seq` and `ts`.

Once a tenant has a record with `tseq`, every later record of that tenant MUST have one. Records
without `tseq` come from a gateway, or from a time, without tenant chains: they verify as in §5.1 and
§5.2, and for them tenant mode reports that completeness cannot be established.

### 5.4 What verification proves

It proves that the records are the ones the key holder wrote, in that order, unaltered. On its own
it does not prove that the ledger is complete: a dishonest operator could withhold records, or show a
shortened or rewritten ledger.

Receipts close most of that gap. Each receipt pins the head of the ledger at the time of its response
(`ledger_seq` and `ledger_hash`, specs/03 §4), and for a tenant also the head of that tenant's own
chain (`tenant_seq` and `tenant_hash`), and a ledger shown later MUST agree with every receipt
anyone holds. A tenant that holds its latest receipt and its slice can therefore establish, without
seeing anyone else's records, that the slice is complete and unaltered up to that receipt. A decision that was recorded can therefore not be dropped or changed afterwards without
contradicting a receipt. What remains is a gateway that never writes a record in the first place; a
profile that records every allowed request and every refusal (specs/10), stated in the configuration
hash of the posture attestation (specs/02), makes such a gap visible as a request without records.
Since OAA 1.1, specs/14 narrows it further: each receipt counts its request's records, and
witnesses countersign the ledger head, so that a rewrite is caught also by those who hold no receipt.

After a restore (§3.1), a receipt that pinned a lost record finds another record, or none, at its
`ledger_seq`. A verifier counts it as **lost in the restore**, not as a contradiction, when all of
this holds: the file holds a `ledger_restored` record `R` with `R.restored_through_seq` below the
receipt's `ledger_seq`; the receipt's `ts` is before `R.ts`; and `R.lost_through_seq` is `null` or
not below the receipt's `ledger_seq`, with `R.lost_through_hash`, where given, equal to the
receipt's `ledger_hash` when the two `seq`s are equal. The tenant head such a receipt pins is lost
with it. Any other disagreement is a contradiction as before. The verifier reports every receipt it
counted so, and the restore itself, so that a reader sees what was lost and when.

## 6. Export

A gateway that exports records SHOULD send them as NDJSON with these response headers:

| Header | Value |
|---|---|
| `OAA-Ledger-Head-Seq` | the chain head's `seq` when the export started |
| `OAA-Ledger-Head-Hash` | the chain head's `hash` |
| `OAA-Ledger-Pubkey` | the instance public key (hex) |
| `OAA-Instance` | the instance id |
| `OAA-Audit-Next-Seq` | the `seq` to ask for next, for paging |

An export SHOULD accept these filters, all optional: `tenant`, `action`, `since_seq`, `since_ts` and
`until_ts` (both inclusive, specs/00 §6), and `req` (one request's records). A filtered export is a
slice (§5.2). An export is itself recorded (`audit_exported`, §4.1).

A verifier MUST check records against a key it pinned beforehand, not against the key in the header.
If the header key differs from the pinned key, the verifier MUST either follow the gateway's key
rotations from its pinned key to that key (§7) or report an identity change.

## 7. Key rotation

A gateway replaces its instance key by writing one record, **signed with the key in use until
then**:

| Field | Value |
|---|---|
| `action` | `key_rotated` |
| `old_pubkey` | the key that signs this record and everything before it since the previous rotation |
| `new_pubkey` | the key that signs every record after this one |
| `tenant` | `null`: a rotation belongs to no tenant and is on no tenant chain |

The other record fields are as in §2. The gateway MUST NOT write any further record with the old
key, MUST NOT return to a key it used before, and SHOULD destroy the old private key.

Others pin the gateway's key for decisions of their own: customer guards (specs/11 §7) and tool
servers (specs/08 §9) refuse a gateway that does not prove it. The next key therefore exists before
the rotation. Before rotating, the operator MUST publish it as `next` (§1) and give it to each of
them, so that they accept both keys while the rotation takes place. After the rotation the document
names it as `current`, with the rotation record, and the old key is removed from those who pinned it.
Whoever reads keys from the operator's document accepts `current` and `next`.

### 7.1 A rotation record is evidence on its own

Its `hash` is the hash of its body, and its `sig` verifies with the `old_pubkey` it names. Whoever
trusts the old key can therefore follow the record to the new key without the rest of the ledger.
A gateway MUST serve its rotation records to anyone, at `GET /v1/instance-keys` (§1):

```json
{ "current": "<the key in use, hex>", "rotations": [ <key_rotated records, oldest first> ] }
```

From OAA 1.3 the document also carries `"commitments"` (the `key_committed` records, oldest first)
and `"next_pubkey_sha256"` (the commitment the current key is under), when there are any (§7.4).

A client that pinned a key and is shown another one (in a handshake, a receipt, an export header)
fetches this document and walks from its pinned key to `current`: each rotation MUST verify as
above and MUST start from the key the previous one ended on. Rotations before the pinned key are
of no concern to that client.

### 7.2 Verifying a ledger across rotations

The verifier is given the key it pinned, at whatever time; it need not be the first or the current
one. The **key history** is the sequence of keys the rotation records name, in `seq` order. The
pinned key MUST be one of them (with no rotation, it is the only one). A record is checked with the
key in force at its `seq`: the first key up to and including the first rotation record, the next
key after it, and so on.

What makes the other keys trustworthy from the pinned one:

- **later keys** are authorised by the rotation records, each signed by the key before it, starting
  at the pinned key;
- **earlier keys** are covered by the hash chain. A record signed with the pinned key or a later
  one fixes, through `prev` (or `tprev` in a tenant's slice), every record before it. Records older
  than the pinned key are therefore accepted only where the file is contiguous, that is in full mode
  (§5.1) and in tenant mode (§5.3), and only if the file holds at least one record signed with the
  pinned key or a later one. In slice mode (§5.2) such records MUST be refused.

A slice does not contain the rotation records. A verifier of a slice that spans a rotation needs
them from elsewhere (§7.1) and verifies each one before using it.

A receipt (specs/03) is signed with the key in force when it was issued: the key after the head
record it pins.

### 7.3 What rotation does not do

A rotation record proves continuity as long as the old key was the gateway's alone. If the old key
was compromised, its holder can sign a rotation to a key of their own, and nothing in a rotation
record alone tells the two apart. A gateway whose key is not committed in advance (§7.4) has one
answer to a compromise: the operator MUST announce the new key, and the last `seq` it vouches for,
through a channel that does not depend on the gateway, and verifiers MUST pin anew.

### 7.4 A key committed in advance

> Added in OAA 1.3. A 1.2 verifier reads these records and fields as it reads any it does not know.

A gateway can fix its next key before it needs it, so that holding the current key is not enough
to replace it. The operator generates the next key pair, keeps its private half where the gateway's
current key is not (offline, or in the signer's store of specs/15 under separate access), and the
gateway writes its hash to the ledger:

| Field | Value |
|---|---|
| `action` | `key_committed` |
| `pubkey` | the key in use, which signs this record |
| `next_pubkey_sha256` | hex SHA-256 of the 32 bytes of the next public key |
| `tenant` | `null` |

A rotation record gains two fields:

| Field | Value |
|---|---|
| `possession` | hex ed25519 signature, made with the **new** key, over the canonical JSON of `{"kind": "key_possession", "record": <this record without `possession`, `hash` and `sig`>}`. It is part of the record's body, so the old key's signature covers it. |
| `next_pubkey_sha256` | the commitment to the key after `new_pubkey`: the new key is under it from its first record on |

Rules:

1. **One commitment per key.** A key is under the commitment its rotation record states, or under
   the first `key_committed` record it signs. Every later statement of a commitment for that key
   (a second `key_committed` record, a `ledger_pruned` record, a key document) MUST state the same
   hash. A different one MUST make verification fail: the holder of a stolen key cannot commit
   again.
2. **A committed key rotates only to what it committed to.** When the old key is under a
   commitment, the rotation record MUST carry `new_pubkey` whose SHA-256 is that hash, and a
   `possession` that verifies. A rotation to any other key, or without `possession`, MUST make
   verification fail. `possession` matters because the next public key is published before the
   rotation (§7): without it, anyone holding the old key could write the rotation early, and the
   ledger would pass to a key whose holder took no part.
3. **The chain of commitments is not left.** A rotation that fulfils a commitment SHOULD state
   `next_pubkey_sha256` for the key it introduces. A verifier notes a key that is in use under no
   commitment once the ledger has had one.
4. **A commitment outlives the record that made it.** A gateway that deletes old records
   (specs/12) MUST state the commitment in force on every `ledger_pruned` record, as
   `next_pubkey_sha256`. It MUST serve its `key_committed` records with its rotation records, as
   `"commitments": [ … ]` in the document of §7.1, and state the current key's commitment there
   and in the operator's document (§1) as `next_pubkey_sha256`.
5. A rotation of a key that is under no commitment is the rotation of §7, unchanged.

A `possession` that is present MUST verify whether or not a commitment is in force.

The new key signs the whole record, not only the two keys: its place in the ledger (`seq`, `prev`),
the commitment for the key after it and what the record says about a compromise (§7.5). Whoever
holds the old key alone can therefore not write a second rotation record for the same step that
commits the new key to another successor, or that disowns records the operator vouches for: the new
key's signature would not cover it. A rule that applies to every rotation a verifier is given,
wherever its record comes from (the ledger, a slice's rotation records, a key document): when the
verifier knows a commitment for the rotation's old key, rule 2 applies.

**What a verifier needs.** A verifier learns a commitment from the ledger it verifies (the
`key_committed` record, a rotation record, a `ledger_pruned` record), from the records and the
document it is given with a slice, and from the operator's document. In a ledger whose
`key_committed` record was deleted by someone who holds the key and left the commitment off the
`ledger_pruned` record, nothing in the file shows that a commitment existed. A verifier that pinned
the commitment with the key (§1) still refuses the rotation; one that pinned the key alone cannot.
A verifier SHOULD therefore pin both. It takes `next_pubkey_sha256` on the word of the document it
pins from, which is the operator's (§1): a key document handed over together with the evidence it
is meant to support is read for its records, which are signed, and not for that field.

**What this does not do.** A commitment does not stop the holder of a stolen key from signing
records and receipts with it until the rotation, and it protects nothing if the next private key is
kept where the current one is. It makes one thing impossible: moving the ledger to a key of the
thief's choosing.

### 7.5 After a compromise

> Added in OAA 1.3.

An operator who learns that the instance key was used, or may have been used, by someone else
rotates at once to the committed key (§7.4), and says in the rotation record what it vouches for:

| Field | Value |
|---|---|
| `compromised` | `true` |
| `vouched_through_seq` | the `seq` of the last record the operator vouches for; `-1` when it vouches for none |

Both are present or both absent. `vouched_through_seq` MUST be lower than the record's own `seq`.

- The report counts only on a rotation that fulfils a commitment made in advance (§7.4 rule 2):
  that rotation needed the next private key, which the thief does not hold. "In advance" is exact:
  the commitment MUST have been stated at a `seq` not later than `vouched_through_seq` (by the
  `key_committed` record, or by the rotation record that introduced the key), or be one the verifier
  pinned from the operator's document. A commitment made among the records the report disowns may
  be the thief's own, written to make the report count. On a rotation of an uncommitted key, or
  with a commitment made that late, the report proves nothing about who wrote it; a verifier says
  so, and §7.3 applies.
- A verifier reports the records after `vouched_through_seq` and before the rotation as **not
  vouched for**. They stay in the ledger and still verify: they are evidence of what the key signed,
  by whomever. A receipt that pins a head among them MUST be reported as a problem.
- Evidence signed with the compromised key and shown without the ledger (a receipt, a slice, a
  checkpoint, an envelope of specs/17) proves nothing by its signature alone from then on, because
  the thief can make more of it at any time. A verifier that knows of the report MUST NOT accept
  such evidence on its signature. What counts is what the thief could not make: a **record's** place
  in the ledger at or before `vouched_through_seq`, shown by the ledger itself or by an inclusion
  proof into a checkpoint that witnesses cosigned before the rotation (specs/16 §5). This is the
  reason to run tree witnesses: what they cosigned before a compromise cannot be rewritten after it.
- A receipt is not a record. The thief can sign a new receipt that pins a genuine, vouched-for head
  and states something else about the request. A receipt signed with the compromised key therefore
  counts for what the ledger's own records of its request confirm, and for nothing that only the
  receipt says; a verifier that audits such receipts against the ledger says so.
- The operator publishes the rotation in its document (§1) at once. A verifier that holds only the
  old key learns of the compromise there, or from the gateway's `GET /v1/instance-keys`; a
  verifier SHOULD read the operator's document again before it relies on old evidence.
- Guards and tool servers that pinned the old key (specs/11 §7, specs/08 §9) drop it when they are
  told, not after the usual overlap.

## 8. Vectors

`vectors/ledger/`: a five-record ledger containing a record with non-ASCII text, a tenant slice of
it, a tampered copy, a reordered copy and a copy with the first record removed. `expected.json`
states the outcome each case must give in full mode and in slice mode.

`vectors/tenant-chain/`: an eight-record ledger of two tenants with tenant chains; one tenant's
complete slice, the same slice with a record left out, cut short, and starting later; the whole
ledger renumbered and signed again without one tenant record; the same ledger in the older form
without `tprev_seq` and `tprev_ts`, and one whose record misstates where its tenant's previous
record was; and receipts that pin the tenant's head. `expected.json` states the outcome of each in full, slice and tenant mode, and of auditing
each against the receipts.

`vectors/retention/` (specs/12 §10) also holds the `prev_ts` cases: a ledger whose `ts` was set
back at the record that became the cut, and a restored ledger with receipts from before and after
the restore.

`vectors/key-rotation/`: one ledger under three successive instance keys; a tenant's slice of it;
the `/v1/instance-keys` document; a rotation the old key did not sign; a ledger that ends with a
rotation; receipts issued under each key. `expected.json` states the outcome from each pinned key.

`vectors/key-commitment/` (§7.4, §7.5): a ledger whose keys are each committed in advance, with
the gateway's and the operator's documents; rotations to a key that was not committed, without
`possession`, with a `possession` by another key, and out of the chain of commitments; a second,
different commitment; a commitment carried across a deletion, and one dropped by it; a reported
compromise with receipts on both sides of `vouched_through_seq`, and the same report on an
uncommitted key.

The reference gateway's own verifier (Rust) and `verifier/oaa_verify.py` agree on every ledger case in all three
directories.
