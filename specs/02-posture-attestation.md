# 02 — Posture attestation

A **posture attestation** is a signed snapshot of how a gateway is configured. A relying party can use
it to check, offline, that an instance runs an approved configuration without seeing that
configuration's secrets. It also ties the posture to a ledger position.

A posture attestation is the gateway's own signed statement about itself. It is not attestation in
the sense of hardware-rooted remote attestation (RFC 9334): it proves what the holder of the
instance key declared, at a point of the ledger it cannot later move, and it is only as truthful as
the software that made it.

**Access.** A gateway MAY require a credential for `GET /v1/attestation`, as it does for
`GET /v1/governance` (§5). The instance key that verifies both is public (specs/01 §1). An operator
that requires one SHOULD give the posture attestation to an auditor who asks, so that the
configuration can be checked by someone other than its callers.

## 1. Document

```jsonc
{
  "attestation": {
    "instance_id": "gw-1",
    "name": "…",
    "version": "1.22.0",              // gateway software version
    "ts": 1767225630,
    "bind": "127.0.0.1",
    "loopback": true,
    "subsystems": { "policy": {"enabled": true, "action": "block", "rule_count": 3},
                    "pii": {"enabled": true, "action": "tokenize"}, … },
    "config_hash": "<hex SHA-256 of the configuration with every secret redacted>",
    "ledger": { "next_seq": 5, "head_hash": "<hash of record next_seq-1>", "key_rotations": 0,
                "first_seq": 0 },
    "audit": { "enabled": true, "fsync": true, "on_failure": "serve",
               "retention_days": 400, "prune": false, "retention_hold": false,
               "time_source": "…", "clock_synced": true },
    "build": { "source": "https://…", "commit": "<40 hex>", "sha256": "<64 hex>" },   // OAA 1.2
    "pubkey": "<instance public key, hex>"
  },
  "sig": "<hex ed25519 over canonical(attestation)>",
  "pubkey": "<instance public key, hex>"
}
```

- `sig` is made with the instance key (specs/01 §1) over the UTF-8 bytes of `canonical(attestation)`.
- `instance_id` is the id an operator's control plane assigned to the instance; this specification
  defines no such assignment. It is empty (null) when none was assigned, which includes a gateway
  governed only by a specs/10 payload (that payload carries no instance id), and receipts and
  statements then carry `instance: null`.
- `config_hash` describes the configuration **as the gateway runs it**: what it loaded at start and
  what a reload applied since. An edit to the file that was not loaded MUST NOT change it, and the
  posture's other fields describe the same running configuration. It MUST change whenever any
  governance-relevant setting in force changes, wherever that setting lives. It covers:
  - the gateway's configuration, with secrets redacted before hashing so that the hash reveals
    nothing about them. Public keys the gateway pins (control-plane, launcher, guard and peer keys)
    and numeric limits are not secrets and MUST NOT be redacted: replacing a pinned key is a
    governance change;
  - the content of every file the configuration takes rules or policies from;
  - the governance the control plane sends (specs/10 §3): profile definitions, launchers, guards,
    tool servers and the tenants' own rules. This share of `config_hash` is the **governance hash**.
    A tenant's own rules enter it by name, severity and action only (specs/10 §3), because their
    phrases and patterns can hold the very value a rule protects.

  Which credential maps to which profile, configured or polled, is not part of it, and neither are
  the caller's own choices over its profile (`audit_passes`, `untrusted_scan`, specs/10 §3): those
  are stated per caller (§5). Files of state the gateway learns and writes itself, such as pinned
  tool definitions, are not configuration either; the setting that acts on them (what a changed
  definition does) is.
- `ledger` says where the ledger stands: `next_seq` and `head_hash` (the record the attestation
  binds to, §2), `key_rotations` (how many rotations the instance key has been through, specs/01
  §7) and `first_seq`, the `seq` of the first record the gateway still holds: 0 while nothing was
  deleted (specs/12 §7). `ledger` is state, not configuration.
- `audit` says how the ledger is kept. `fsync`: each record is on stable storage before the chain
  advances (specs/01 §3). `on_failure`: `serve`, or `refuse` when the gateway serves no request it
  cannot record (specs/01 §3). `retention_days`: the period the operator states it keeps records
  for, `null` when it states none. `prune`: whether the gateway deletes records older than that
  period, `retention_hold`: whether a hold stops it; how a gateway deletes and how a verifier checks
  that what it deleted was old enough is specs/12. `time_source`: the operator's statement of where
  the host's clock comes from, or `null`. `clock_synced`: what the host's kernel reported when the
  attestation was made, `true` when its clock is synchronised, `null` where that cannot be read.
  All but `clock_synced` are configuration and are covered by `config_hash`. A gateway that does
  not implement specs/12 leaves out `prune` and `retention_hold`, and its `first_seq` is 0. A
  gateway that does not state any of them leaves `audit` out.
- `build` (OAA 1.2, optional) names the code that holds the instance key: `source`, where its source
  is published (a URL, or `null` when it is not public); `commit`, the revision it was built from
  (`null` when unknown); `sha256`, the hex SHA-256 of the binary that runs. With the signer apart from
  the gateway (specs/15) it names the signer's build, and the front's own statement about its build is
  `front_build`, of the same shape. A verifier that holds the published binary, or rebuilds `source`
  at `commit` with the reproducible build its publisher documents, checks `sha256`. Until a hardware
  quote names the same hash, `build` is the gateway's statement; it binds the gateway to a build that a
  later audit can compare with what runs.
- `subsystems` is informative. Its keys depend on the gateway, so a verifier SHOULD NOT reject an
  attestation because of keys it does not know.
- When the gateway applies a strict security profile, the attestation SHOULD say so
  (`security.profile`) and list the governance profiles in use.

## 2. Verifying

1. `pubkey` MUST equal the instance key the verifier pinned. The key in the document only says which
   key signed it.
2. If `attestation.pubkey` is present, it MUST equal the envelope's `pubkey`. The attestation MUST
   contain `ledger` and `config_hash`; a signed value without them is not a posture attestation.
3. `sig` MUST be a valid ed25519 signature over `canonical(attestation)`.
4. To bind the posture to records: the ledger record with `seq = ledger.next_seq - 1` MUST have
   `hash = ledger.head_hash`.
5. With the ledger, the posture's `config_hash` MUST be the one named by the last `gateway_started`
   or `config_changed` record before `ledger.next_seq` (specs/01 §4.1), where the ledger holds such
   a record. A ledger with no `config_changed` record at all may come from a gateway that did not
   yet write them; there a mismatch is reported, not failed.
6. With the full ledger (not a slice), `ledger.first_seq` MUST NOT be greater than the `seq` of the
   ledger's first record: a posture cannot say records were deleted that the ledger still holds.

7. With the binary the verifier trusts (published, or rebuilt), `build.sha256` MUST equal its SHA-256.
   `build`, where present, MUST be an object whose `sha256` is 64 lowercase hex characters or `null`.

Steps 1 to 3 need only the pinned key. Steps 4 to 6 need the ledger up to the posture's head; the
reference verifier makes them with `oaa_verify.py attestation <file> --pubkey <hex> --ledger <file>`.

## 3. Uses

- **Approved configuration**: an auditor records the `config_hash` of an approved setup and later
  compares it.
- **Change evidence**: a configuration change moves `config_hash`, and the gateway writes the new
  hash to the ledger (`config_changed`, specs/01 §4.1), so the change sits at a provable point in
  the record and every hash a posture states can be found there. One change is not visible this
  way: replacing only the phrases of a tenant's prompt rule or the pattern of its answer rule
  (specs/10 §3), whose text the hash must not reflect. A rule added, removed or renamed, or given
  another action or severity, moves it.
- **Server authentication**: the same instance key signs the encrypted channel's handshake
  (specs/06), so a client that pinned the key can tell it is talking to this instance.

## 4. Vector

`vectors/posture-attestation.json`; with `build` (OAA 1.2), `vectors/posture-build.json`.

## 5. Governance statement for callers

The posture attestation is for operators and auditors. An **agent** needs a narrower answer before
it sends anything: what governance applies to *me*, and above all what happens to a turn I mark as
private (specs/04 §3). A gateway SHOULD serve it at `GET /v1/governance`, called with the same
credential as an inference request, answering for the governance that credential resolves to:

```json
{
  "statement": {
    "kind": "governance",
    "ts": 1767225600, "instance": "gw-1", "ver": "1.30.0", "config_hash": "…",
    "profile": "secure", "tenant": "42",
    "private_turns": { "honoured": true, "from": "confidential", "kept_on": ["local", "guard"], "otherwise": "refuse",
                       "floor": "confidential" },
    "agent": { "id": "workspace@acme", "key_fp": "3f9a0c1e5b7d2a46" },
    "policy": { "enabled": true, "require_attestation": true, "hash": "…" },
    "pii": { "enabled": true },
    "audit": { "passes": true },
    "untrusted_scan": "block"
  },
  "sig": "<hex ed25519 over canonical(statement)>",
  "pubkey": "<instance public key, hex>"
}
```

`profile`, `tenant`, `agent`, `private_turns.floor` and `policy.hash` are left out when they do not
apply.
The statement's `config_hash` is the one in force at its `ts`: the one named by the last
`gateway_started` or `config_changed` record before it (specs/01 §4.1), as on a receipt.
`agent.key_fp` is the first 16 hex characters of the SHA-256 of the caller's registered public key
as the control plane sent it (the PEM text, surrounding whitespace removed): enough to see that the
key changed, never the key.

| `private_turns` | Meaning |
|---|---|
| `honoured` | The gateway acts on the privacy labels of a verified attestation at all. |
| `from` | The level from which the gateway treats a turn as private by itself (`public` < `internal` < `confidential` < `restricted`). A turn the agent marks `private: true` is private at any level. |
| `kept_on` | Where a private turn can stay: `local` (a model the operator runs), `guard` (the customer's own model, specs/11), or `guard_hosted` (a guard that the operator, or a model provider the customer named, runs for the customer). `guard` and `guard_hosted` mean more: a private turn is answered there or refused, and is never forwarded. A `guard_hosted` model reads the turn before the gateway masks anything, as any guard does: it is not the customer's own model, and the statement MUST NOT call it `guard`. |
| `otherwise` | `refuse`: a private turn that cannot be kept is refused. `forward`: it may be forwarded to a frontier model under the gateway's masking. |
| `floor` | Optional. The control plane's minimum privacy for this caller (`private`, or a level): every turn of it counts as at least that private, whatever the agent attests, and its private turns are never forwarded (`otherwise` is then `refuse`). It lets an organisation keep every request of a device private without trusting the device to label them. |

**A private turn never reaches a frontier model** exactly when `honoured` is true, `kept_on` does not
contain `guard_hosted`, and either `otherwise` is `refuse` or `kept_on` contains `guard`. A private
turn is one the gateway can read as private: from a verified attestation, from a `floor`, or in warn
mode (below) from the label of an attestation that failed but can still be decoded (specs/04 §4).
A turn whose attestation cannot be decoded at all carries no label: in warn mode it is forwarded like
an unlabelled turn, whatever `kept_on` and `otherwise` say, unless a `floor` holds. An agent that must
keep its turns off frontier models SHOULD therefore not rely on a caller in warn mode.

The statement also says what the gateway requires of this caller: `policy.require_attestation` is
true when the caller must attest, whether its profile or the control plane (specs/10 §3:
`require_attestation`, or `require_sandbox`, which implies it) requires it,
or because its profile requires a sandbox in block mode and the caller is not exempt (a request
without an attestation then carries no sandbox evidence and is refused, specs/05),
and `agent` (`{"id", "key_fp"}`) names the key its attestations must verify with, so replacing a
caller's key changes its signed statement. `audit.passes` says whether every allowed request of this
caller is recorded or only the decisions, and `untrusted_scan` what an instruction found in tool
output does (`block`: withheld, `warn`: recorded, `off`: nothing is scanned for this caller): the
customer's own choices over the profile, signed here because `config_hash` does not cover them. It
MUST say what is enforced for this caller, not what is configured: a gateway whose scan runs only
under a profile's policy says `off` for a caller whose profile has none. Likewise `otherwise` MUST
NOT say `refuse` when the caller's profile is in warn mode (`attestation_fail = "warn"`, or
`sandbox.fail = "warn"` where a sandbox is required: without `sandbox.require` it decides nothing,
specs/04 §4) and the control plane does not require the caller to attest: an attestation that cannot
be decoded then carries no label, and its turn is forwarded; a `floor` holds either way. `kept_on`
keeps its meaning in warn mode for every turn the gateway can read as private (a label that can be
decoded still makes the turn private, specs/04 §4); a turn whose attestation cannot be decoded is
not one, as the paragraph on private turns above says. An agent that must keep private turns off frontier models MUST NOT send one to a gateway whose statement says otherwise, and SHOULD treat a
gateway without a statement with the same caution or check the `route` of each receipt (specs/03).
When `kept_on` is empty and `otherwise` is `refuse`, a private turn can only be refused; an agent
SHOULD then not send it at all, so that it never leaves the agent's machine. An agent SHOULD apply
`floor` to its own decision as well: `private` makes every turn private, a level raises the agent's
own threshold to at least that level.
The statement concerns inference requests that carry messages.

**The policy that governs the caller (OAA 1.5).** `policy.hash` is `canonical_sha256` of the
policy document that governs this caller (the profile's `policy` object as the gateway applies it,
every field of specs/10 §1 with defaults filled and no other field, specs/03 §1), exactly what this
caller's receipts carry as `policy_hash` under the statement's `config_hash`. A gateway SHOULD state it to every caller; it is left out when no policy
is resolved for the caller (or the caller's profile has no `policy` object), as on the receipt. It lets an agent check every receipt against the
policy the gateway says governs it, so a request governed by another policy than the stated one
shows. It does not cover personal-data handling: that is the profile's `pii` object, which receipts
report in `pii` and `detectors`.

`policy.document` is that policy object itself. It holds the phrases rules match, the agents a
profile exempts and parts of the operator's network (egress hosts, image digests), so a gateway MUST
NOT give it to every caller by default: it gives it only to a credential the control plane allows
to read the profile's policy (an administrator or auditor of the tenant), and only of a policy that
governs that tenant. A statement that carries `policy.document` carries `policy.hash` as well. The
document MAY instead be served out of band, by the control plane to the same readers (for example
on an administrator's compliance page); what is served there MUST be the object whose
`canonical_sha256` is the statement's `policy.hash`, so a reader checks it as it would check
`policy.document`.

Verifying: `kind` MUST be `governance`; `sig` MUST verify over `canonical(statement)` with the
instance key the agent pinned (following rotations, specs/01 §7); `ts` SHOULD be recent, so that a
statement from before a configuration change is not replayed. A statement is not a posture
attestation (it has no `ledger`) and not a receipt (it has no `route`). A statement that does not
verify (no signature, another key, altered, too old) says nothing an agent may rely on: the agent
MUST treat that gateway as one that does not keep private turns, never as one that does.

OAA 1.5: when `policy` carries `hash` or `document`, `hash` MUST be 64 lowercase hex characters,
`document`, where present, MUST be an object whose `canonical_sha256` is `hash`, and a `document`
without `hash` MUST be refused; a statement that fails one of these does not verify. An agent that
holds a verified statement naming `policy.hash` checks each receipt that names a `policy_hash`
against it. A statement signed before the receipt (its `ts` is earlier) may predate a change, of the
configuration or of the gateway itself: the agent SHOULD obtain a fresh statement and compare
against that. Against a statement signed at or after the receipt, another `policy_hash` under the
same `config_hash` and the same `ver` MUST be treated as a failed check (the gateway names two
policies for one caller under one configuration); under another `config_hash` or another `ver` (a
gateway release may compute the hash another way, and a receipt from just before a restart can meet
a statement from just after it) the two cannot be compared.

Vector: `vectors/governance-statement.json`.
