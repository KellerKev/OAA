<p align="center">
  <h1 align="center">Open Agent Attestation (OAA)</h1>
  <p align="center">
    <b>Verifiable evidence for AI governance</b>
    <br />
    <em>Keep confidential, sensitive and personal data away from the models that must not receive it, and prove that it was kept away, with signed records anyone can verify offline.</em>
    <br />
    <a href="https://doi.org/10.5281/zenodo.25300180"><img src="https://zenodo.org/badge/DOI/10.5281/zenodo.25300180.svg" alt="DOI 10.5281/zenodo.25300180" /></a>
  </p>
</p>

## The problem

Many organisations are not permitted to send confidential, sensitive or personal data to models
outside their control, or to particular models. Contracts, professional secrecy, data-protection
law and sector rules forbid it. Their staff and their agents use AI regardless.

Such an organisation needs two things:

1. **To stop it.** Before a request reaches a model, personal data is masked or the request is
   refused, and the request goes only to a model that policy permits for that data.
2. **To prove it.** Afterwards, it must be able to show a customer, an auditor or a regulator that
   the data was not shared with those models.

Masking and routing address the first. The second is where compliance usually fails: what remains
is the provider's assurance, a dashboard, or a log that whoever operates it can alter. None of these
is evidence a third party can check.

## What OAA does

OAA specifies both. A gateway between agents and models applies the organisation's policy to every
request: it masks personal data, refuses what must not leave, and routes each request only to a
permitted model. It then signs each decision into a tamper-evident ledger, and gives every response
a signed receipt that states the policy applied, what was masked, the route taken, the model that
answered and the hash of exactly what was sent to it.

Anyone holding the gateway's public key can verify this offline, without access to the operator's
systems. Agents can add signed statements of the controls they applied, so the evidence covers the
agent's side as well as the gateway's.

The evidence covers requests that pass through the gateway. That nothing went around it is a
matter of network controls; a sandbox voucher (spec 05) records the network limits enforced on
the container an agent runs in.

## How it works

```mermaid
flowchart LR
    A[Agent<br/>signs its controls] -->|attested request<br/>encrypted channel| G[OAA gateway<br/>policy · masking · routing]
    G <-->|tunnel| C[Organisation's own AI check<br/>signed with its key]
    G -->|masked and routed| M[Model or tool]
    G --> E[(Signed evidence<br/>ledger · receipts · posture)]
    E --> V[Third party<br/>verifies offline]
```

1. **The agent attests.** Before sending, it signs the controls it applied, bound to the exact
   request (spec 04); it can present a voucher for the sandbox it runs in (05) and uses an
   authenticated, encrypted channel (06, 07).
2. **The gateway verifies and decides.** It verifies the attestation, consults the organisation's
   own AI check through a tunnel (11), masks personal data and routes the request under the
   applicable policy (10).
3. **The gateway signs every decision.** Each decision is written to a hash-chained, signed ledger
   (01); every governed model response carries a signed receipt (03); a signed snapshot records the
   configuration in force (02); a report about one tenant can be sealed into that tenant's record
   (13).
4. **Any third party verifies.** A customer, an auditor or a regulator checks the gateway's
   evidence with the gateway's public key. An attestation, voucher or guard verdict can be checked
   with its signer's public key only where the agent or guard kept the token: the gateway records
   its `jti` and hashes, not the token. No access to the operator's systems is needed.

Tool calls can travel over [SMCP](https://github.com/KellerKev/smcp) (08), an authenticated and encrypted channel, or over plain MCP
through the gateway. Either way a tool call can carry a request attestation, and the gateway records
its decision on it like any other.

## What you can prove

| What | How | Under which assumption |
|---|---|---|
| **The recorded decisions are authentic, in order and unaltered** | a hash-chained ledger, each record signed; an edited, removed or reordered record fails at that exact record | the gateway's key is the one you pinned |
| **The record was not rewritten or cut short afterwards** | every receipt pins the ledger head it was issued at; a ledger shown later must agree with every receipt anyone holds | someone kept receipts |
| **The record was not rewritten, cut short or shown differently to others, even for those without receipts** | independent witnesses countersign the gateway's signed checkpoints of its head; a ledger must agree with every cosigned checkpoint | a witness you trust, not run by the operator |
| **This request was recorded** | the receipt counts the request's records up to the head it pins, under the gateway's signature | the caller kept the receipt |
| **The gateway's key changed, and it is still the same gateway** | a rotation is one ledger record, signed with the old key and naming the new one; a verifier follows the records from the key it pinned | the old key was not compromised when it signed the rotation |
| **A tenant's own slice of the record is complete** | every record of a tenant links to that tenant's previous one, and receipts pin the head of that chain; a slice with a record left out or cut short fails | the tenant kept its latest receipt |
| **This response was governed, and how** | a signed receipt bound to the request: policy, masking, route, sandbox, the model that answered | as above |
| **The agent attested its controls on exactly this request** | a signed attestation bound to the request body, single use | the agent's key is registered with the gateway |
| **The request came from inside a vouched sandbox** | a launcher-signed voucher, and a proof signed with a key that exists only inside that container | the launcher is honest, handed the key only to a requester holding the credential the container platform issued to that container, and the key stayed inside |
| **What the gateway was running** | a signed posture snapshot: configuration hash and ledger head | the gateway reports itself truthfully; this is a signed statement, not hardware attestation |
| **This report about a tenant is the one that was issued, and when** | an evidence pack sealed by a signed record on the tenant's chain; a posture inside it is checked too | the gateway's key is the one you pinned; the seal vouches for the pack as issued, not for what its issuer wrote |
| **The organisation's own model judged the request** | a verdict signed with the organisation's own key, bound to the request | the guard runs where the organisation says it does; a guard the operator runs for it reads requests unmasked, and is declared as such only in the governance statement's `kept_on` (`guard_hosted`), not in each record or receipt |

[Security considerations](SECURITY-CONSIDERATIONS.md) states what each mechanism does not prove.
A gateway that never writes a record is not caught by signatures alone. Since 1.1 it must say so on the
receipt (`records: 0`), and an agent can refuse an answer whose receipt does (specs/14).

Other agent specifications address who an agent is and what it may do. OAA addresses **what
actually happened**, in formats on which two implementations in different languages, Python and
Rust, agree byte for byte.

## Verify a ledger

```bash
pip install cryptography
KEY=$(python -c "import json;print(json.load(open('vectors/ledger/expected.json'))['instance_pubkey'])")
python verifier/oaa_verify.py ledger vectors/ledger/valid.jsonl    --pubkey $KEY   # OK, 5 records
python verifier/oaa_verify.py ledger vectors/ledger/tampered.jsonl --pubkey $KEY   # BROKEN at seq 3
```

## Build with it

| Build | With |
|---|---|
| **An agent** that signs its own checks | specs 04 to 08; [Wolfgang](https://github.com/KellerKev/wolfgang) is the reference |
| **An audit tool** that checks any OAA gateway | specs 01 to 03 and the offline verifier |
| **A gateway** whose evidence others can verify | all sixteen, and the vectors to test against |

## Specifications

**Core, version 1.2.** These define the evidence and how it is verified.

| # | Document | What it covers |
|---|---|---|
| 00 | [Conventions](specs/00-conventions.md) | Canonical JSON (RFC 8785), encodings, signatures, time, versioning |
| 01 | [Decision records](specs/01-decision-records.md) | The hash-chained, signed ledger: format, vocabulary, full and slice verification, export |
| 02 | [Posture attestation](specs/02-posture-attestation.md) | A signed snapshot of a gateway's configuration and ledger position |
| 03 | [Receipts](specs/03-receipts.md) | The signed receipt on every response, and auditing a ledger against receipts |
| 04 | [Request attestation](specs/04-request-attestation.md) | The agent's signed controls, bound to one request; client flags and refusals |
| 05 | [Sandbox vouchers](specs/05-sandbox-vouchers.md) | Launcher-signed evidence of the sandbox, the sandbox key and its proof |
| 10 | [Governance profiles](specs/10-governance-profiles.md) | The policy specification: profiles and the control-plane payload |
| 11 | [Customer guards](specs/11-customer-guards.md) | Checks and private answers on the organisation's own model |
| 12 | [Retention](specs/12-retention.md) | Deleting records older than a stated period without breaking the chain, and showing that what went was old enough |
| 13 | [Evidence packs](specs/13-evidence-packs.md) | A report about one tenant, sealed by a signed record on that tenant's chain, with the gateway's posture inside |
| 14 | [Witnesses and complete records](specs/14-witnesses.md) | Receipts that count their request's records, and independent witnesses that countersign the ledger head (1.1) |
| 15 | [The signer apart from the gateway](specs/15-split-signer.md) | Keys, ledger and forwarding in a small separate process; what it refuses to sign; what only it states in a receipt (1.2) |

**Profiles, as implemented.** These document the transports the reference implementations use
today. Each states its known limitations, and each is to be revised in a later version; the core
does not depend on them.

| # | Document | What it covers |
|---|---|---|
| 06 | [Encrypted channel](specs/06-encrypted-channel.md) | An application-layer channel inside TLS, with gateway authentication by the instance key; version 2 binds every message to its session, direction, request and position; version 3 adds HPKE key transport and seals the credentials |
| 07 | [Agent tokens](specs/07-agent-tokens.md) | API keys and JWTs for agents: which key verifies a token, tokens and attestations kept apart, `jti` rules |
| 08 | [SMCP](specs/08-smcp.md) | The secure tool channel profile a gateway speaks: SMCP v3 (one trust domain) and SMCP 4.0 (identity keys, keys per session) |
| 09 | [Inference tunnel](specs/09-tunnel.md) | Model traffic over SMCP, for agents without credentials |

[Security considerations](SECURITY-CONSIDERATIONS.md) says what these mechanisms prove and what they
do not.

## Test vectors

[`vectors/`](vectors) is the cross-language contract: every implementation reproduces the vectors
of the role it plays (a gateway the formats it produces and verifies, an agent or verifier the ones
it checks; `receipt-audit.json` and the `audit_cases` are a verifier's). All keys in them are public and test-only, and the vectors are public
domain ([CC0 1.0](vectors/LICENSE)), so any implementation can copy them.

| Vector | Spec |
|---|---|
| `ledger/` | 01: valid, slice, tampered, reordered, truncated and rewritten ledgers, with the expected outcome of each |
| `key-rotation/` | 01 §7: one ledger under three successive keys, a tenant's slice, the served key document, a forged rotation, receipts under each key |
| `tenant-chain/` | 01 §5.3, 03: a two-tenant ledger with tenant chains, complete and incomplete slices, a renumbered ledger, the older form without `tprev_seq` and `tprev_ts`, a record that misstates them, receipts that pin a tenant's head |
| `retention/` | 12: a three-tenant ledger before and after one and two deletions, tenants' slices, a silent tenant, a pending deletion, forgeries an operator holding the key could write, a rotation inside the deleted part, ledgers with an older part, receipts from before and after the cut, a `ts` or `prev_ts` set back, a restore from a backup and the receipts across it |
| `posture-attestation.json`, `governance-statement.json` | 02: a posture attestation; statements of what a gateway does with private turns |
| `receipt.json`, `receipt-audit.json` | 03: a receipt; receipts that pin the ledger head, and the outcome of auditing each ledger against them |
| `request-attestation.json`, `request-attestation-tool.json` | 04: an inference request, including non-ASCII text and floats; a tool call's attestation with a sandbox proof, and the calls it must be refused for |
| `sandbox-voucher.json`, `sandbox-voucher-bound.json` | 05: a voucher; a voucher with a sandbox key and image, and sandbox proofs |
| `control-plane-payload.json` | 10 §3: a signed control-plane payload and payloads to reject |
| `customer-guard.json` | 11: the gateway's signed request to a guard, its signed verdict, verdicts to refuse |
| `channel-v2.json` | 06 §5: a version 2 handshake with fixed values and sealed messages |
| `channel-v3.json` | 06 §6: a version 3 handshake (HPKE, X25519) and a sealed request envelope |
| `smcp-v3.json` | 08 (profile version 1, SMCP v3) |
| `smcp-v4.json` | 08 §9: profile version 2 (SMCP 4.0): handshake, keys and sealed messages with fixed values |
| `evidence-pack/` | 13: sealed packs with and without a posture, an edited pack, a pack whose posture is not one or claims a later ledger position than its seal; the ledger and the tenant's slice that hold the seals |

## Offline verifier

[`verifier/oaa_verify.py`](verifier) implements, in one file, every check that needs nothing but
the documents and the pinned keys: ledgers, tenant slices and key rotations, receipts and their
audit against a ledger, posture attestations, governance statements, control-plane payloads, guard
requests and verdicts, vouchers and sandbox proofs, request attestations for inference requests and
for tool calls, and evidence packs. Checks that need a
live party (the channel handshakes, a gateway's posture and egress matching against its policy,
private answers) are made by the implementations. Its only dependency is `cryptography`.

```bash
pip install cryptography
python verifier/oaa_verify.py ledger audit.jsonl --pubkey <instance key>
python verifier/oaa_verify.py ledger tenant-42.jsonl --pubkey <instance key> --tenant 42
python verifier/oaa_verify.py receipt "$RECEIPT" --pubkey <instance key>
```

It agrees with Malgra's own verifier on every vector, and on a live ledger of more than 90,000
records.

## Implementations

| Implementation | What it is | Specifications |
|---|---|---|
| [Wolfgang](https://github.com/KellerKev/wolfgang) | The reference agent: a security- and privacy-first agent harness (MIT) | 04, 05, 06, 07, 08, 11 (guard service) |
| [SMCP](https://github.com/KellerKev/smcp) | The secure tool channel and its federation layer, with the Python library; spec 08 profiles it, and its §6 defines delegation chains | 08 |
| [Rixi](https://github.com/KellerKev/rixi) | An open platform for AI and ML training; its agent speaks SMCP v3 and 4.0 with delegation chains | 08 |
| [Zettelkasten memory](https://github.com/KellerKev/zettelkasten-memory) | Graph memory for agents, served as an SMCP v3 and 4.0 tool server that receives delegation chains | 08 |
| Malgra | The gateway where the formats were first implemented; source available to partners and their clients for audit | 00 to 08, 10 to 13, gateway side (09 is defined over SMCP v3; Malgra's tool surfaces speak SMCP 4.0) |

Wolfgang, Rixi and Zettelkasten memory reproduce `vectors/smcp-v3.json` and SMCP's delegation-chain
conformance vectors. Wolfgang's test suite loads every vector in this repository and checks the
agent, launcher and guard side of each; the gateway and control-plane sides it does not implement
are Malgra's. Malgra's
test suite reproduces every gateway vector: receipts, posture attestations and governance statements
byte for byte, request attestations for inference and tool calls, sandbox vouchers, the control-plane
payload, guard answers, both channel versions, SMCP v3 and 4.0, every ledger, tenant-chain,
key-rotation and retention case, and every evidence pack case.

## Licence and the name

- **Licence:** [Apache License 2.0](LICENSE) for the text and the code; the test vectors are
  [CC0 1.0](vectors/LICENSE).
- **Compatibility:** an implementation may call itself **OAA-compatible** for a specification only
  if it reproduces every test vector for that specification.
- **The name Malgra:** the gateway where the formats were first implemented, which is why some wire
  names start with `Malgra` (specs/00). Its source is available to partners and their clients for
  audit; the name is not licensed.

## Security

Report a weakness privately through this repository's private vulnerability reporting, or through [kevinkeller.org/contact](https://kevinkeller.org/contact/). See [SECURITY.md](SECURITY.md).

## Related work

OAA builds on existing standards and sits next to several others:

- **Canonical JSON:** [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785) (JCS). **Signatures:**
  Ed25519 ([RFC 8032](https://www.rfc-editor.org/rfc/rfc8032)), JWS and JWT (RFC 7515, RFC 7519,
  and the practices of RFC 8725).
- **Transparency logs:** Certificate Transparency ([RFC 9162](https://www.rfc-editor.org/rfc/rfc9162))
  and the IETF SCITT work on signed statements and receipts solve a related problem with Merkle
  trees and independent log operators. OAA's ledger is a single-writer hash chain, pinned by
  receipts; it does not replace an external transparency log, and can feed one.
- **Remote attestation:** in the IETF RATS architecture
  ([RFC 9334](https://www.rfc-editor.org/rfc/rfc9334)), attestation is evidence rooted in hardware.
  OAA's attestations are signed statements by software, as in in-toto and SLSA; they can carry
  hardware evidence but do not require it.
- **Proof of possession:** the sandbox proof follows the idea of DPoP
  ([RFC 9449](https://www.rfc-editor.org/rfc/rfc9449)): a token is useful only together with a
  key its holder proves on every request.

## Status

Version 1.2, final since 2026-12-18 (1.1: 2026-12-16, 1.0: 2026-12-15), by [Kevin Keller](https://kevinkeller.org), author and editor. The core specifications
change only through a new version (specs/00 §7); optional fields may be added at any time. The
profiles (06 to 09) are documented as implemented and will be revised.

Release 1.2.1 (2026-12-20) changes only the wording of this README's opening, which now states the problem OAA
solves, and of the citation metadata; the specifications are those of version 1.2.

To cite OAA, use the concept DOI [10.5281/zenodo.25300180](https://doi.org/10.5281/zenodo.25300180),
which always resolves to the latest version, or the DOI of one release, which `CITATION.cff` lists
for each.
