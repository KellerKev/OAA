# Offline verifier

`oaa_verify.py` implements the verification procedures of the specifications in one file. Its only
dependency is `cryptography`. It makes no network calls.

| Command | Spec | Checks |
|---|---|---|
| `keys DOC --operator FILE [--instance ID]` | 01 §1 | pins from the operator's published keys (`/.well-known/oaa-instance-keys.json`) and checks the gateway's `GET /v1/instance-keys` against them |
| `keys DOC --pubkey HEX [--instance ID]` | 01 §7, §7.4, §7.5 | follows the gateway's key rotations from the key you pinned; says which were committed in advance, which report a compromise that counts, and what the current key is committed to. Every rotation must fulfil the commitment its old key is under; a file that holds anything but rotation and commitment records is refused |
| `witnessed LEDGER --cosignatures FILE --pubkey HEX --witness NAME=HEX` | 14 §5 | a ledger against position checkpoints that witnesses countersigned (OAA 1.1) |
| `tree LEDGER --pubkey HEX [--checkpoints FILE] [--witness VKEY] [--need N]` | 16 §7 | a full ledger against tree checkpoints: the gateway's signature, trusted witnesses' cosignatures and their times, the root at each size, split views; after a deletion from `tree_peaks`; without `--checkpoints`, prints the ledger's tree size and root |
| `inclusion PROOF --checkpoint FILE --pubkey HEX [--receipt TOKEN] [--record FILE]` | 16 §5 | without the ledger: that a record, or the head a receipt pins, is in a signed and cosigned tree |
| `consistency PROOF --old FILE --new FILE --pubkey HEX` | 16 §4 | without the ledger: that a later checkpoint only added records to an earlier one |
| `vkey NAME HEX [--witness]` | 16 §2, §3 | prints the verifier key a C2SP witness or client is configured with |
| `cose FILE --pubkey HEX [--log NAME] [--rotations FILE] [--request FILE] [--policy FILE] [--sent FILE]` | 17 §3 | a receipt or record in a COSE envelope: the header, the signature, and the payload as what it claims to be |
| `ledger FILE [--pubkey HEX] [--allow-gaps] [--tenant T] [--rotations DOC]` | 01 §5, 12 §5 | the hash chain, every signature, a tenant's own chain, across rotations; that `ts` never steps back (`prev_ts`); a ledger or tenant slice that starts after a recorded deletion, and that what was deleted was older than the period; a recorded restore |
| `audit LEDGER --receipts FILE --pubkey HEX` | 03 §4, 12 §5.3, 01 §5.4 | a ledger shown later against the receipts that pinned its head; receipts that pin a deleted head are counted as before the retained ledger, receipts that pinned a record a recorded restore lost as lost in it |
| `receipt TOKEN --pubkey HEX [--request FILE] [--policy FILE] [--sent FILE]` | 03 §2 | the signature; prints the receipt's facts; with `--request`, `request_sha256`; the OAA 1.2 fields, and with `--policy` or `--sent`, `policy_hash` or `sent_sha256` against your own copy |
| `attestation FILE --pubkey HEX [--ledger FILE] [--binary FILE]` | 02 §2 | the signature and the pinned key; with the ledger, that the posture is bound to its head, that its `config_hash` is the one the ledger last named, and its `first_seq`; with `--binary`, that `build.sha256` (OAA 1.2) is the hash of the binary you trust |
| `statement FILE --pubkey HEX [--now T] [--receipt TOKEN ...]` | 02 §5 | a governance statement for a caller: signature, key, freshness, the policy it names (`policy.hash`, `policy.document`); with `--receipt`, each receipt held against it (matches / not compared / statement older / another configuration / another version, or a failure) |
| `voucher TOKEN --launcher ID=HEX [--now T]` | 05 §2 | the launcher's signature and the validity window |
| `request-attestation JWT --key PEM --body FILE [--aud A] [--launcher ID=HEX]` | 04 §4 | signature, lifetime, audience and the `prompt_sha256` binding; with `--launcher`, the sandbox voucher it carries and its sandbox proof (05 §2) |
| `request-attestation JWT --key PEM --tool NAME --args FILE [--launcher ID=HEX]` | 04 §4 | a tool call's attestation: as above, with the `mcp[]` item that binds the tool and its arguments instead of `prompt_sha256`, and an attested `block` on it |
| `pack FILE --pubkey HEX [--tenant T] [--ledger FILE]` | 13 §4 | a sealed evidence pack: its hash without `seal`, the sealing record's hash and signature, the tenant it was sealed for, and a posture inside it (a posture attestation no later than the seal); with the ledger, the seal in its place and the posture bound to the same ledger |

Exit code 0 means verified, 1 means a check failed (the reason is printed), and 2 means the input could
not be read. Checking that a `jti` is single-use needs state across requests, so it is left to the
gateway.

The same functions can be imported from Python (`verify_ledger`, `verify_receipt`, `audit_tree`, …). `retention_writer.py`
is the reference writer: it appends, deletes and restores as a gateway does (specs/12), keeps the ledger's
tree and makes its checkpoints and proofs (specs/16), and commits and rotates keys (specs/01 §7.4). It writes
`vectors/retention/`, `vectors/tree/` and `vectors/key-commitment/`.

The `ledger` and `audit` commands also check key commitments (specs/01 §7.4): give the operator's or the
gateway's key document as `--rotations` to pin a commitment that the ledger file no longer shows.

Tests: `pip install cryptography pytest && pytest verifier/tests`.
