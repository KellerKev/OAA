# Security considerations

These specifications make a gateway's governance **verifiable**: a third party can check it without
taking the operator's word for it. This page says what each mechanism proves, what it does not, and
where the remaining trust lies.

## What is protected

- **Content** of requests and responses, which may include personal data, secrets and proprietary text.
- **The record**: the evidence that a request was handled under a given policy and configuration.
- **Credentials and identity**: agent keys, tokens, session keys.
- **The instance key**: the root of every signed claim a gateway makes.

## What each mechanism proves

| Mechanism | Proves | Does not prove |
|---|---|---|
| Decision records (01) | These records were written by the key holder, in this order, and not altered afterwards. The failing `seq` is identified. With receipts that pin the ledger head (03 §4), a recorded decision cannot be dropped or changed later without contradicting a receipt someone holds. | That a gateway which never writes a record is caught by the ledger alone. Record every request (10) and send records to an append-only store as well. |
| Posture attestation (02) | This instance, holding this key, runs this configuration (by redacted hash) at this ledger position. | Anything the gateway process cannot observe. |
| Receipt (03) | This response was governed this way, under that configuration, at that ledger position. | Anything about the content or quality of the answer. |
| Request attestation (04) | This exact body left an agent holding this key, once, with these check results. | That the agent's checks were good, or that an agent which lies about its own spans is honest. |
| Sandbox voucher (05) | A registered launcher recently started a container with this profile for this agent. With a sandbox key and proof, this request was signed with the key the launcher placed only inside that container; with `image`, which image was started. | Without a sandbox key, that the request came from inside that container. In any case, that the key or anything else did not leave the container, or that the runtime enforced the profile. |
| Signed handshake (06) | The agent is talking to the instance whose key it pinned, not to a man in the middle. | Anything TLS provides. Use TLS as well. |
| Evidence pack (13) | This pack, byte for byte in canonical form, was sealed on this tenant's chain at this point and is unchanged since; a posture inside it is the gateway's own, from no later than the seal. | That what the issuer wrote in the pack is true or complete; the tenant's own records are the evidence for that. Without a pinned key, anything at all. |
| Receipt record counts and witnesses (14) | A witness the relying party trusts held this ledger head no later than its own time, and had seen no other history of the log up to then; a ledger shown later must agree with every such head. With the receipt's record count, the ledger holds exactly as many records of a request as the gateway signed. | That a request whose caller kept no receipt was recorded. Anything, if the operator controls the witness. |
| The ledger as a Merkle tree (16) | A witness the relying party trusts cosigned this tree at its own time, after checking that it extends every tree it cosigned before: the witness itself never signed two histories. A record's place in that tree can be shown without the ledger. What was cosigned before a key compromise stays fixed after it. | That a request whose caller kept no receipt was recorded: no log structure shows a record that was never written. That two witnesses were shown the same tree, until their checkpoints are compared. Anything, if the operator controls every witness. |
| A key committed in advance (01 §7.4, §7.5) | The ledger passes only to the key whose hash was committed, and only with that key's own signature; a rotation that reports a compromise came from the holder of the committed key. | That records signed with a stolen key before the rotation are the gateway's: the operator states which ones it vouches for. Anything, if the next private key was kept with the current one, or if the verifier neither pinned the commitment nor finds it in the ledger. |
| COSE envelope (17) | What the receipt or record inside proves, in a form COSE and SCITT tools read. | Registration with a transparency service, or anything the payload does not. |
| Receipt observations and the signer apart from the gateway (03 §1, 15) | With the signer apart, the instance key and the provider credentials are only in the signer, so the front can neither sign nor forward on its own; the receipt's `caller_id`, `policy_hash`, `detectors` and `sent_sha256` are what the signer itself checked and sent. With `build`, which binary the operator states holds the key, for a later audit to compare with a rebuild. | That the `build` named is the one running, until a hardware quote names the same hash. That the front does not copy what it reads: it sees each request in the clear. For a single-process gateway, these fields are its own statement. |
| Customer guard (11) | The key registered for the guard signed this verdict or answer, for this body; with `operated_by: customer`, the control plane says it is the customer's own key, and SHOULD say so only for a guard behind a tunnel link the customer's agent opened (specs/11 §1). | That the model judged well. For a guard the operator runs for the customer (`guard_hosted`), anything about the customer's own control: its model read the request unmasked. |

## Residual risks

- **The agent-to-gateway hop.** PII masking happens inside the gateway, so the raw body travels from
  the agent to the gateway before it is masked. Protect that hop with TLS or the encrypted channel, run
  the gateway on loopback, or mask on the agent's side as well.
- **Operator discretion.** A signature proves that a record was not changed after it was written,
  and receipts that pin the ledger head prove that it was not dropped later. Neither proves that a
  record was written in the first place. A profile that records every request, configuration
  hashes, records of weakened posture, and an external append-only store narrow this gap.
- **Heuristic checks.** Pattern rules, PII detectors and injection scanners are guardrails, not
  containment. The specifications make their outcomes verifiable, not infallible.
- **Key custody.** Anyone who holds an instance key can forge receipts and attestations for that
  instance. Protect it like a TLS private key, and re-pin after any loss.
- **The control plane** (specs/10) decides which governance applies to which caller. Have it sign
  its payload and give the gateway its public key; an unsigned payload is only as trustworthy as
  the transport it came over.
- **Customer guards** (specs/11): pin the gateway's instance key in the guard, so that it serves
  only the gateway's signed requests.
- **Key rotation** (specs/01 §7) lets a gateway replace its key without every verifier pinning
  anew, as long as the old key was the gateway's alone when it signed the rotation. On its own it
  is no remedy for a compromised key: whoever holds the old key can sign a rotation to a key of
  their own, and verifiers then pin the new key out of band. A gateway that commits its next key in
  advance (specs/01 §7.4) closes that: the thief cannot rotate, and the operator's rotation to the
  committed key states which records it vouches for (§7.5). What the thief signed before that
  rotation still verifies; tree witnesses (specs/16) bound it, because what they cosigned earlier
  cannot be rewritten.
- **The unrecorded request.** A request that a gateway serves without writing a record, to a caller
  that keeps no receipt, leaves nothing for a verifier to find. Hash chains, Merkle trees and
  witnesses protect what was written; none of them shows what was not. OAA puts the choice on the
  receipt: its count of records (specs/14 §1) makes the gateway sign, to the caller, either a head
  that holds the request's records or the statement that there are none. A caller that requires a
  receipt, and a policy that records every request, are what make an omission visible.
- **One author.** These formats and their implementations have one author so far. The Python
  verifier and the Rust gateway agree on every vector of versions 1.0 to 1.2; the parts added in
  1.3 and 1.4 have one implementation. Independent review and a second implementation by someone else are
  still to come, and a design reviewed by one person can be wrong in ways that person does not see.
- **The encrypted channel's RSA step** uses ephemeral keys and is exposed to RSA timing attacks in some
  implementations. Run it inside TLS.
- **HS256** tokens prove nothing to a third party. Use RS256 wherever a third party needs to verify.

## Verifying without trusting anyone

1. Pin the instance public key through a channel independent of the gateway: a contract annex, a
   signed document, or a page you control. Pin the commitment to its successor with it, when the
   operator publishes one (specs/01 §7.4).
2. Verify the full ledger (`oaa_verify.py ledger … --pubkey …`). With only your own tenant's
   records, verify them in tenant mode (`--tenant <id>`): the tenant's own chain shows a record left
   out, and your latest receipt pins where that chain must end (`audit … --tenant <id>`).
3. Verify posture attestations and receipts against the same key, and tie them to ledger positions.
4. Check the ledger against checkpoints that witnesses you trust cosigned
   (`oaa_verify.py tree … --checkpoints … --witness … --need 2`), taken from the witnesses
   themselves or kept by you, not only from the gateway. Without the ledger, check that the head
   your receipt pins is in a cosigned tree (`oaa_verify.py inclusion …`).
