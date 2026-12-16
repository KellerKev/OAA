# 05 — Sandbox vouchers

An agent inside a container cannot credibly vouch for its own container, because its signing key is
in there with it. So the **launcher** that started the container, running outside it, signs a
**voucher** describing the sandbox it actually started. The launcher's private key is never mounted
into the container. The agent only forwards the voucher, inside its request attestation as
`env.sandbox.voucher` (specs/04).

## 1. Format

```
sbx1.<base64url(canonical(body))>.<hex ed25519 signature over canonical(body)>
```

### Body

| Field | Type | Meaning |
|---|---|---|
| `v` | integer | `1`. |
| `launcher` | string | The launcher id the verifier looks up the key under. |
| `agent` | string | The agent the container was started for. It MUST equal the attestation's `sub`. |
| `profile` | string | Name of the sandbox profile. |
| `network_mode` | string | `none`, `proxy` (egress limited to an allowlist) or `open`: what the platform **enforces** for the container, not what was asked for. A launcher that cannot establish that the limit is in force (the network policy failed to apply, is missing or stale, or the platform's network layer does not enforce such policies at all) MUST vouch `open`. In `proxy` mode name resolution through the platform's own resolver is allowed; it reaches no other address. |
| `egress` | array of strings | Allowed egress hosts, sorted: host names or IP addresses (another container it may reach: that container's host name on the platform's network). A `*.suffix` entry matches the bare suffix and any subdomain. A container that may reach every address is `open`, whatever list it was given: an address range that covers everything is not a list. |
| `ingress` | array of integers | The container's published ports, sorted: the ports it takes connections on, as the container sees them (for a mapping `host:container`, the container side). It does not say who may connect; that is the platform's to restrict (§4). |
| `readonly` | boolean | Root filesystem and agent configuration mounted read-only. |
| `config_hash` | string | `canonical_sha256` of the profile as it is enforced when the voucher is issued (`profile`, `network_mode`, `egress`, `ingress`, `readonly`). |
| `iat`, `exp` | integer | Validity window. |
| `cnf` | string | Optional. The sandbox key: a 64-hex ed25519 public key whose private half the launcher created for this container and placed only inside it (§3). |
| `image` | string | Optional. The digest of the container image the launcher started, `sha256:<64 hex>`. |

### `env.sandbox` in the attestation

```jsonc
"env": { "sandbox": { "present": true, "profile": "dev-tight", "network_mode": "proxy",
                      "egress": ["api.example.com"], "readonly": true, "config_hash": "…",
                      "voucher": "sbx1.…", "proof": "<hex ed25519 signature>" } }
```

The fields next to `voucher` repeat what it says, for display only. A gateway MUST take posture
**only from the verified voucher body**. `proof` is the sandbox proof of §3, present when the voucher
has `cnf`.

## 2. Verifying

1. Split into three parts. The prefix MUST be `sbx1`, and the decoded body's `v` MUST be 1.
2. Find the key for `launcher` among the registered launchers. A launcher pinned by the operator wins
   over one registered by the control plane under the same id (specs/10 §5), and counts whatever
   profile the caller runs under: a launcher the operator pinned for one profile is not unknown to a
   caller of another, nor to a caller whose profile has no sandbox section.
3. The ed25519 signature MUST verify over the decoded bytes.
4. `iat` MUST NOT be more than 60 seconds in the future, `now` MUST be before `exp`, and `exp - iat`
   MUST NOT exceed the maximum lifetime (default 86400 seconds).
5. `agent` MUST equal the enclosing attestation's `sub`.
6. If the body has `cnf`: `env.sandbox.proof` MUST be present and MUST be a valid sandbox proof for
   this attestation (§3).

A voucher may be reused for its whole lifetime. Single use and the binding to one request come from
the enclosing attestation and, with `cnf`, from the sandbox proof.

## 3. The sandbox key and proof

A voucher alone says that a container was started. To show that a request came from inside it, the
launcher creates a fresh ed25519 key pair for each container it starts: the **sandbox key**. It
writes the public key into the voucher as `cnf` and makes the private key available only inside that
container. The launcher's host handles the key while doing so and is trusted with it, as it is with
the launcher key; it MUST NOT reuse the key for another container and SHOULD remove its copy when
the container ends.

"Only inside that container" is something the launcher has to establish, not assume. When the key
(or anything else bound to the voucher) is fetched rather than written in at start, the launcher
MUST hand it only to a requester that presents a credential the container platform issued to that
container, such as a Kubernetes service-account token projected for the launcher's audience, which
the launcher has the cluster verify (TokenReview) and which names the pod and its uid. This proves
possession of a credential the platform issued to the container, which code inside it can read and
copy like anything else there; it does not prove where a request came from. A shared secret every
container of a deployment holds, or an identifier the requester chooses, is not even that. The key belongs to that container instance, the unit the platform starts with an identity of its own (on Kubernetes, the pod, named by its uid): a new instance gets a new key, while a process restarting inside it keeps it. A launcher MUST stop vouching for an instance that is being torn down: it issues no voucher or key for
it any more, also not a new key for the same instance. Vouchers already issued stay valid until
`exp`, so a launcher SHOULD keep their lifetime short, a few times the interval at which the
container fetches a new one (minutes, not hours): that bounds how long a voucher outlives its
container. The same lifetime decides how long a container keeps working when it cannot reach the
launcher: an agent that holds only an expired voucher SHOULD send its attestation without
`env.sandbox` rather than with the expired voucher, so the request is served as one without a
sandbox claim (where the gateway's policy allows that) and its receipt says `sandbox: none`.
Code
running inside the container can always read what the container can; the voucher's network posture
(§1) is what limits where it could send it.

For every attestation, the agent in the container signs, with the sandbox key, the UTF-8 bytes of

```
oaa-sandbox-proof-v1 LF <jti> LF <prompt_sha256> LF <canonical_sha256(mcp)>
```

where `LF` is a single line feed, `jti` and `prompt_sha256` are the attestation's claims (an absent
`prompt_sha256` is the empty string) and `mcp` is the attestation's `mcp` claim (an absent one is the
empty array). The signature, in lower-case hex, is `env.sandbox.proof`.

The proof ties one request (its `jti`, its body and its tool calls) to the key that exists only
inside the container the launcher vouched for. Copying the voucher and the agent's own key out of
the container is no longer enough to attest from outside.

`image` states which image the launcher started. A gateway that allows only known images
(§5) thereby accepts requests only from agent builds it knows.

## 4. What a voucher proves

A registered launcher recently started a container with profile P for agent A. With `cnf` and a
valid proof: this request was signed with the key that launcher placed only inside that container.
With `image`: the container was started from that image.

It does **not** prove:

- without `cnf`, that a particular request came from inside that container (someone who copies both
  the agent key and the voucher can attest from outside until the voucher expires);
- that the sandbox key did not leave the container: a process inside it can read the key, and
  could send it out over a destination the egress allowlist permits;
- that nothing else escaped the container;
- that the container runtime enforced the profile correctly.

Short lifetimes limit these. In `proxy` mode the egress allowlist is enforced by the network itself,
whether or not the agent cooperates. A voucher does not say who may connect to the container: a
platform SHOULD let only its front door, its own management access and the containers it approved
reach a container's published ports.

## 5. Posture rules and reason codes

A gateway MAY require a sandbox and MAY restrict its posture; the control plane can also require
one for a single caller (`require_sandbox`, specs/10 §3). Each refusal has a code:

| Code | When |
|---|---|
| `sandbox_missing` | a sandbox is required and the request carries none |
| `sandbox_invalid` | the voucher failed §2 steps 1 to 4 |
| `sandbox_agent_mismatch` | §2 step 5 failed |
| `sandbox_network_mode` | `network_mode` is not allowed |
| `sandbox_egress` | an `egress` entry is not covered by the gateway's allowlist (see below) |
| `sandbox_readonly` | read-only is required and `readonly` is false |
| `sandbox_proof_invalid` | the voucher has `cnf` and the proof is missing or does not verify (§2 step 6) |
| `sandbox_unbound` | a sandbox key is required and the voucher has no `cnf` |
| `sandbox_image` | images are restricted and `image` is missing or not allowed |

**Matching egress entries.** Host names are compared without regard to case; ports are not part of
an entry. An allowlist entry is either a host name, which covers exactly that name, or `*.suffix`,
which covers `suffix` itself and every name ending in `.suffix`. `*` has no other use: it is not a
pattern inside a label. A voucher's entry that is itself a wildcard (`*.pkg.example.org`) is covered
only by an equal allowlist entry or by a wildcard for a parent of it (`*.example.org`), never by a
host name. An empty allowlist imposes no restriction.

The verified posture appears in the `X-Malgra-Sandbox` header and in the receipt's `sandbox` field
(specs/03) as `<profile>@<first 12 hex of config_hash>`.

## 6. Vectors

`vectors/sandbox-voucher.json`: a voucher without `cnf`. [Wolfgang](https://github.com/KellerKev/wolfgang)'s launcher produces the identical
token from the same key.

`vectors/sandbox-voucher-bound.json`: a voucher with `cnf` and `image`, the test-only sandbox key, an
attestation's `jti`, `prompt_sha256` and `mcp`, the proof message and the proof.
