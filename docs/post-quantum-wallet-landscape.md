# Post-quantum wallets on the EVM: what exists, what it costs, what to copy

Research note, 2026-12-14. Written while hardening this repo's `HybridAccount`, to
answer three questions: what else is being built, what does post-quantum
verification actually cost, and which design choices are worth adopting here.

Numbers in this note are labelled by provenance. **Measured** means we ran it and
read the receipt. **Published** means a project or paper states it and we did not
reproduce it. Where published figures disagree, the disagreement is shown rather
than averaged.

---

## 1. Standards: everything relevant is still Draft

Checked directly against `ethereum/EIPs` master on 2026-12-14, not against
trackers, because the secondary sources disagreed with each other.

| EIP | Title | Status | Created |
|---|---|---|---|
| [7932](https://eips.ethereum.org/EIPS/eip-7932) | Secondary Signature Algorithms | **Draft** | 2025-04-12 |
| [8051](https://eips.ethereum.org/EIPS/eip-8051) | Precompile for ML-DSA signature verification | **Draft** | 2025-10-15 |
| [8052](https://eips.ethereum.org/EIPS/eip-8052) | Precompile for Falcon support | **Draft** | 2025-10-17 |
| [8164](https://eips.ethereum.org/EIPS/eip-8164) | Native Key Delegation for EOAs | **Draft** | 2026-02-17 |
| [8355](https://eips.ethereum.org/EIPS/eip-8355) | Precompiles for ML-DSA Verification | **Draft** | 2026-07-30 |

No post-quantum signature scheme is scheduled into an Ethereum fork. Three
proposals overlap, and they do not agree on price:

| Proposal | Scheme | Address | Gas |
|---|---|---|---|
| EIP-8355 | ML-DSA-44 / 65 / 87 | `0x12` / `0x13` / `0x14` | 6,500 / 9,000 / 13,500 base, +6 per message word |
| EIP-8051 | ML-DSA-65 / 87 | `0x25` / `0x26` (provisional) | 17,000 / 27,000 |
| EIP-8164 | ML-DSA-44 only | not a precompile | `ML_DSA_44_VERIFY_COST` = 50,000 |

For ML-DSA-65 that is a 9,000-vs-17,000 spread between two live proposals for the
same operation. A third party's critique of underpricing is worth taking
seriously in either direction: too low is a denial-of-service risk, too high and
nobody uses it.

**EIP-8164 is a different animal** and easy to miss. It is not a precompile: it
extends EIP-7702's delegation designator so an EOA's code becomes
`0xef0101 || pubkey` (1,315 bytes, holding a 1,312-byte ML-DSA-44 key), after
which **the original ECDSA key is permanently inert**. It also allows creating such
an account with nobody ever holding the ECDSA private key, by a Nick's-method
crafted signature. If it ships, a large part of the motivation for wallets like
this one goes away at the protocol level — accounts migrate without needing a
contract at all. That is the single biggest strategic risk to this design, and it
is worth tracking.

### The detection rule, and why it matters here

EIP-8355's rationale section settles a problem this repo hit directly. Its
precompiles **always return exactly 32 bytes** — `1` for valid, `0` for invalid —
specifically so a caller can tell "this signature is bad" apart from "this chain
has no such precompile":

> A call to an address with no code succeeds and returns nothing, so under an
> empty-on-failure encoding "this signature is invalid" and "this chain has not
> activated the fork" produce byte-identical results. [...] Here a returndata
> length other than 32 means the precompile is absent, while a 32-byte zero means
> the signature did not verify.

It names `P256VERIFY`'s empty-on-failure encoding as the recurring complaint this
fixes. `HybridAccountV2` in this repo implements exactly that rule: a 32-byte
answer is final either way, and only a non-32-byte answer falls through to the
Solidity verifier. That ordering is not a detail. Falling back because the
precompile returned `0` would turn the fallback into a downgrade oracle — an
attacker who can make the precompile reject gets the weaker path.

---

## 2. What else is being built

Six comparable projects, all unaudited, all research or demo code. None holds
mainnet value.

| Project | Scheme | Where it runs | Distinctive |
|---|---|---|---|
| [standhaft](https://github.com/dispectralabs/standhaft) | ML-DSA-44 | 4337 v0.8, Sepolia | Chain stores only `keccak256(pubkey)`; CREATE2 vault factory; optional SP1 zkVM proof path |
| [quanta](https://github.com/dilukangelosl/quanta) | Hash-based only, **no ECDSA** | 4337 v0.7, ApeChain | Per-device keys, 24-word recovery, **24-hour delay before a new device can sign**, rescue contract, paymaster, 1,024 signatures per key set |
| [pq-agent-wallets](https://github.com/nirholas/pq-agent-wallets) | ML-DSA-44 | 4337 v0.8, BNB | Precompile-first with vendored Fireblocks Solidity fallback; ERC-1271; `executeBatch` |
| [pq-smart-wallet](https://github.com/multivmlabs/pq-smart-wallet) | ML-DSA-65 | ERC-7579, Arbitrum Stylus | Verifier in Rust/WASM rather than Solidity |
| [dilithium5-poseidon](https://github.com/gabrielemorciano/dilithium5-poseidon) | ML-DSA-87 | research | Compresses the signature with a ZK circuit instead of verifying it directly |
| [ETHFALCON](https://github.com/ZKNoxHQ/ETHFALCON) | Falcon-512 | library | The EVM-friendly Falcon variant most other Falcon work builds on |

Two observations that are easy to miss from the READMEs alone.

**Nobody else carries both signatures.** This repo's `HybridAccount` requires an
ECDSA *and* an ML-DSA signature over the same digest. standhaft, quanta and
pq-agent-wallets all replace ECDSA outright. That makes this design more
conservative — it is never weaker than today's wallet — but it also means it
inherits every ECDSA risk until the day the classical key is dropped, and it has
two keys to lose instead of one.

**quanta has the best recovery story and pays for it.** Device keys, a recovery
phrase that no device retains, a 24-hour delay before a newly linked device can
sign, and removal of a device from any other device. That delay is the detail
worth stealing: it converts "approved a malicious device by mistake" from fatal
into recoverable. But every one of those paths is another way to reach the funds,
which is precisely what a two-signature wallet is trying not to have.

---

## 3. What it costs

### ML-DSA-65, same setup, measured here

From this repo's deployment on XDC-PQ devnet chain 20210 (2026-12-14):

| Operation | Gas | Provenance |
|---|---:|---|
| Valid hybrid withdrawal, total | 2,004,739 | **measured** |
| — of which the ZKNox ML-DSA-65 verify | ~1,976,000 | **measured** |
| Key registration (`setKey`, 40,320-byte expansion) | 10,154,237 | **measured** |
| Verifier deployment | 6,225,468 | **measured** |
| Keccak helper deployment | 5,782,634 | **measured** |
| Same verification via XDC's native precompile `0x0113` | ~16,000 | **measured** |

That last line is the whole argument: **roughly 120× between a Solidity verifier
and a native precompile for the identical operation.** Against EIP-8355's proposed
9,000 gas for ML-DSA-65 it would be ~220×.

A published survey notes that a clean same-setup ETHDILITHIUM benchmark is hard to
find. The measured pair above is one, and it is this repo's contribution to that
gap.

### Published figures elsewhere, including where they conflict

| Scheme / implementation | Gas | Source |
|---|---:|---|
| Falcon-512, ZKNox EVM-friendly | ~1,500,000 | ZKNox ETHFALCON README |
| Falcon-512, ZKNox EVM-friendly | 1,547,336 | independent reproduction, arXiv 2611.08108 |
| Falcon-512, NIST-compliant | 3,900,000 | ZKNox README |
| Falcon-512, NIST-compliant | 4,818,843 | arXiv 2611.08108 |
| ML-DSA-44, EVM-friendly Solidity | ~4,900,000 | arXiv 2611.08108 |
| ML-DSA-44, pure EVM (Fireblocks) | 1,230,000 | Fireblocks blog |
| ML-DSA-44, Solidity, in a UserOp | 1,390,000 | pq-agent-wallets, measured on a BSC fork |
| ML-DSA-44 via BEP-736 precompile | 10,000 | pq-agent-wallets |

ZKNox's own README states that **getting a pure-Solidity Falcon verifier below 1M
gas does not look plausible**. Treat that as the floor for this whole approach.

Be careful with the widely repeated "24M down to 2M" and "24M down to 3.6M"
claims for Falcon: they come from a news item and a forum post, they disagree with
each other, and neither matches the repository's own benchmarks. The ~1.5M figure
is the one with two independent sources behind it.

### Signature and key sizes, which drive calldata cost

| Scheme | Public key | Signature |
|---|---:|---:|
| ECDSA secp256k1 | 64 B | 65 B |
| Falcon-512 / FN-DSA | 896 B | 666 B |
| ML-DSA-44 | 1,312 B | 2,420 B |
| ML-DSA-65 | 1,952 B | 3,309 B |
| ML-DSA-87 | 2,592 B | 4,627 B |

Falcon's 666-byte signature is roughly a fifth of ML-DSA-65's, which matters more
than it first appears: calldata is charged per byte on every transaction forever,
while verification cost can be fixed later by a precompile. If this wallet ever
needs a second scheme, Falcon is the one that reduces the permanent cost rather
than the temporary one.

---

## 4. Patterns worth adopting, and what we did

Adopted into `HybridAccountV2.sol` in this repo, each with a test in
`test_hybrid_v2.py`:

| Pattern | From | Why |
|---|---|---|
| Two-dimensional nonces | ERC-4337 v0.7/v0.8, via standhaft and quanta | A reverting recipient can no longer freeze every later pre-signed payment |
| Precompile first, verdict final | pq-agent-wallets, codified by EIP-8355 | ~120× cheaper where a precompile exists, same bytecode everywhere |
| Commitment over the verified bytes | standhaft, pq-smart-wallet | The key that is checked and the key that is used cannot diverge |
| `executeBatch` | standhaft, pq-agent-wallets | One authorisation, several calls |
| ERC-1271 | pq-agent-wallets | Sign for contracts without a transaction |

Deliberately **not** adopted:

- **Guardian / device recovery (quanta).** The best feature in the survey, and the
  one that most changes what this wallet is. Every guardian path is another route
  to the funds, and most proposed ones are ECDSA-shaped. Safe's post-quantum
  write-up argues the opposite way — that a hybrid must be an AND and every
  ECDSA-only path, including recovery modules, must be removed. Both positions are
  defensible; what is not defensible is adding recovery as a side effect of a
  refactor. This belongs in the open issue about having no recovery path.
- **Dropping ECDSA (quanta, standhaft).** Would make this a different product.
- **CREATE2 factory (standhaft, quanta).** Useful, orthogonal, no security content.
- **ZK compression (dilithium5-poseidon).** Replaces a verifier we can test with a
  proving system we cannot, for a saving a precompile makes moot.

### Two findings from the recovery literature worth recording

A recent survey on cryptoasset key recovery makes two points that bear directly
on the open recovery question here:

1. **Recovery must cover every path.** Restoring control has to update *all* access
   routes at once — stale EOAs, guardians, fallback keys and already-signed
   payments are each a bypass that survives an otherwise successful recovery.
2. **Restoring a secret can revive a retired scheme.** If the same seed is restored
   after a migration, it can resurrect the classical key the migration was meant
   to retire. Restored material should carry algorithm and version metadata.

The second point applies to this wallet today: any future recovery design must not
be able to resurrect a classical-only authorisation path.

---

## 5. What we would still like to know

- **Which ML-DSA pricing wins**, 8355's 9,000 or 8051's 17,000. It changes whether
  a Solidity fallback is worth carrying at all.
- **Whether EIP-8164 ships.** Native key delegation would migrate EOAs without any
  contract, and would substantially reduce the reason for a wallet like this one.
- **A clean same-setup Falcon vs ML-DSA benchmark** in one harness. We have the
  ML-DSA-65 half measured above; the Falcon half is published only.
- **Whether `0x0113`-style precompiles converge on EIP-8355's calling convention.**
  If they do, `HybridAccountV2` runs unchanged on every such chain. If they do not,
  each chain needs its own adapter and the portability argument weakens.

---

## Sources

Standards, read from `ethereum/EIPs` master on 2026-12-14:
[EIP-7932](https://eips.ethereum.org/EIPS/eip-7932) ·
[EIP-8051](https://eips.ethereum.org/EIPS/eip-8051) ·
[EIP-8052](https://eips.ethereum.org/EIPS/eip-8052) ·
[EIP-8164](https://eips.ethereum.org/EIPS/eip-8164) ·
[EIP-8355](https://eips.ethereum.org/EIPS/eip-8355)

Projects:
[standhaft](https://github.com/dispectralabs/standhaft) ·
[quanta](https://github.com/dilukangelosl/quanta) ·
[pq-agent-wallets](https://github.com/nirholas/pq-agent-wallets) ·
[pq-smart-wallet](https://github.com/multivmlabs/pq-smart-wallet) ·
[dilithium5-poseidon](https://github.com/gabrielemorciano/dilithium5-poseidon) ·
[ETHFALCON](https://github.com/ZKNoxHQ/ETHFALCON) ·
[falcon512-sol](https://github.com/partylikeits1983/falcon512-sol)

Measurements and analysis:
[Fireblocks on cheaper PQ signatures](https://www.fireblocks.com/blog/post-quantum-signatures-ethereum-cheaper-gas) ·
[arXiv 2611.08108, PQ authentication and the calldata floor](https://arxiv.org/pdf/2611.08108) ·
[arXiv 2608.07104, SoK on cryptographic key recovery](https://arxiv.org/html/2608.07104v1) ·
[Circle's post-quantum roadmap](https://levduc.github.io/papers/pq-roadmap.pdf) ·
[Ethereum Research: the road to PQ transactions via AA](https://ethresear.ch/t/the-road-to-post-quantum-ethereum-transaction-is-paved-with-account-abstraction-aa/21783) ·
[Ethereum Research: ephemeral keys and AA](https://ethresear.ch/t/achieving-quantum-safety-through-ephemeral-key-pairs-and-account-abstraction/24273) ·
[DefiLlama Ethereum quantum readiness](https://defillama.com/quantum-readiness/ethereum) ·
[Safe's post-quantum proposal](https://x.com/safe/status/2129947381273612686) ·
[AppliedPQC: PQ migration in the execution layer](https://github.com/AppliedPQC/pqc-research/issues/35)
