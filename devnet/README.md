# Isolated hybrid wallet devnet

This in-memory Py-EVM chain uses the EthereumTester chain ID 131277322940537.
It runs the repository's unmodified HybridAccount.sol with a local precompile
at 0x0000000000000000000000000000000000001001. The precompile calls
cryptography's ML-DSA-65 verification on the ABI inputs. Solidity checks ECDSA.
Every run uses fresh signing keys and disposable balances. Never import real keys.

## Start from the repository root

Tested with Python 3.12 and Node 24 on Linux.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r devnet/requirements.txt
npm ci --prefix devnet --ignore-scripts
python -m unittest -v
python -m devnet.run
```

The last command compiles with solc 0.8.30 (Paris target), deploys and funds
the wallet, checks the Python and Solidity digests, runs ten transaction cases,
prints JSON receipts and exits. Any unexpected outcome fails the command.
[Sample run](receipts.json) includes local hashes. These cannot be looked up on a public explorer.

To keep the chain open for more tests run `python -i -m devnet.run`.
Try these expressions in the Python console.

```python
w3.eth.chain_id
wallet.functions.nonce().call()  # 2
w3.eth.get_balance(wallet.address)  # 8 * 10**18
transfer(10**18)  # another dual-signed payment to the test recipient
wallet.functions.nonce().call()  # 3
```

Exit resets the chain. The relayer pays gas separately. Each accepted transfer
moves one test unit, emits a log and increments the nonce. Each rejection
must revert without logs or changes to the nonce, wallet balance or recipient
balance. The eight rejection cases cover absent PQ, absent ECDSA, wrong PQ
key, Apothem domain, changed amount, expiry, insufficient funds and replay.

## Scope

One local EVM only. No public RPC, peer discovery, XDC consensus, persistent
ledger or Apothem connection. The built-in test accounts are publicly known.
The precompile uses a synthetic 50,000 gas charge. These receipts cannot
predict XDC fees or performance. Both local PQ paths use the same library.
Independent validation, native XDC client integration, gas benchmarking,
multi-validator testing and key recovery testing remain open.
