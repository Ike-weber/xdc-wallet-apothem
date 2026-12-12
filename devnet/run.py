"""Disposable EVM integration chain. Run from the repo with python -m devnet.run."""
import json
import subprocess
from dataclasses import replace
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec, mldsa
from eth.vm.forks.prague import PragueVM
from eth_abi import decode, encode
from eth_abi.exceptions import DecodingError
from eth_keys import keys
from eth_tester import EthereumTester, PyEVMBackend
from eth_utils import keccak
from web3 import Web3, EthereumTesterProvider

from wallet import Payment, sign, word

VERIFIER = bytes.fromhex("00" * 18 + "1001")
SELECTOR = keccak(text="verify(bytes,bytes32,bytes)")[:4]


def verify(computation):
    # Deliberately synthetic charge. This is not an XDC gas schedule.
    computation.consume_gas(50000, reason="devnet ML-DSA-65")
    raw = computation.msg.data_as_bytes
    valid = False
    if raw[:4] == SELECTOR and len(raw) == 4 + 96 + 64 + 1952 + 3328:
        try:
            pk, digest, sig = decode(["bytes", "bytes32", "bytes"], raw[4:])
            if len(pk) == 1952 and len(sig) == 3309:
                mldsa.MLDSA65PublicKey.from_public_bytes(pk).verify(sig, digest)
                valid = True
        except (DecodingError, InvalidSignature, ValueError):
            pass
    computation.output = encode(["bool"], [valid])
    return computation


State = PragueVM._state_class
Computation = State.computation_class
HybridComputation = Computation.configure(
    _precompiles={**Computation._precompiles, VERIFIER: verify})
HybridVM = PragueVM.configure(
    _state_class=State.configure(computation_class=HybridComputation))


def check(ok, message):
    if not ok:
        raise AssertionError(message)


def start():
    backend = PyEVMBackend(vm_configuration=((0, HybridVM),))
    w3 = Web3(EthereumTesterProvider(EthereumTester(backend=backend)))
    chain = w3.eth.chain_id
    check(chain == backend.chain.chain_id and chain not in (50, 51), "chain mismatch")
    relay, payee = w3.eth.accounts[:2]
    classical = ec.generate_private_key(ec.SECP256K1())
    pq = mldsa.MLDSA65PrivateKey.generate()
    owner = keys.PrivateKey(word(classical.private_numbers().private_value)).public_key
    artifact = json.loads(subprocess.check_output(
        ["node", str(Path(__file__).with_name("compile.js"))]))
    factory = w3.eth.contract(abi=artifact["abi"], bytecode=artifact["evm"]["bytecode"]["object"])
    tx = {"from": relay, "gas": 5000000}
    report = {"compiler": artifact["version"], "chain": chain, "receipts": []}

    def receipt(label, h, expected=1):
        result = w3.eth.wait_for_transaction_receipt(h)
        check(result.status == expected, label)
        report["receipts"].append(dict(case=label, block=result.blockNumber,
                                      tx=h.to_0x_hex(), status=result.status, gas=result.gasUsed))
        return result

    address = receipt("deploy", factory.constructor(
        owner.to_checksum_address(), Web3.to_checksum_address(VERIFIER),
        pq.public_key().public_bytes_raw()).transact(tx)).contractAddress
    wallet = w3.eth.contract(address=address, abi=artifact["abi"])
    report.update(wallet=address, recipient=payee)
    unit = 10**18
    receipt("fund", w3.eth.send_transaction({**tx, "to": address, "value": 10 * unit}))
    initial = w3.eth.get_balance(payee)

    def state():
        return (wallet.functions.nonce().call(), w3.eth.get_balance(address),
                w3.eth.get_balance(payee) - initial)

    def args(p):
        return (Web3.to_checksum_address(p.recipient), p.amount, p.deadline, p.data)

    def signatures(p):
        r, s, sig = sign(p, classical, pq)
        v = next(i for i in (0, 1) if keys.Signature(vrs=(i, r, s))
                 .recover_public_key_from_msg_hash(p.digest()) == owner)
        return (27 + v, word(r), word(s), sig)

    def send(label, p, auth, success=False):
        before = state()
        result = receipt(label, wallet.functions.execute(args(p), *auth).transact(tx), int(success))
        nonce, balance, delta = before
        expected = (nonce + 1, balance - p.amount, delta + p.amount) if success else before
        check(state() == expected, label + " state mismatch")
        check(len(result.logs) == int(success), label + " event mismatch")
        report["receipts"][-1].update(nonce=expected[0], balance=expected[1], received=expected[2])

    now = w3.eth.get_block("latest").timestamp
    p = Payment(chain, bytes.fromhex(address[2:]), 0, bytes.fromhex(payee[2:]), unit, now + 3600)
    check(state() == (0, 10 * unit, 0), "funding")
    check(wallet.functions.digest(args(p), 0).call() == p.digest(), "digest mismatch")
    auth = signatures(p)
    send("missing PQ", p, (*auth[:3], b""))
    send("missing ECDSA", p, (27, word(0), word(0), auth[3]))
    send("wrong PQ key", p, (*auth[:3], mldsa.MLDSA65PrivateKey.generate().sign(p.digest())))
    send("wrong chain", p, signatures(replace(p, chain_id=51)))
    send("changed amount", replace(p, amount=2 * unit), auth)
    expired = replace(p, deadline=now - 1)
    send("expired", expired, signatures(expired))
    large = replace(p, amount=11 * unit)
    send("insufficient funds", large, signatures(large))
    send("dual authorization", p, auth, True)
    send("replay", p, auth)
    fresh = replace(p, nonce=1)
    send("fresh nonce", fresh, signatures(fresh), True)
    print(json.dumps(report, indent=2), flush=True)

    def transfer(amount_wei):
        """Send another payment to the same test recipient in interactive mode."""
        payment = replace(p, nonce=state()[0], amount=amount_wei,
                          deadline=w3.eth.get_block("latest").timestamp + 3600)
        send("interactive", payment, signatures(payment), True)
        return report["receipts"][-1]

    return w3, wallet, transfer


if __name__ == "__main__":
    w3, wallet, transfer = start()
