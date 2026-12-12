"""Emit a public interoperability fixture with a fresh pair of disposable keys."""
import json
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa
from wallet import LocalAccount, Payment, sign


def main():
    classical = ec.generate_private_key(ec.SECP256K1())
    pq = mldsa.MLDSA65PrivateKey.generate()
    payment = Payment(51, bytes.fromhex("11"*20), 0, bytes.fromhex("22"*20), 10, 100)
    r, s, signature = sign(payment, classical, pq)
    account = LocalAccount(51, payment.account, classical.public_key(), pq.public_key())
    account.authorize(payment, (r, s, signature), 99)
    print(json.dumps(dict(chain_id=51, account=payment.account.hex(), nonce=0,
                          recipient=payment.recipient.hex(), amount=10, deadline=100,
                          data="", digest=payment.digest().hex(), r=f"{r:064x}", s=f"{s:064x}",
                          sec1_public_key=classical.public_key().public_bytes(
                              serialization.Encoding.X962,
                              serialization.PublicFormat.UncompressedPoint).hex(),
                          ml_dsa_public_key=pq.public_key().public_bytes_raw().hex(),
                          ml_dsa_signature=signature.hex()), indent=2))


if __name__ == "__main__":
    main()
