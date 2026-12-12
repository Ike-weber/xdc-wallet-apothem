"""Single-process reference for the XDC hybrid payment envelope."""
from dataclasses import dataclass
from hashlib import sha256

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, utils

DOMAIN = sha256(b"XDC-HybridAccount-Payment-v1").digest()
ORDER = int("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", 16)


def word(value):
    return value.to_bytes(32, "big")


def address_word(address):
    if len(address) != 20:
        raise ValueError("expected 20-byte address")
    return bytes(12) + address


@dataclass(frozen=True)
class Payment:
    chain_id: int
    account: bytes
    nonce: int
    recipient: bytes
    amount: int
    deadline: int
    data: bytes = b""

    def digest(self):
        encoded = b"".join((DOMAIN, word(self.chain_id), address_word(self.account),
                            word(self.nonce), address_word(self.recipient), word(self.amount),
                            word(self.deadline), sha256(self.data).digest()))
        return sha256(encoded).digest()


def sign(payment, ec_key, pq_key):
    digest = payment.digest()
    signature = ec_key.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    r, s = utils.decode_dss_signature(signature)
    return r, min(s, ORDER - s), pq_key.sign(digest)


class LocalAccount:
    """Authorization model only. Nonce and keys live in memory."""
    def __init__(self, chain_id, address, ec_public, pq_public):
        self.chain_id = chain_id
        self.address = address
        self.ec_public = ec_public
        self.pq_public = pq_public
        self.nonce = 0

    def authorize(self, payment, signatures, now):
        if (payment.chain_id, payment.account, payment.nonce) != (
            self.chain_id, self.address, self.nonce
        ) or now > payment.deadline:
            raise ValueError("invalid domain, nonce or expiry")
        r, s, pq_signature = signatures
        if not (0 < r < ORDER and 0 < s <= ORDER // 2 and len(pq_signature) == 3309):
            raise ValueError("invalid signature encoding")
        digest = payment.digest()
        self.ec_public.verify(utils.encode_dss_signature(r, s), digest,
                              ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        self.pq_public.verify(pq_signature, digest)
        self.nonce += 1
