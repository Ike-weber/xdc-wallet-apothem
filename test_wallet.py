import unittest
from dataclasses import replace

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec, mldsa
from wallet import LocalAccount, Payment, sign


class AuthorizationTests(unittest.TestCase):
    def setUp(self):
        self.ec = ec.generate_private_key(ec.SECP256K1())
        self.pq = mldsa.MLDSA65PrivateKey.generate()
        self.p = Payment(51, bytes.fromhex("11"*20), 0, bytes.fromhex("22"*20), 10, 100)
        self.account = LocalAccount(51, self.p.account, self.ec.public_key(), self.pq.public_key())
        self.sig = sign(self.p, self.ec, self.pq)

    def test_valid_and_replay(self):
        self.account.authorize(self.p, self.sig, 100)
        with self.assertRaises(ValueError):
            self.account.authorize(self.p, self.sig, 100)

    def test_binding(self):
        for changes in [dict(chain_id=50), dict(account=bytes(20)), dict(nonce=1),
                        dict(recipient=bytes(20)), dict(amount=11), dict(data=b"x"),
                        dict(deadline=101)]:
            with self.subTest(changes=changes), self.assertRaises((ValueError, InvalidSignature)):
                self.account.authorize(replace(self.p, **changes), self.sig, 99)
        self.assertEqual(self.account.nonce, 0)

    def test_both_keys_required(self):
        r, s, pq = self.sig
        other = sign(self.p, ec.generate_private_key(ec.SECP256K1()),
                     mldsa.MLDSA65PrivateKey.generate())
        for bad in [(r, s, b""), (r, s, other[2]), (*other[:2], pq)]:
            with self.assertRaises((ValueError, InvalidSignature)):
                self.account.authorize(self.p, bad, 99)
        self.assertEqual(self.account.nonce, 0)

    def test_expiry(self):
        with self.assertRaises(ValueError):
            self.account.authorize(self.p, self.sig, 101)
