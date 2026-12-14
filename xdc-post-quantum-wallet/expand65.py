"""Independent FIPS 204 ML-DSA-65 public-key expansion into the ZKNox setKey blob (2 x 20,160 bytes)."""
import hashlib
from eth_abi import encode
Q, N, K, L = 8380417, 256, 6, 5
def _brv8(x): return int(f'{x:08b}'[::-1], 2)
ZETAS = [pow(1753, _brv8(k), Q) for k in range(256)]
def ntt(w):
    w = [x % Q for x in w]; m = 0; ln = 128
    while ln >= 1:
        for st in range(0, N, 2 * ln):
            m += 1; z = ZETAS[m]
            for j in range(st, st + ln):
                t = z * w[j + ln] % Q; w[j + ln] = (w[j] - t) % Q; w[j] = (w[j] + t) % Q
        ln //= 2
    return w
def rej_ntt_poly(seed):
    nbytes = 840
    while True:
        buf = hashlib.shake_128(seed).digest(nbytes); out = []
        for i in range(0, nbytes - 2, 3):
            t = (buf[i] | buf[i+1] << 8 | buf[i+2] << 16) & 0x7fffff
            if t < Q:
                out.append(t)
                if len(out) == N: return out
        nbytes *= 2
def compact(poly):
    words = [0] * 32
    for i, c in enumerate(poly): words[i // 8] |= c << ((i % 8) * 32)
    return words
def decode(pk):
    assert len(pk) == 32 + K * 320
    rho = pk[:32]; t1 = []
    for i in range(K):
        r = int.from_bytes(pk[32 + 320*i: 32 + 320*(i+1)], 'little')
        t1.append([(r >> (10*j)) & 1023 for j in range(N)])
    return rho, t1, hashlib.shake_256(pk).digest(64)
def blob(pk):
    rho, t1, tr = decode(pk)
    A = [[compact(rej_ntt_poly(rho + bytes([j, i]))) for j in range(L)] for i in range(K)]
    T = [compact(ntt([(c << 13) % Q for c in p])) for p in t1]
    halves = []
    for h in (0, 1):
        a = encode(['uint256[][][]'], [A[3*h:3*h+3]]); t = encode(['uint256[][]'], [T[3*h:3*h+3]])
        half = encode(['bytes', 'bytes', 'bytes'], [a, tr, t]); assert len(half) == 20160, len(half); halves.append(half)
    return halves[0] + halves[1]
