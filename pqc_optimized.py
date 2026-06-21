"""
NTT-accelerated Kyber-512 KEM. Replaces the O(n^2) schoolbook polynomial
multiplication with O(n log n) NTT-based multiplication.

Uses Cooley-Tukey butterflies for the forward transform and
Gentleman-Sande for the inverse. Primitive 256th root of unity
mod 3329 is zeta = 17.
"""
import hashlib
import os
import time
from utils import Timer, print_header, print_hex

# Kyber-512 parameters
N = 256
K = 2
Q = 3329
ETA1 = 3
ETA2 = 2
DU = 10
DV = 4
POLY_BYTES = 384
SEC_BYTES = 32
SYM_BYTES = 32
ZETA_ROOT = 17


# reverse the lower 7 bits for NTT index ordering
def _bitrev7(x):
    result = 0
    for _ in range(7):
        result = result << 1 | x & 1
        x >>= 1
    return result


# precompute twiddle factors in bit-reversed order
ZETAS = [pow(ZETA_ROOT, _bitrev7(i), Q) for i in range(128)]
INV_128 = pow(128, Q - 2, Q)


# forward NTT (Cooley-Tukey, decimation-in-time)
def ntt(f):
    f = list(f)
    k = 1
    length = 128
    while length >= 2:
        for start in range(0, N, 2 * length):
            zeta = ZETAS[k]
            k += 1
            for j in range(start, start + length):
                t = zeta * f[j + length] % Q
                f[j + length] = (f[j] - t) % Q
                f[j] = (f[j] + t) % Q
        length //= 2
    return f


# inverse NTT (Gentleman-Sande, decimation-in-frequency)
def inv_ntt(f):
    f = list(f)
    k = 127
    length = 2
    while length <= 128:
        for start in range(0, N, 2 * length):
            zeta = -ZETAS[k] % Q
            k -= 1
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % Q
                f[j + length] = zeta * (t - f[j + length]) % Q
        length *= 2
    # scale by N^{-1} to complete the inverse
    return [c * INV_128 % Q for c in f]


# multiply two degree-1 polynomials in the NTT domain
def basemul(a0, a1, b0, b1, zeta):
    r0 = (a0 * b0 + a1 * b1 * zeta) % Q
    r1 = (a0 * b1 + a1 * b0) % Q
    return (r0, r1)


def poly_basemul(a_ntt, b_ntt):
    r = [0] * N
    for i in range(64):
        z = ZETAS[64 + i]
        r[4*i], r[4*i+1] = basemul(
            a_ntt[4*i], a_ntt[4*i+1],
            b_ntt[4*i], b_ntt[4*i+1], z)
        r[4*i+2], r[4*i+3] = basemul(
            a_ntt[4*i+2], a_ntt[4*i+3],
            b_ntt[4*i+2], b_ntt[4*i+3], -z % Q)
    return r


# polynomial multiplication via NTT: forward, pointwise, inverse
def poly_mul_ntt(a, b):
    a_ntt = ntt(a)
    b_ntt = ntt(b)
    c_ntt = poly_basemul(a_ntt, b_ntt)
    return inv_ntt(c_ntt)


def poly_add(a, b):
    return [(a[i] + b[i]) % Q for i in range(N)]


def poly_sub(a, b):
    return [(a[i] - b[i]) % Q for i in range(N)]


def poly_add_ntt(a_ntt, b_ntt):
    return [(a_ntt[i] + b_ntt[i]) % Q for i in range(N)]


def matrix_vector_mul_ntt(A_ntt, s_ntt):
    result = []
    for i in range(K):
        acc = [0] * N
        for j in range(K):
            product = poly_basemul(A_ntt[i][j], s_ntt[j])
            acc = poly_add_ntt(acc, product)
        result.append(acc)
    return result


def inner_product_ntt(a_ntt, b_ntt):
    acc = [0] * N
    for i in range(K):
        product = poly_basemul(a_ntt[i], b_ntt[i])
        acc = poly_add_ntt(acc, product)
    return acc


def transpose_matrix_ntt(matrix_ntt):
    return [[matrix_ntt[j][i] for j in range(K)] for i in range(K)]


# centered binomial distribution
def cbd(eta, noise_bytes):
    coeffs = []
    bits = []
    for byte in noise_bytes:
        for bit_pos in range(8):
            bits.append(byte >> bit_pos & 1)
    for i in range(N):
        a = sum(bits[2 * eta * i + j] for j in range(eta))
        b = sum(bits[2 * eta * i + eta + j] for j in range(eta))
        coeffs.append((a - b) % Q)
    return coeffs


def sample_noise(seed, nonce, eta):
    input_bytes = seed + bytes([nonce])
    needed_bytes = 64 * eta
    prf_output = hashlib.shake_256(input_bytes).digest(needed_bytes)
    return cbd(eta, prf_output)


# rejection sampling from SHAKE-128
def sample_uniform(seed, i, j):
    xof_input = seed + bytes([j, i])
    xof_output = hashlib.shake_128(xof_input).digest(840)
    coeffs = []
    pos = 0
    while len(coeffs) < N and pos + 2 < len(xof_output):
        b0 = xof_output[pos]
        b1 = xof_output[pos + 1]
        b2 = xof_output[pos + 2]
        pos += 3
        d1 = b0 + 256 * (b1 % 16)
        d2 = (b1 >> 4) + 16 * b2
        if d1 < Q and len(coeffs) < N:
            coeffs.append(d1)
        if d2 < Q and len(coeffs) < N:
            coeffs.append(d2)
    assert len(coeffs) == N
    return coeffs


def compress(x, d):
    return (x * (1 << d) + Q // 2) // Q % (1 << d)


def decompress(x, d):
    return x * Q + (1 << d - 1) >> d


def compress_poly(poly, d):
    return [compress(c, d) for c in poly]


def decompress_poly(poly, d):
    return [decompress(c, d) for c in poly]


def compress_polyvec(vec, d):
    return [compress_poly(p, d) for p in vec]


def decompress_polyvec(vec, d):
    return [decompress_poly(p, d) for p in vec]


def encode_message(msg_bytes):
    assert len(msg_bytes) == 32
    poly = [0] * N
    for i in range(32):
        for j in range(8):
            bit = msg_bytes[i] >> j & 1
            poly[8 * i + j] = bit * ((Q + 1) // 2)
    return poly


def decode_message(poly):
    msg = bytearray(32)
    for i in range(32):
        for j in range(8):
            coeff = poly[8 * i + j] % Q
            bit = 1 if abs(coeff - (Q + 1) // 2) < Q // 4 else 0
            msg[i] |= bit << j
    return bytes(msg)


def poly_to_bytes(poly):
    result = bytearray()
    for i in range(0, N, 2):
        c0 = poly[i] % Q
        c1 = poly[i + 1] % Q
        result.append(c0 & 255)
        result.append((c0 >> 8 | c1 << 4) & 255)
        result.append(c1 >> 4 & 255)
    return bytes(result)


# IND-CPA PKE with NTT-domain key and matrix operations
class KyberCPAPKE_NTT:

    def keygen(self):
        rho = os.urandom(32)
        sigma = os.urandom(32)
        A_hat = []
        for i in range(K):
            row = []
            for j in range(K):
                a_ij = sample_uniform(rho, i, j)
                row.append(ntt(a_ij))
            A_hat.append(row)
        nonce = 0
        s_hat = []
        for i in range(K):
            s_i = sample_noise(sigma, nonce, ETA1)
            s_hat.append(ntt(s_i))
            nonce += 1
        e_hat = []
        for i in range(K):
            e_i = sample_noise(sigma, nonce, ETA1)
            e_hat.append(ntt(e_i))
            nonce += 1
        As_hat = matrix_vector_mul_ntt(A_hat, s_hat)
        t_hat = [poly_add_ntt(As_hat[i], e_hat[i]) for i in range(K)]
        pk = (t_hat, rho)
        sk = s_hat
        return (pk, sk)

    def encrypt(self, pk, msg_bytes, coins):
        t_hat, rho = pk
        A_hat = []
        for i in range(K):
            row = []
            for j in range(K):
                a_ij = sample_uniform(rho, i, j)
                row.append(ntt(a_ij))
            A_hat.append(row)
        AT_hat = transpose_matrix_ntt(A_hat)
        nonce = 0
        r = []
        r_hat = []
        for i in range(K):
            r_i = sample_noise(coins, nonce, ETA1)
            r.append(r_i)
            r_hat.append(ntt(r_i))
            nonce += 1
        e1 = []
        for i in range(K):
            e1.append(sample_noise(coins, nonce, ETA2))
            nonce += 1
        e2 = sample_noise(coins, nonce, ETA2)
        ATr_hat = matrix_vector_mul_ntt(AT_hat, r_hat)
        u = []
        for i in range(K):
            u_i = poly_add(inv_ntt(ATr_hat[i]), e1[i])
            u.append(u_i)
        tr_hat = inner_product_ntt(t_hat, r_hat)
        tr = inv_ntt(tr_hat)
        msg_poly = encode_message(msg_bytes)
        v = poly_add(poly_add(tr, e2), msg_poly)
        u_compressed = compress_polyvec(u, DU)
        v_compressed = compress_poly(v, DV)
        return (u_compressed, v_compressed)

    def decrypt(self, sk_hat, ct):
        u_compressed, v_compressed = ct
        u = decompress_polyvec(u_compressed, DU)
        v = decompress_poly(v_compressed, DV)
        u_hat = [ntt(u_i) for u_i in u]
        su_hat = inner_product_ntt(sk_hat, u_hat)
        su = inv_ntt(su_hat)
        noisy_msg = poly_sub(v, su)
        return decode_message(noisy_msg)


# IND-CCA2 KEM via Fujisaki-Okamoto transform over the NTT PKE
class KyberKEM:

    def __init__(self):
        self.name = 'PQC Optimized (Kyber-512, NTT acceleration)'
        self.pke = KyberCPAPKE_NTT()

    def keygen(self):
        pk, sk = self.pke.keygen()
        z = os.urandom(32)
        sk_full = (sk, pk, z)
        return (pk, sk_full)

    def encapsulate(self, pk):
        m = os.urandom(32)
        t_hat, rho = pk
        pk_bytes = b''.join(poly_to_bytes(p) for p in t_hat) + rho
        pk_hash = hashlib.sha256(pk_bytes).digest()
        g_output = hashlib.sha512(m + pk_hash).digest()
        k_bar = g_output[:32]
        coins = g_output[32:]
        ct = self.pke.encrypt(pk, m, coins)
        ct_bytes = self._serialize_ciphertext(ct)
        ct_hash = hashlib.sha256(ct_bytes).digest()
        shared_secret = hashlib.sha256(k_bar + ct_hash).digest()
        return (ct, shared_secret)

    def decapsulate(self, sk_full, ct):
        sk_hat, pk, z = sk_full
        m_prime = self.pke.decrypt(sk_hat, ct)
        t_hat, rho = pk
        pk_bytes = b''.join(poly_to_bytes(p) for p in t_hat) + rho
        pk_hash = hashlib.sha256(pk_bytes).digest()
        g_output = hashlib.sha512(m_prime + pk_hash).digest()
        k_bar_prime = g_output[:32]
        coins_prime = g_output[32:]
        ct_prime = self.pke.encrypt(pk, m_prime, coins_prime)
        ct_bytes = self._serialize_ciphertext(ct)
        ct_hash = hashlib.sha256(ct_bytes).digest()
        if ct_prime == ct:
            shared_secret = hashlib.sha256(k_bar_prime + ct_hash).digest()
        else:
            shared_secret = hashlib.sha256(z + ct_hash).digest()
        return shared_secret

    def _serialize_ciphertext(self, ct):
        u_compressed, v_compressed = ct
        result = bytearray()
        for poly in u_compressed:
            for c in poly:
                result.extend(c.to_bytes(2, 'little'))
        for c in v_compressed:
            result.extend(c.to_bytes(2, 'little'))
        return bytes(result)


def verify_ntt_correctness():
    from pqc_unoptimized import poly_mul_schoolbook
    import random
    random.seed(42)
    a = [random.randint(0, Q - 1) for _ in range(N)]
    b = [random.randint(0, Q - 1) for _ in range(N)]
    result_schoolbook = poly_mul_schoolbook(a, b)
    result_ntt = poly_mul_ntt(a, b)
    match = all(result_schoolbook[i] == result_ntt[i] for i in range(N))
    return (match, result_schoolbook, result_ntt)


if __name__ == '__main__':
    print_header('OPTIMIZED PQC - Kyber-512 with NTT Acceleration')

    kem = KyberKEM()
    print(f'\n  {kem.name}')
    print(f'  Ring: Z_{Q}[X]/(X^{N}+1)')
    print(f'  Poly mul: NTT O(n log n), zeta={ZETA_ROOT}')

    # sanity checks
    print_header('NTT Sanity Checks')
    import random
    random.seed(123)
    test_poly = [random.randint(0, Q - 1) for _ in range(N)]
    recovered = inv_ntt(ntt(test_poly[:]))
    roundtrip = all(test_poly[i] == recovered[i] for i in range(N))
    print(f'\n  Round-trip: {"OK" if roundtrip else "FAIL"}')

    try:
        match, _, _ = verify_ntt_correctness()
        print(f'  vs schoolbook: {"MATCH" if match else "MISMATCH"}')
        assert match
    except ImportError:
        print('  (skipping schoolbook comparison)')

    # one KEM cycle
    print_header('KEM Cycle')
    with Timer('KeyGen') as t:
        pk, sk = kem.keygen()
    kg_ms = t.ms
    with Timer('Encaps') as t:
        ct, ss_enc = kem.encapsulate(pk)
    enc_ms = t.ms
    with Timer('Decaps') as t:
        ss_dec = kem.decapsulate(sk, ct)
    dec_ms = t.ms

    print(f'\n  KeyGen  {kg_ms:.3f} ms')
    print(f'  Encaps  {enc_ms:.3f} ms')
    print(f'  Decaps  {dec_ms:.3f} ms')
    print(f'  Total   {kg_ms + enc_ms + dec_ms:.3f} ms')
    if ss_enc == ss_dec:
        print(f'\n  KEM OK. Secret: {ss_enc.hex()[:32]}...')
    else:
        print('\n  KEM FAILED!')