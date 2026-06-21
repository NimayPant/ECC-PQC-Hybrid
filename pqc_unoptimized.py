"""
Baseline Kyber-512 KEM using schoolbook polynomial multiplication.
All operations in Z_3329[X]/(X^256+1) with O(n^2) poly mul.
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


def poly_add(a, b):
    return [(a[i] + b[i]) % Q for i in range(N)]


def poly_sub(a, b):
    return [(a[i] - b[i]) % Q for i in range(N)]


# O(n^2) multiplication in Z_q[X]/(X^N+1)
def poly_mul_schoolbook(a, b):
    c = [0] * N
    for i in range(N):
        for j in range(N):
            idx = i + j
            if idx < N:
                c[idx] = (c[idx] + a[i] * b[j]) % Q
            else:
                # reduction by X^N+1 means overflow wraps with a sign flip
                c[idx - N] = (c[idx - N] - a[i] * b[j]) % Q
    return c


# centered binomial distribution sampling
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


# rejection sampling from SHAKE-128 output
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
    assert len(coeffs) == N, f'Failed to sample enough coefficients: got {len(coeffs)}'
    return coeffs


def polyvec_add(a, b):
    return [poly_add(a[i], b[i]) for i in range(K)]


def polyvec_sub(a, b):
    return [poly_sub(a[i], b[i]) for i in range(K)]


def matrix_vector_mul(matrix, vec):
    result = []
    for i in range(K):
        acc = [0] * N
        for j in range(K):
            product = poly_mul_schoolbook(matrix[i][j], vec[j])
            acc = poly_add(acc, product)
        result.append(acc)
    return result


def inner_product(a, b):
    acc = [0] * N
    for i in range(K):
        product = poly_mul_schoolbook(a[i], b[i])
        acc = poly_add(acc, product)
    return acc


def transpose_matrix(matrix):
    return [[matrix[j][i] for j in range(K)] for i in range(K)]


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


# embed a 32-byte message as polynomial coefficients
def encode_message(msg_bytes):
    assert len(msg_bytes) == 32, f'Message must be 32 bytes, got {len(msg_bytes)}'
    poly = [0] * N
    for i in range(32):
        for j in range(8):
            bit = msg_bytes[i] >> j & 1
            poly[8 * i + j] = bit * ((Q + 1) // 2)
    return poly


# recover the 32-byte message from noisy coefficients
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


def bytes_to_poly(data):
    poly = []
    for i in range(0, len(data), 3):
        if i + 2 < len(data):
            b0, b1, b2 = data[i], data[i + 1], data[i + 2]
            c0 = b0 | (b1 & 15) << 8
            c1 = b1 >> 4 | b2 << 4
            poly.extend([c0 % Q, c1 % Q])
    return poly[:N]


# IND-CPA-secure public-key encryption (schoolbook multiplication)
class KyberCPAPKE:

    def keygen(self):
        rho = os.urandom(32)
        sigma = os.urandom(32)
        A = [[sample_uniform(rho, i, j) for j in range(K)] for i in range(K)]
        nonce = 0
        s = []
        for i in range(K):
            s.append(sample_noise(sigma, nonce, ETA1))
            nonce += 1
        e = []
        for i in range(K):
            e.append(sample_noise(sigma, nonce, ETA1))
            nonce += 1
        t = polyvec_add(matrix_vector_mul(A, s), e)
        pk = (t, rho)
        sk = s
        return (pk, sk)

    def encrypt(self, pk, msg_bytes, coins):
        t, rho = pk
        A = [[sample_uniform(rho, i, j) for j in range(K)] for i in range(K)]
        AT = transpose_matrix(A)
        nonce = 0
        r = []
        for i in range(K):
            r.append(sample_noise(coins, nonce, ETA1))
            nonce += 1
        e1 = []
        for i in range(K):
            e1.append(sample_noise(coins, nonce, ETA2))
            nonce += 1
        e2 = sample_noise(coins, nonce, ETA2)
        u = polyvec_add(matrix_vector_mul(AT, r), e1)
        tr = inner_product(t, r)
        msg_poly = encode_message(msg_bytes)
        v = poly_add(poly_add(tr, e2), msg_poly)
        u_compressed = compress_polyvec(u, DU)
        v_compressed = compress_poly(v, DV)
        return (u_compressed, v_compressed)

    def decrypt(self, sk, ct):
        u_compressed, v_compressed = ct
        u = decompress_polyvec(u_compressed, DU)
        v = decompress_poly(v_compressed, DV)
        su = inner_product(sk, u)
        noisy_msg = poly_sub(v, su)
        return decode_message(noisy_msg)


# IND-CCA2-secure KEM via Fujisaki-Okamoto transform
class KyberKEM:

    def __init__(self):
        self.name = 'PQC Unoptimized (Kyber-512, schoolbook mul)'
        self.pke = KyberCPAPKE()

    def keygen(self):
        pk, sk = self.pke.keygen()
        z = os.urandom(32)   # implicit rejection secret
        sk_full = (sk, pk, z)
        return (pk, sk_full)

    def encapsulate(self, pk):
        m = os.urandom(32)
        pk_bytes = b''.join(poly_to_bytes(p) for p in pk[0]) + pk[1]
        pk_hash = hashlib.sha256(pk_bytes).digest()
        g_input = m + pk_hash
        g_output = hashlib.sha512(g_input).digest()
        k_bar = g_output[:32]
        coins = g_output[32:]
        ct = self.pke.encrypt(pk, m, coins)
        ct_bytes = self._serialize_ciphertext(ct)
        ct_hash = hashlib.sha256(ct_bytes).digest()
        shared_secret = hashlib.sha256(k_bar + ct_hash).digest()
        return (ct, shared_secret)

    def decapsulate(self, sk_full, ct):
        sk, pk, z = sk_full
        m_prime = self.pke.decrypt(sk, ct)
        pk_bytes = b''.join(poly_to_bytes(p) for p in pk[0]) + pk[1]
        pk_hash = hashlib.sha256(pk_bytes).digest()
        g_input = m_prime + pk_hash
        g_output = hashlib.sha512(g_input).digest()
        k_bar_prime = g_output[:32]
        coins_prime = g_output[32:]
        ct_prime = self.pke.encrypt(pk, m_prime, coins_prime)
        ct_bytes = self._serialize_ciphertext(ct)
        ct_hash = hashlib.sha256(ct_bytes).digest()
        # if re-encryption matches, the ciphertext is valid
        if ct_prime == ct:
            shared_secret = hashlib.sha256(k_bar_prime + ct_hash).digest()
        else:
            # implicit rejection: use z so attacker can't distinguish failure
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


if __name__ == '__main__':
    print_header('UNOPTIMIZED PQC - Kyber-512 (Schoolbook Multiplication)')

    kem = KyberKEM()
    print(f'\n  {kem.name}')
    print(f'  Ring: Z_{Q}[X]/(X^{N}+1),  k={K}')
    print(f'  Security: NIST Level 1')
    print(f'  Poly mul cost: O({N}^2) = {N*N:,} ops')

    print_header('KEM Cycle')
    with Timer('KeyGen') as t:
        pk, sk = kem.keygen()
    print(f'\n  KeyGen:  {t.ms:.1f} ms')

    with Timer('Encaps') as t:
        ct, ss_enc = kem.encapsulate(pk)
    print(f'  Encaps:  {t.ms:.1f} ms')

    with Timer('Decaps') as t:
        ss_dec = kem.decapsulate(sk, ct)
    print(f'  Decaps:  {t.ms:.1f} ms')

    ok = ss_enc == ss_dec
    print(f'\n  Secrets match: {ok}')
    if ok:
        print(f'  {ss_enc.hex()}')