"""
Optimized ECC on secp256k1 using GLV decomposition with Babai rounding
and Shamir's trick for multi-scalar multiplication.

Splits the 256-bit scalar into two ~128-bit halves via the curve's
efficient endomorphism, then evaluates both in a single pass.
"""
import hashlib
import secrets
import time
from utils import Timer, print_header, print_result, print_hex

# secp256k1 domain parameters
P  = 115792089237316195423570985008687907853269984665640564039457584007908834671663
A  = 0
B  = 7
GX = 55066263022277343669578718895168534326250603453777594175500187360389116729240
GY = 32670510020758816978083085130507043184471273380659243275938904335757337482424
N  = 115792089237316195423570985008687907852837564279074904382605163141518161494337

INFINITY = None

# endomorphism constants: phi(x,y) = (beta*x, y) satisfies phi(P) = lambda*P
BETA   = 55594575648329892869085402983802832744385952214688224221778511981742606582254
LAMBDA = 37718080363155996902926221483475020450927657555482586988616620542887997980018

# precomputed lattice basis for Babai rounding (from the GLV paper)
A1 =  64502973549206556628585045361533709077
B1 = -303414439467246543595250775667605759171
A2 =  367917413016453100223835821029139468248
B2 =  64502973549206556628585045361533709077


def mod_inverse(a, m=P):
    return pow(a, m - 2, m)


def point_add(p1, p2):
    if p1 is INFINITY:
        return p2
    if p2 is INFINITY:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if y1 != y2:
            return INFINITY
        return point_double(p1)
    slope = (y2 - y1) * mod_inverse(x2 - x1) % P
    x3 = (slope * slope - x1 - x2) % P
    y3 = (slope * (x1 - x3) - y1) % P
    return (x3, y3)


def point_double(point):
    if point is INFINITY:
        return INFINITY
    x, y = point
    if y == 0:
        return INFINITY
    slope = (3 * x * x + A) * mod_inverse(2 * y) % P
    x3 = (slope * slope - 2 * x) % P
    y3 = (slope * (x - x3) - y) % P
    return (x3, y3)


def point_negate(point):
    if point is INFINITY:
        return INFINITY
    x, y = point
    return (x, -y % P)


def is_on_curve(point):
    if point is INFINITY:
        return True
    x, y = point
    return (y * y - x * x * x - A * x - B) % P == 0


# apply phi(x,y) = (beta*x mod p, y)
def endomorphism(point):
    if point is INFINITY:
        return INFINITY
    x, y = point
    return (BETA * x % P, y)


# integer rounded division
def _round_div(a, b):
    return (2 * a + b) // (2 * b)


def glv_decompose(k):
    """
    Split k into (k1, k2) with k = k1 + k2*lambda (mod n),
    where both halves are roughly 128 bits.
    """
    c1 = _round_div(B2 * k, N)
    c2 = _round_div(-B1 * k, N)
    k1 = k - c1 * A1 - c2 * A2
    k2 = -(c1 * B1 + c2 * B2)
    assert (k1 + k2 * LAMBDA) % N == k % N, 'GLV decomposition verification failed!'
    return (k1, k2)


# compute k1*P1 + k2*P2 in a single scan using a lookup table
def shamir_trick(k1, P1, k2, P2):
    # handle negative scalars by negating the corresponding point
    if k1 < 0:
        k1 = -k1
        P1 = point_negate(P1)
    if k2 < 0:
        k2 = -k2
        P2 = point_negate(P2)
    P1_plus_P2 = point_add(P1, P2)
    table = [INFINITY, P1, P2, P1_plus_P2]

    max_bits = max(k1.bit_length(), k2.bit_length())
    result = INFINITY
    for i in range(max_bits - 1, -1, -1):
        result = point_double(result)
        b1 = (k1 >> i) & 1
        b2 = (k2 >> i) & 1
        idx = b1 + 2 * b2
        if idx > 0:
            result = point_add(result, table[idx])
    return result


# GLV-accelerated scalar multiplication
def scalar_multiply_glv(k, point):
    if k == 0 or point is INFINITY:
        return INFINITY
    k = k % N
    if k == 0:
        return INFINITY
    k1, k2 = glv_decompose(k)
    phi_point = endomorphism(point)
    return shamir_trick(k1, point, k2, phi_point)


# plain double-and-add, kept around for correctness checks
def scalar_multiply_naive(k, point):
    if k == 0 or point is INFINITY:
        return INFINITY
    k = k % N
    if k == 0:
        return INFINITY
    result = INFINITY
    addend = point
    while k:
        if k & 1:
            result = point_add(result, addend)
        addend = point_double(addend)
        k >>= 1
    return result


G = (GX, GY)
assert is_on_curve(G), 'Generator point is not on secp256k1!'


# ECDH key exchange using GLV-optimized scalar multiplication
class ECDHKeyExchange:

    def __init__(self):
        self.name = 'ECC Optimized (GLV + Babai + Shamir)'
        self.curve_name = 'secp256k1'
        self.key_bits = 256

    def generate_keypair(self):
        private_key = secrets.randbelow(N - 1) + 1
        public_key = scalar_multiply_glv(private_key, G)
        return (private_key, public_key)

    def compute_shared_secret(self, private_key, peer_public_key):
        assert is_on_curve(peer_public_key), 'Peer public key not on curve!'
        assert peer_public_key is not INFINITY, 'Peer public key is point at infinity!'
        shared_point = scalar_multiply_glv(private_key, peer_public_key)
        assert shared_point is not INFINITY, 'Shared point is at infinity!'
        x_bytes = shared_point[0].to_bytes(32, 'big')
        return hashlib.sha256(x_bytes).digest()

    def full_exchange(self):
        results = {}
        with Timer('Alice keygen') as t:
            alice_priv, alice_pub = self.generate_keypair()
        results['alice_keygen_ms'] = t.ms
        with Timer('Bob keygen') as t:
            bob_priv, bob_pub = self.generate_keypair()
        results['bob_keygen_ms'] = t.ms
        with Timer('Alice shared secret') as t:
            alice_secret = self.compute_shared_secret(alice_priv, bob_pub)
        results['alice_shared_ms'] = t.ms
        with Timer('Bob shared secret') as t:
            bob_secret = self.compute_shared_secret(bob_priv, alice_pub)
        results['bob_shared_ms'] = t.ms
        assert alice_secret == bob_secret, "ECDH FAILED: shared secrets don't match!"
        results['shared_secret'] = alice_secret
        results['success'] = True
        return results


if __name__ == '__main__':
    print_header("OPTIMIZED ECC - GLV + Babai Rounding + Shamir's Trick")

    ecdh = ECDHKeyExchange()
    print(f'\n  {ecdh.name}')
    print(f'  Curve: {ecdh.curve_name}')
    print(f'  Approach: GLV endomorphism + Babai lattice rounding + Shamir multi-scalar')

    # verify GLV decomposition
    print_header('GLV Decomposition Check')
    test_k = secrets.randbelow(N - 1) + 1
    k1, k2 = glv_decompose(test_k)
    print(f'\n  Original scalar:  {test_k.bit_length()} bits')
    print(f'  k1 = {abs(k1).bit_length()}-bit ({"+" if k1 >= 0 else "-"})')
    print(f'  k2 = {abs(k2).bit_length()}-bit ({"+" if k2 >= 0 else "-"})')
    reduced = max(abs(k1).bit_length(), abs(k2).bit_length())
    print(f'  Reduction: {test_k.bit_length()} -> {reduced} bits')
    check = (k1 + k2 * LAMBDA) % N == test_k % N
    print(f'  k1 + k2*lambda == k (mod n): {check}')

    # make sure phi(G) actually equals lambda*G
    print_header('Endomorphism Check')
    phi_G = endomorphism(G)
    lambda_G = scalar_multiply_naive(LAMBDA, G)
    print(f'\n  phi(G) on curve:    {is_on_curve(phi_G)}')
    print(f'  lambda*G on curve:  {is_on_curve(lambda_G)}')
    print(f'  phi(G) == lambda*G: {phi_G == lambda_G}')

    # spot-check GLV against naive
    print_header('Correctness: GLV vs Naive')
    for i in range(3):
        k = secrets.randbelow(N - 1) + 1
        r_naive = scalar_multiply_naive(k, G)
        r_glv = scalar_multiply_glv(k, G)
        status = 'MATCH' if r_naive == r_glv else 'MISMATCH'
        print(f'  Test {i + 1}: {status}')
        assert r_naive == r_glv

    # full ECDH exchange
    print_header('ECDH Key Exchange (GLV)')
    results = ecdh.full_exchange()
    print(f'\n  Alice keygen:         {results["alice_keygen_ms"]:.3f} ms')
    print(f'  Bob keygen:           {results["bob_keygen_ms"]:.3f} ms')
    print(f'  Alice shared secret:  {results["alice_shared_ms"]:.3f} ms')
    print(f'  Bob shared secret:    {results["bob_shared_ms"]:.3f} ms')
    print(f'\n  Shared secret: {results["shared_secret"].hex()}')

    # quick timing comparison
    print_header('Quick Speedup Check')
    k = secrets.randbelow(N - 1) + 1
    start = time.perf_counter()
    scalar_multiply_naive(k, G)
    naive_ms = (time.perf_counter() - start) * 1000

    start = time.perf_counter()
    scalar_multiply_glv(k, G)
    glv_ms = (time.perf_counter() - start) * 1000

    print(f'\n  Naive: {naive_ms:.3f} ms')
    print(f'  GLV:   {glv_ms:.3f} ms')
    if glv_ms > 0:
        print(f'  Speedup: {naive_ms / glv_ms:.1f}x')