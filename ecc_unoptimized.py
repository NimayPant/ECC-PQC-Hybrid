"""
Baseline ECC implementation on secp256k1 using the textbook
double-and-add scalar multiplication in affine coordinates.
"""
import hashlib
import secrets
from utils import Timer, print_header, print_result, print_hex

# secp256k1 domain parameters (SEC 2, section 2.7.1)
P  = 115792089237316195423570985008687907853269984665640564039457584007908834671663
A  = 0
B  = 7
GX = 55066263022277343669578718895168534326250603453777594175500187360389116729240
GY = 32670510020758816978083085130507043184471273380659243275938904335757337482424
N  = 115792089237316195423570985008687907852837564279074904382605163141518161494337
H  = 1  # cofactor

INFINITY = None


def mod_inverse(a, m=P):
    # p is prime so we can use Fermat's little theorem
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
    lhs = y * y % P
    rhs = (x * x * x + A * x + B) % P
    return lhs == rhs


# binary double-and-add, LSB to MSB
def scalar_multiply(k, point):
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


# ECDH on secp256k1 (unoptimized baseline)
class ECDHKeyExchange:

    def __init__(self):
        self.name = 'ECC Unoptimized (secp256k1, double-and-add)'
        self.curve_name = 'secp256k1'
        self.key_bits = 256

    def generate_keypair(self):
        private_key = secrets.randbelow(N - 1) + 1
        public_key = scalar_multiply(private_key, G)
        return (private_key, public_key)

    def compute_shared_secret(self, private_key, peer_public_key):
        assert is_on_curve(peer_public_key), 'Peer public key not on curve!'
        assert peer_public_key is not INFINITY, 'Peer public key is point at infinity!'
        shared_point = scalar_multiply(private_key, peer_public_key)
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
    print_header('UNOPTIMIZED ECC - secp256k1 Double-and-Add')

    ecdh = ECDHKeyExchange()
    print(f'\n  Algorithm: {ecdh.name}')
    print(f'  Curve: {ecdh.curve_name} ({ecdh.key_bits}-bit)')
    print(f'  Method: binary double-and-add, affine coords')
    print(f'  Generator on curve: {is_on_curve(G)}')

    print_header('ECDH Key Exchange')
    results = ecdh.full_exchange()

    print(f'\n  Alice keygen:  {results["alice_keygen_ms"]:.2f} ms')
    print(f'  Bob keygen:    {results["bob_keygen_ms"]:.2f} ms')
    print(f'  Alice shared:  {results["alice_shared_ms"]:.2f} ms')
    print(f'  Bob shared:    {results["bob_shared_ms"]:.2f} ms')
    total = sum(v for k, v in results.items() if k.endswith('_ms'))
    print(f'  Total: {total:.2f} ms')
    print(f'\n  Secret: {results["shared_secret"].hex()}')
    print('  ECDH exchange successful.')