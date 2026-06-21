"""
Hybrid key exchange combining optimized ECC (GLV) and optimized PQC
(NTT-Kyber). The final shared secret is derived as:

    key = SHA-256(ss_ecc || ss_pqc)

This gives security against both classical (ECDLP) and quantum (MLWE)
adversaries — if either primitive holds, the combined key stays safe.
"""
import hashlib
import time
from utils import Timer, print_header, print_hex
from ecc_optimized import ECDHKeyExchange as ECCKeyExchange
from ecc_optimized import scalar_multiply_glv, G, N as ECC_N, is_on_curve
from pqc_optimized import KyberKEM


class HybridKeyExchange:

    def __init__(self):
        self.name = 'Hybrid (GLV-ECC + NTT-Kyber)'
        self.ecc = ECCKeyExchange()
        self.pqc = KyberKEM()

    def generate_keypairs(self):
        ecc_private, ecc_public = self.ecc.generate_keypair()
        pqc_pk, pqc_sk = self.pqc.keygen()
        return ((ecc_private, ecc_public), (pqc_pk, pqc_sk))

    def initiator_exchange(self, initiator_ecc_keys, responder_ecc_pub, pqc_pk):
        ecc_private, _ = initiator_ecc_keys
        ss_ecc = self.ecc.compute_shared_secret(ecc_private, responder_ecc_pub)
        pqc_ct, ss_pqc = self.pqc.encapsulate(pqc_pk)
        # concatenate and hash both secrets
        hybrid_secret = hashlib.sha256(ss_ecc + ss_pqc).digest()
        return (pqc_ct, hybrid_secret)

    def responder_exchange(self, responder_ecc_keys, initiator_ecc_pub, pqc_sk, pqc_ct):
        ecc_private, _ = responder_ecc_keys
        ss_ecc = self.ecc.compute_shared_secret(ecc_private, initiator_ecc_pub)
        ss_pqc = self.pqc.decapsulate(pqc_sk, pqc_ct)
        hybrid_secret = hashlib.sha256(ss_ecc + ss_pqc).digest()
        return hybrid_secret

    def full_exchange(self):
        results = {}
        timings = {}
        with Timer() as t:
            alice_ecc_priv, alice_ecc_pub = self.ecc.generate_keypair()
        timings['alice_ecc_keygen'] = t.ms
        with Timer() as t:
            bob_ecc_priv, bob_ecc_pub = self.ecc.generate_keypair()
        timings['bob_ecc_keygen'] = t.ms
        with Timer() as t:
            bob_pqc_pk, bob_pqc_sk = self.pqc.keygen()
        timings['bob_pqc_keygen'] = t.ms
        with Timer() as t:
            alice_ss_ecc = self.ecc.compute_shared_secret(alice_ecc_priv, bob_ecc_pub)
        timings['alice_ecdh'] = t.ms
        with Timer() as t:
            pqc_ct, alice_ss_pqc = self.pqc.encapsulate(bob_pqc_pk)
        timings['alice_pqc_encaps'] = t.ms
        with Timer() as t:
            alice_hybrid_secret = hashlib.sha256(alice_ss_ecc + alice_ss_pqc).digest()
        timings['alice_combine'] = t.ms
        with Timer() as t:
            bob_ss_ecc = self.ecc.compute_shared_secret(bob_ecc_priv, alice_ecc_pub)
        timings['bob_ecdh'] = t.ms
        with Timer() as t:
            bob_ss_pqc = self.pqc.decapsulate(bob_pqc_sk, pqc_ct)
        timings['bob_pqc_decaps'] = t.ms
        with Timer() as t:
            bob_hybrid_secret = hashlib.sha256(bob_ss_ecc + bob_ss_pqc).digest()
        timings['bob_combine'] = t.ms
        assert alice_hybrid_secret == bob_hybrid_secret, \
            "HYBRID EXCHANGE FAILED: shared secrets don't match!"
        results['timings'] = timings
        results['shared_secret'] = alice_hybrid_secret
        results['success'] = True
        results['alice_total'] = (timings['alice_ecc_keygen'] + timings['alice_ecdh']
                                  + timings['alice_pqc_encaps'] + timings['alice_combine'])
        results['bob_total'] = (timings['bob_ecc_keygen'] + timings['bob_pqc_keygen']
                                + timings['bob_ecdh'] + timings['bob_pqc_decaps']
                                + timings['bob_combine'])
        results['total'] = sum(timings.values())
        results['total_ecc'] = (timings['alice_ecc_keygen'] + timings['bob_ecc_keygen']
                                + timings['alice_ecdh'] + timings['bob_ecdh'])
        results['total_pqc'] = (timings['bob_pqc_keygen'] + timings['alice_pqc_encaps']
                                + timings['bob_pqc_decaps'])
        return results


if __name__ == '__main__':
    print_header('HYBRID KEY EXCHANGE - GLV-ECC + NTT-Kyber')

    hybrid = HybridKeyExchange()
    print(f'\n  {hybrid.name}')
    print(f'  ECC component: {hybrid.ecc.name}')
    print(f'  PQC component: {hybrid.pqc.name}')
    print(f'  Combiner: SHA-256(ss_ecc || ss_pqc)')

    print_header('Full Exchange')
    results = hybrid.full_exchange()
    t = results['timings']

    print('\n  ALICE (initiator)')
    print(f'    ecc keygen:    {t["alice_ecc_keygen"]:.3f} ms')
    print(f'    ecdh:          {t["alice_ecdh"]:.3f} ms')
    print(f'    kyber encaps:  {t["alice_pqc_encaps"]:.3f} ms')
    print(f'    combine:       {t["alice_combine"]:.3f} ms')

    print('\n  BOB (responder)')
    print(f'    ecc keygen:    {t["bob_ecc_keygen"]:.3f} ms')
    print(f'    kyber keygen:  {t["bob_pqc_keygen"]:.3f} ms')
    print(f'    ecdh:          {t["bob_ecdh"]:.3f} ms')
    print(f'    kyber decaps:  {t["bob_pqc_decaps"]:.3f} ms')
    print(f'    combine:       {t["bob_combine"]:.3f} ms')

    ecc_pct = results['total_ecc'] / results['total'] * 100
    pqc_pct = results['total_pqc'] / results['total'] * 100
    print(f'\n  Total: {results["total"]:.3f} ms')
    print(f'    ECC: {results["total_ecc"]:.3f} ms ({ecc_pct:.0f}%)')
    print(f'    PQC: {results["total_pqc"]:.3f} ms ({pqc_pct:.0f}%)')
    print(f'\n  Secret: {results["shared_secret"].hex()[:40]}...')
    print('  OK')