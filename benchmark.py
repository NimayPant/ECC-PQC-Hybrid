"""
Benchmark runner for the ECC-PQC project. Compares unoptimized vs
optimized implementations and generates comparison charts.
"""
import time
import os
from utils import Timer, print_header

ECC_ITERATIONS = 5
PQC_ITERATIONS = 3
HYBRID_ITERATIONS = 3


def run_ecc_benchmark():
    print_header('ECC BENCHMARK: Unoptimized vs GLV-Optimized')
    from ecc_unoptimized import ECDHKeyExchange as ECCUnopt
    from ecc_optimized import ECDHKeyExchange as ECCOpt
    ecc_unopt = ECCUnopt()
    ecc_opt = ECCOpt()
    results = {'unopt_keygen': [], 'unopt_shared': [], 'opt_keygen': [], 'opt_shared': []}
    print(f'\n  Running {ECC_ITERATIONS} iterations...')
    for i in range(ECC_ITERATIONS):
        print(f'    Iteration {i + 1}/{ECC_ITERATIONS}...', end=' ', flush=True)
        with Timer() as t:
            priv, pub = ecc_unopt.generate_keypair()
        results['unopt_keygen'].append(t.ms)
        with Timer() as t:
            ecc_unopt.compute_shared_secret(priv, pub)
        results['unopt_shared'].append(t.ms)
        with Timer() as t:
            priv, pub = ecc_opt.generate_keypair()
        results['opt_keygen'].append(t.ms)
        with Timer() as t:
            ecc_opt.compute_shared_secret(priv, pub)
        results['opt_shared'].append(t.ms)
        print('done')
    avg = {k: sum(v) / len(v) for k, v in results.items()}
    keygen_speedup = avg['unopt_keygen'] / avg['opt_keygen'] if avg['opt_keygen'] > 0 else 0
    shared_speedup = avg['unopt_shared'] / avg['opt_shared'] if avg['opt_shared'] > 0 else 0
    print(f'\n  {"Operation":<30} {"Unoptimized":>12} {"Optimized":>12} {"Speedup":>10}')
    print(f'  {"-" * 66}')
    print(f'  {"Key Generation":<30} {avg["unopt_keygen"]:>10.3f} ms {avg["opt_keygen"]:>10.3f} ms {keygen_speedup:>8.2f}x')
    print(f'  {"Shared Secret":<30} {avg["unopt_shared"]:>10.3f} ms {avg["opt_shared"]:>10.3f} ms {shared_speedup:>8.2f}x')
    total_unopt = avg['unopt_keygen'] + avg['unopt_shared']
    total_opt = avg['opt_keygen'] + avg['opt_shared']
    total_speedup = total_unopt / total_opt if total_opt > 0 else 0
    print(f'  {"-" * 66}')
    print(f'  {"TOTAL":<30} {total_unopt:>10.3f} ms {total_opt:>10.3f} ms {total_speedup:>8.2f}x')
    return {
        'unopt_keygen': avg['unopt_keygen'], 'unopt_shared': avg['unopt_shared'],
        'opt_keygen': avg['opt_keygen'], 'opt_shared': avg['opt_shared'],
        'keygen_speedup': keygen_speedup, 'shared_speedup': shared_speedup,
    }


def run_pqc_benchmark():
    print_header('PQC BENCHMARK: Schoolbook vs NTT-Accelerated Kyber-512')
    from pqc_unoptimized import KyberKEM as KyberUnopt
    from pqc_optimized import KyberKEM as KyberOpt
    kem_unopt = KyberUnopt()
    kem_opt = KyberOpt()
    results = {
        'unopt_keygen': [], 'unopt_encaps': [], 'unopt_decaps': [],
        'opt_keygen': [], 'opt_encaps': [], 'opt_decaps': [],
    }
    print(f'\n  Running {PQC_ITERATIONS} iterations...')
    for i in range(PQC_ITERATIONS):
        print(f'    Iteration {i + 1}/{PQC_ITERATIONS}...', end=' ', flush=True)
        with Timer() as t:
            pk_u, sk_u = kem_unopt.keygen()
        results['unopt_keygen'].append(t.ms)
        with Timer() as t:
            ct_u, ss_enc_u = kem_unopt.encapsulate(pk_u)
        results['unopt_encaps'].append(t.ms)
        with Timer() as t:
            ss_dec_u = kem_unopt.decapsulate(sk_u, ct_u)
        results['unopt_decaps'].append(t.ms)
        assert ss_enc_u == ss_dec_u, 'Unoptimized Kyber KEM failed!'
        with Timer() as t:
            pk_o, sk_o = kem_opt.keygen()
        results['opt_keygen'].append(t.ms)
        with Timer() as t:
            ct_o, ss_enc_o = kem_opt.encapsulate(pk_o)
        results['opt_encaps'].append(t.ms)
        with Timer() as t:
            ss_dec_o = kem_opt.decapsulate(sk_o, ct_o)
        results['opt_decaps'].append(t.ms)
        assert ss_enc_o == ss_dec_o, 'NTT Kyber KEM failed!'
        print('done')
    avg = {k: sum(v) / len(v) for k, v in results.items()}
    keygen_speedup = avg['unopt_keygen'] / avg['opt_keygen'] if avg['opt_keygen'] > 0 else 0
    encaps_speedup = avg['unopt_encaps'] / avg['opt_encaps'] if avg['opt_encaps'] > 0 else 0
    decaps_speedup = avg['unopt_decaps'] / avg['opt_decaps'] if avg['opt_decaps'] > 0 else 0
    print(f'\n  {"Operation":<30} {"Schoolbook":>12} {"NTT":>12} {"Speedup":>10}')
    print(f'  {"-" * 66}')
    print(f'  {"Key Generation":<30} {avg["unopt_keygen"]:>10.3f} ms {avg["opt_keygen"]:>10.3f} ms {keygen_speedup:>8.2f}x')
    print(f'  {"Encapsulation":<30} {avg["unopt_encaps"]:>10.3f} ms {avg["opt_encaps"]:>10.3f} ms {encaps_speedup:>8.2f}x')
    print(f'  {"Decapsulation":<30} {avg["unopt_decaps"]:>10.3f} ms {avg["opt_decaps"]:>10.3f} ms {decaps_speedup:>8.2f}x')
    total_unopt = avg['unopt_keygen'] + avg['unopt_encaps'] + avg['unopt_decaps']
    total_opt = avg['opt_keygen'] + avg['opt_encaps'] + avg['opt_decaps']
    total_speedup = total_unopt / total_opt if total_opt > 0 else 0
    print(f'  {"-" * 66}')
    print(f'  {"TOTAL":<30} {total_unopt:>10.3f} ms {total_opt:>10.3f} ms {total_speedup:>8.2f}x')
    return {
        'unopt_keygen': avg['unopt_keygen'], 'unopt_encaps': avg['unopt_encaps'],
        'unopt_decaps': avg['unopt_decaps'], 'opt_keygen': avg['opt_keygen'],
        'opt_encaps': avg['opt_encaps'], 'opt_decaps': avg['opt_decaps'],
        'keygen_speedup': keygen_speedup, 'encaps_speedup': encaps_speedup,
        'decaps_speedup': decaps_speedup,
    }


def run_hybrid_benchmark():
    print_header('HYBRID BENCHMARK: Optimized ECC + NTT Kyber')
    from hybrid import HybridKeyExchange
    hybrid = HybridKeyExchange()
    results = {'total': [], 'ecc_total': [], 'pqc_total': []}
    print(f'\n  Running {HYBRID_ITERATIONS} complete hybrid exchanges...')
    for i in range(HYBRID_ITERATIONS):
        print(f'    Exchange {i + 1}/{HYBRID_ITERATIONS}...', end=' ', flush=True)
        r = hybrid.full_exchange()
        results['total'].append(r['total'])
        results['ecc_total'].append(r['total_ecc'])
        results['pqc_total'].append(r['total_pqc'])
        print('done')
    avg = {k: sum(v) / len(v) for k, v in results.items()}
    print(f'\n  {"Component":<30} {"Average":>12} {"Share":>10}')
    print(f'  {"-" * 54}')
    print(f'  {"ECC (GLV-optimized ECDH)":<30} {avg["ecc_total"]:>10.3f} ms {avg["ecc_total"] / avg["total"] * 100:>8.1f}%')
    print(f'  {"PQC (NTT Kyber-512)":<30} {avg["pqc_total"]:>10.3f} ms {avg["pqc_total"] / avg["total"] * 100:>8.1f}%')
    print(f'  {"-" * 54}')
    print(f'  {"TOTAL HYBRID EXCHANGE":<30} {avg["total"]:>10.3f} ms {"100.0":>8s}%')
    return avg


def run_poly_mul_benchmark():
    print_header('POLYNOMIAL MULTIPLICATION BENCHMARK')
    from pqc_unoptimized import poly_mul_schoolbook
    from pqc_optimized import poly_mul_ntt, Q as PQ, N as PN
    test_a = [i % PQ for i in range(PN)]
    test_b = [(i * 7 + 3) % PQ for i in range(PN)]
    iterations = 10
    print(f'\n  Polynomial degree: {PN}')
    print(f'  Modulus q: {PQ}')
    print(f'  Iterations: {iterations}')
    school_times = []
    for _ in range(iterations):
        start = time.perf_counter()
        poly_mul_schoolbook(test_a, test_b)
        school_times.append((time.perf_counter() - start) * 1000)
    ntt_times = []
    for _ in range(iterations):
        start = time.perf_counter()
        poly_mul_ntt(test_a, test_b)
        ntt_times.append((time.perf_counter() - start) * 1000)
    school_avg = sum(school_times) / len(school_times)
    ntt_avg = sum(ntt_times) / len(ntt_times)
    speedup = school_avg / ntt_avg if ntt_avg > 0 else 0
    print(f'\n  {"Method":<25} {"Average":>10} {"Min":>10} {"Max":>10} {"Ops":>12}')
    print(f'  {"-" * 69}')
    print(f'  {"Schoolbook O(n^2)":<25} {school_avg:>8.3f} ms {min(school_times):>8.3f} ms {max(school_times):>8.3f} ms {PN * PN:>10,}')
    print(f'  {"NTT O(n log n)":<25} {ntt_avg:>8.3f} ms {min(ntt_times):>8.3f} ms {max(ntt_times):>8.3f} ms {"~2,048":>10}')
    print(f'  {"-" * 69}')
    print(f'  Speedup: {speedup:.2f}x faster')
    # verify both methods give the same result
    result_school = poly_mul_schoolbook(test_a, test_b)
    result_ntt = poly_mul_ntt(test_a, test_b)
    match = all(result_school[i] == result_ntt[i] for i in range(PN))
    print(f'  Results match: {match}')
    return {'schoolbook_avg': school_avg, 'ntt_avg': ntt_avg, 'speedup': speedup}


def _save_chart(fig, name):
    chart_dir = os.path.dirname(os.path.abspath(__file__))
    path = os.path.join(chart_dir, name)
    plt.tight_layout()
    plt.savefig(path, dpi=150, facecolor=fig.get_facecolor())
    plt.close()
    print(f'  Saved: {path}')


def generate_ecc_chart(ecc_results):
    fig, ax = plt.subplots(figsize=(10, 6))
    fig.patch.set_facecolor('#1e1e2e')
    ax.set_facecolor('#181830')
    operations = ['Key Generation', 'Shared Secret']
    unopt_vals = [ecc_results['unopt_keygen'], ecc_results['unopt_shared']]
    opt_vals = [ecc_results['opt_keygen'], ecc_results['opt_shared']]
    x = np.arange(len(operations))
    width = 0.35
    ax.bar(x - width/2, unopt_vals, width, label='Double-and-Add',
           color='#ff6b6b', alpha=0.9, edgecolor='white', linewidth=0.5)
    ax.bar(x + width/2, opt_vals, width, label='GLV + Shamir',
           color='#4ecdc4', alpha=0.9, edgecolor='white', linewidth=0.5)
    ax.set_xlabel('Operation', color='white', fontsize=12)
    ax.set_ylabel('Time (ms)', color='white', fontsize=12)
    ax.set_title("ECC: Double-and-Add vs GLV + Shamir's Trick",
                 color='white', fontsize=14, fontweight='bold')
    ax.set_xticks(x)
    ax.set_xticklabels(operations, color='white', fontsize=11)
    ax.tick_params(colors='white')
    ax.legend(facecolor='#181830', edgecolor='white', labelcolor='white', fontsize=10)
    ax.grid(axis='y', alpha=0.3, color='white')
    for i, (u, o) in enumerate(zip(unopt_vals, opt_vals)):
        sp = u / o if o > 0 else 0
        ax.annotate(f'{sp:.2f}x', xy=(i + width/2, o), xytext=(0, 10),
                    textcoords='offset points', ha='center', color='#ffd166',
                    fontweight='bold', fontsize=11)
    _save_chart(fig, 'chart_ecc_comparison.png')


def generate_pqc_chart(pqc_results):
    fig, ax = plt.subplots(figsize=(10, 6))
    fig.patch.set_facecolor('#0d1b2a')
    ax.set_facecolor('#1b2838')
    operations = ['KeyGen', 'Encapsulation', 'Decapsulation']
    unopt_vals = [pqc_results['unopt_keygen'], pqc_results['unopt_encaps'], pqc_results['unopt_decaps']]
    opt_vals = [pqc_results['opt_keygen'], pqc_results['opt_encaps'], pqc_results['opt_decaps']]
    x = np.arange(len(operations))
    width = 0.35
    ax.bar(x - width/2, unopt_vals, width, label='Schoolbook O(n²)',
           color='#e07a5f', alpha=0.9, edgecolor='white', linewidth=0.5)
    ax.bar(x + width/2, opt_vals, width, label='NTT O(n log n)',
           color='#3d5a80', alpha=0.9, edgecolor='white', linewidth=0.5)
    ax.set_xlabel('Operation', color='white', fontsize=12)
    ax.set_ylabel('Time (ms)', color='white', fontsize=12)
    ax.set_title('PQC: Schoolbook vs NTT-Accelerated Kyber-512',
                 color='white', fontsize=14, fontweight='bold')
    ax.set_xticks(x)
    ax.set_xticklabels(operations, color='white', fontsize=11)
    ax.tick_params(colors='white')
    ax.legend(facecolor='#1b2838', edgecolor='white', labelcolor='white', fontsize=10)
    ax.grid(axis='y', alpha=0.25, color='#aaaaaa')
    for i, (u, o) in enumerate(zip(unopt_vals, opt_vals)):
        sp = u / o if o > 0 else 0
        ax.annotate(f'{sp:.2f}x', xy=(i + width/2, o), xytext=(0, 10),
                    textcoords='offset points', ha='center', color='#81b29a',
                    fontweight='bold', fontsize=11)
    _save_chart(fig, 'chart_pqc_comparison.png')


def generate_poly_chart(poly_results):
    fig, ax = plt.subplots(figsize=(8, 6))
    fig.patch.set_facecolor('#141414')
    ax.set_facecolor('#1c1c1c')
    methods = ['Schoolbook\nO(n²)', 'NTT\nO(n log n)']
    values = [poly_results['schoolbook_avg'], poly_results['ntt_avg']]
    colors = ['#f4845f', '#2a9d8f']
    bars = ax.bar(methods, values, color=colors, alpha=0.9,
                  edgecolor='white', linewidth=0.5, width=0.5)
    ax.set_ylabel('Time (ms)', color='white', fontsize=12)
    ax.set_title(f'Polynomial Multiplication: {poly_results["speedup"]:.1f}x NTT Speedup',
                 color='white', fontsize=14, fontweight='bold')
    ax.tick_params(colors='white')
    ax.grid(axis='y', alpha=0.2, color='white')
    for bar, val in zip(bars, values):
        ax.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 0.5,
                f'{val:.2f} ms', ha='center', color='white', fontweight='bold', fontsize=11)
    _save_chart(fig, 'chart_poly_mul.png')


def generate_hybrid_chart(hybrid_results):
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 6))
    fig.patch.set_facecolor('#191924')

    # pie chart
    ax1.set_facecolor('#1f1f2e')
    sizes = [hybrid_results['ecc_total'], hybrid_results['pqc_total']]
    labels = ['ECC\n(GLV-ECDH)', 'PQC\n(NTT-Kyber)']
    pie_colors = ['#c77dff', '#0096c7']
    wedges, texts, autotexts = ax1.pie(
        sizes, labels=labels, colors=pie_colors, explode=(0.05, 0.05),
        autopct='%1.1f%%', startangle=90,
        textprops={'color': 'white', 'fontsize': 11},
        wedgeprops={'edgecolor': 'white', 'linewidth': 1})
    for at in autotexts:
        at.set_fontweight('bold')
    ax1.set_title('Hybrid Exchange\nComponent Breakdown',
                  color='white', fontsize=14, fontweight='bold')

    # bar chart
    ax2.set_facecolor('#1f1f2e')
    categories = ['ECC Only\n(GLV)', 'PQC Only\n(NTT)', 'Hybrid\n(ECC+PQC)']
    values = [hybrid_results['ecc_total'], hybrid_results['pqc_total'], hybrid_results['total']]
    bar_colors = ['#c77dff', '#0096c7', '#7209b7']
    bars = ax2.bar(categories, values, color=bar_colors, alpha=0.9,
                   edgecolor='white', linewidth=0.5, width=0.5)
    ax2.set_ylabel('Time (ms)', color='white', fontsize=12)
    ax2.set_title('Hybrid Exchange Timing',
                  color='white', fontsize=14, fontweight='bold')
    ax2.tick_params(colors='white')
    ax2.grid(axis='y', alpha=0.3, color='white')
    for bar, val in zip(bars, values):
        ax2.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 1,
                 f'{val:.1f} ms', ha='center', color='white', fontweight='bold', fontsize=11)
    _save_chart(fig, 'chart_hybrid_breakdown.png')


def generate_speedup_chart(ecc_results, pqc_results, poly_results):
    fig, ax = plt.subplots(figsize=(10, 6))
    fig.patch.set_facecolor('#1b1b2f')
    ax.set_facecolor('#252547')
    categories = ['ECC\nKeyGen', 'ECC\nShared Secret', 'PQC\nKeyGen',
                  'PQC\nEncaps', 'PQC\nDecaps', 'Poly Mul\n(single)']
    speedups = [
        ecc_results['keygen_speedup'], ecc_results['shared_speedup'],
        pqc_results['keygen_speedup'], pqc_results['encaps_speedup'],
        pqc_results['decaps_speedup'], poly_results['speedup'],
    ]
    bar_colors = ['#ff6b6b', '#ff6b6b', '#3d5a80', '#3d5a80', '#3d5a80', '#2a9d8f']
    bars = ax.bar(categories, speedups, color=bar_colors, alpha=0.9,
                  edgecolor='white', linewidth=0.5, width=0.6)
    ax.axhline(y=1, color='white', linestyle='--', alpha=0.5, linewidth=1)
    ax.set_ylabel('Speedup Factor (x)', color='white', fontsize=12)
    ax.set_title('Optimization Speedup Summary',
                 color='white', fontsize=14, fontweight='bold')
    ax.tick_params(colors='white')
    ax.grid(axis='y', alpha=0.3, color='white')
    for bar, val in zip(bars, speedups):
        ax.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 0.05,
                f'{val:.2f}x', ha='center', color='#ffd166', fontweight='bold', fontsize=11)
    from matplotlib.patches import Patch
    legend_elements = [
        Patch(facecolor='#ff6b6b', edgecolor='white', label='ECC (GLV+Shamir)'),
        Patch(facecolor='#3d5a80', edgecolor='white', label='PQC (NTT)'),
        Patch(facecolor='#2a9d8f', edgecolor='white', label='Polynomial Mul'),
    ]
    ax.legend(handles=legend_elements, facecolor='#252547', edgecolor='white',
              labelcolor='white', fontsize=10, loc='upper left')
    _save_chart(fig, 'chart_speedup_summary.png')


def generate_charts(ecc_results, pqc_results, hybrid_results, poly_results):
    print_header('GENERATING CHARTS')
    global plt, np
    try:
        import matplotlib
        matplotlib.use('Agg')
        import matplotlib.pyplot as _plt
        import numpy as _np
        plt = _plt
        np = _np
    except ImportError:
        print('\n  matplotlib not installed. Skipping chart generation.')
        print('  Install with: pip install matplotlib')
        return
    generate_ecc_chart(ecc_results)
    generate_pqc_chart(pqc_results)
    generate_poly_chart(poly_results)
    generate_hybrid_chart(hybrid_results)
    generate_speedup_chart(ecc_results, pqc_results, poly_results)


if __name__ == '__main__':
    print('\n' + '*' * 70)
    print('*' + ' ' * 68 + '*')
    print('*' + '  ECC-PQC CRYPTOGRAPHY OPTIMIZATION BENCHMARK'.center(68) + '*')
    print('*' + ' ' * 68 + '*')
    print('*' * 70)
    start_time = time.time()

    poly_results = run_poly_mul_benchmark()
    ecc_results = run_ecc_benchmark()
    pqc_results = run_pqc_benchmark()
    hybrid_results = run_hybrid_benchmark()
    generate_charts(ecc_results, pqc_results, hybrid_results, poly_results)

    print_header('FINAL SUMMARY')
    total_time = time.time() - start_time
    print(f'\n  ECC (GLV + Shamir)')
    print(f'    KeyGen speedup:   {ecc_results["keygen_speedup"]:.2f}x')
    print(f'    Shared speedup:   {ecc_results["shared_speedup"]:.2f}x')
    print(f'\n  PQC (NTT)')
    print(f'    KeyGen speedup:   {pqc_results["keygen_speedup"]:.2f}x')
    print(f'    Encaps speedup:   {pqc_results["encaps_speedup"]:.2f}x')
    print(f'    Decaps speedup:   {pqc_results["decaps_speedup"]:.2f}x')
    print(f'\n  Poly mul (NTT vs schoolbook): {poly_results["speedup"]:.2f}x')
    ecc_pct = hybrid_results['ecc_total'] / hybrid_results['total'] * 100
    pqc_pct = hybrid_results['pqc_total'] / hybrid_results['total'] * 100
    print(f'\n  Hybrid exchange: {hybrid_results["total"]:.1f} ms')
    print(f'    ECC: {hybrid_results["ecc_total"]:.1f} ms ({ecc_pct:.1f}%)')
    print(f'    PQC: {hybrid_results["pqc_total"]:.1f} ms ({pqc_pct:.1f}%)')
    print(f'\n  Benchmark completed in {total_time:.1f}s')
    print(f'  Charts saved to: {os.path.dirname(os.path.abspath(__file__))}')