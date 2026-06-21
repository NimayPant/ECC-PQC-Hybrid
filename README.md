# ECC-PQC Hybrid Cryptography Optimization Research

## Abstract

This research project investigates the optimization of Elliptic Curve Cryptography (ECC) and Post-Quantum Cryptography (PQC), culminating in the development and performance analysis of an optimized hybrid key exchange scheme. The study implements a comparative analysis to demonstrate the empirical impact of algorithmic enhancements on computational efficiency.

## 1. Introduction

The objective of this repository is to contrast baseline cryptographic implementations against their mathematically optimized counterparts. Five distinct implementations are provided:

| # | File | Algorithm | Optimization | Key Technique |
|---|------|-----------|-------------|---------------|
| 1 | `ecc_unoptimized.py` | ECDH (secp256k1) | None (Baseline) | Double-and-add, affine coordinates |
| 2 | `ecc_optimized.py` | ECDH (secp256k1) | GLV + MATRIX | GLV decomposition, Babai rounding, Shamir's trick |
| 3 | `pqc_unoptimized.py` | Kyber-512 KEM | None (Baseline) | Schoolbook polynomial multiplication O(n^2) |
| 4 | `pqc_optimized.py` | Kyber-512 KEM | NTT Acceleration | Number Theoretic Transform O(n log n) |
| 5 | `hybrid.py` | ECC + PQC Hybrid | Both | GLV-ECDH + NTT-Kyber combined |

## 2. Methodology: Algorithmic Optimizations

### 2.1. Elliptic Curve Cryptography (ECC)
**Baseline Limitation:** Standard scalar multiplication `k * P` on the secp256k1 curve necessitates approximately 256 point doublings and 128 point additions when utilizing the standard double-and-add methodology.

**Proposed Optimization:**
1. **GLV Decomposition:** The secp256k1 curve admits an efficiently computable endomorphism `phi(x,y) = (beta * x, y)` over the base field, where `phi(P) = lambda * P`. The 256-bit scalar `k` is decomposed into two approximately 128-bit scalars, such that `k * P = k_1 * P + k_2 * phi(P)`.
2. **Babai Rounding:** Identifying the optimal short scalars `(k_1, k_2)` is modeled as a Closest Vector Problem (CVP) in a lattice. Babai's nearest plane algorithm resolves this in O(1) time using precomputed lattice basis vectors.
3. **Shamir's Trick:** The evaluation of `k_1 * P + k_2 * Q` is executed in a single pass using a precomputed table `{O, P, Q, P+Q}`, which processes one bit of each scalar simultaneously.

**Theoretical Result:** Reduces the iteration count from ~256 to ~128, yielding a theoretical 1.5x to 2x improvement in execution time.

### 2.2. Post-Quantum Cryptography (PQC)
**Baseline Limitation:** The Kyber-512 parameter set dictates polynomial multiplication within the ring `Z_3329[X]/(X^256+1)`. The standard schoolbook method operates in O(n^2) time complexity, requiring 65,536 multiplication-and-addition operations per full polynomial multiplication.

**Proposed Optimization:** Number Theoretic Transform (NTT), the finite-field analog of the Fast Fourier Transform (FFT).
*   **Forward NTT:** 7 butterfly layers utilizing the Cooley-Tukey algorithm.
*   **Pointwise Multiplication:** O(n) basemul operations in the NTT domain.
*   **Inverse NTT:** 7 butterfly layers utilizing the Gentleman-Sande algorithm.
*   **Root of Unity:** `zeta = 17` (a primitive 256-th root of unity modulo 3329).

**Theoretical Result:** Reduces the time complexity to O(n log n), requiring approximately 2,048 operations, yielding a theoretical 5x to 10x improvement.

### 2.3. Hybrid Key Exchange Architecture
The hybrid construction concatenates the derived shared secrets from both the classical and post-quantum mechanisms, mitigating risks against both classical (via ECDLP) and quantum (via MLWE) adversaries. The final key derivation is defined as:

    final_key = SHA-256(ss_ecc || ss_pqc)

## 3. Experimental Setup

### 3.1. Prerequisites
*   Python 3.10 or higher
*   `matplotlib` (only needed for chart generation)

Installation:

    pip install matplotlib

### 3.2. Execution
To execute individual implementations:

    python ecc_unoptimized.py
    python ecc_optimized.py
    python pqc_unoptimized.py
    python pqc_optimized.py
    python hybrid.py

To execute the comprehensive benchmark suite:

    python benchmark.py

## 4. Cryptographic Domain Parameters

### 4.1. secp256k1 (ECC)
*   Field Prime: `p = 2^256 - 2^32 - 977`
*   Curve Equation: `y^2 = x^3 + 7`
*   Base Point Order: `n ~= 2^256`
*   Endomorphism Constants: `beta = 0x7AE96...`, `lambda = 0x5363A...`

### 4.2. Kyber-512 (PQC)
*   Polynomial Ring: `Z_3329[X]/(X^256+1)`
*   Module Rank: `k = 2`
*   Noise Parameters: `eta_1 = 3`, `eta_2 = 2`
*   Compression Parameters: `d_u = 10`, `d_v = 4`
*   NTT Root of Unity: `zeta = 17`

## 5. Artifacts and Results

The benchmark suite (`benchmark.py`) systematically evaluates the optimizations and generates the following artifacts:
*   Standard output with tabular execution times.
*   `chart_ecc_comparison.png`: Visualizes ECC optimization metrics.
*   `chart_pqc_comparison.png`: Visualizes PQC performance improvements.
*   `chart_poly_mul.png`: Highlights polynomial multiplication acceleration.
*   `chart_hybrid_breakdown.png`: Analyzes proportional runtime of hybrid components.
*   `chart_speedup_summary.png`: Summarizes overall architectural speedups.

## 6. Project Structure

    |-- utils.py               # Timer and console output helpers
    |-- ecc_unoptimized.py     # Baseline ECC: double-and-add, affine coordinates
    |-- ecc_optimized.py       # GLV + Babai rounding + Shamir's trick
    |-- pqc_unoptimized.py     # Baseline Kyber-512: schoolbook multiplication
    |-- pqc_optimized.py       # NTT-accelerated Kyber-512
    |-- hybrid.py              # Combined optimized ECC + NTT Kyber
    |-- benchmark.py           # Benchmark runner + chart generation
    \-- README.md              # Documentation

## 7. References

1. Gallant, R. P., Lambert, R. J., & Vanstone, S. A. (2001). "Faster Point Multiplication on Elliptic Curves with Efficient Endomorphisms." CRYPTO 2001.
2. Babai, L. (1986). "On Lovász' Lattice Reduction and the Nearest Lattice Point Problem." Combinatorica.
3. National Institute of Standards and Technology. (2024). "Module-Lattice-Based Key-Encapsulation Mechanism Standard" (FIPS 203).
4. Cooley, J. W., & Tukey, J. W. (1965). "An Algorithm for the Machine Calculation of Complex Fourier Series." Mathematics of Computation.
