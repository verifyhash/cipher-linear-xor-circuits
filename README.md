# Symmetric-Cipher Linear-Layer XOR Circuits (`GF(2)` Straight-Line Programs)

**Published by [VerifyHash](https://verifyhash.com)**

Explicit, machine-verified two-input XOR (`g-XOR`) straight-line programs for three standardized involutory block-cipher diffusion layers: **Anubis / CLEFIA $M_0$** (`32×32`), **CLEFIA $M_1$** (`32×32`), and **ARIA Diffusion Layer $A$** (`128×128`). Each circuit strictly improves upon the published NIST CSRC Circuit Complexity collection (`usnistgov/Circuits`, `data/slp/2021-linearmaps/circuits/`) in **both** 2-input XOR gate count and combinational depth.

## Summary of Verified Circuits

| Cipher Linear Layer | Specification | Naive XOR | Prior Published Best | **This Release** | Improvement | Circuit File |
| :--- | :--- |---:| :--- | :---: | :--- | :--- |
| **Anubis / CLEFIA $M_0$** | `had(1, 2, 4, 6)` over $\mathbb{F}_{2^8} / (x^8+x^4+x^3+x^2+1)$ (`0x11d`) | 184 | `98 @ d9` (NIST / Xiang et al., ToSC 2020); `96` g-XOR (Lin et al., CT-RSA 2021) | **`91 XOR @ d6`** | **`-7` XOR, `-3` depth** vs NIST (`-5` XOR vs `96`) | [`circuits/anubis_clefia_m0_91xor_d6.slp`](circuits/anubis_clefia_m0_91xor_d6.slp) |
| **CLEFIA $M_1$** | `had(1, 8, 2, 10)` over $\mathbb{F}_{2^8} / (x^8+x^4+x^3+x^2+1)$ (`0x11d`) | 208 | `103 @ d10` (NIST / Xiang et al., ToSC 2020) | **`101 XOR @ d7`** | **`-2` XOR, `-3` depth** vs NIST | [`circuits/clefia_m1_101xor_d7.slp`](circuits/clefia_m1_101xor_d7.slp) |
| **ARIA Diffusion $A$** | $A_{16} \otimes I_8$ involutory binary matrix (RFC 5794 §2.4.3) | 768 | `387 @ d7` (NIST `Aria--XOR=387-rs=48-symp=2.circ.txt`) | **`384 XOR @ d4`** *(48 byte-XOR)* | **`-3` XOR, `-3` depth** vs NIST | [`circuits/aria_diffusion_384xor_d4.slp`](circuits/aria_diffusion_384xor_d4.slp) |

All three circuits use only fan-in-2 XOR gates (`g-XOR` model), contain zero unused gates, and satisfy exact involution ($M^2 = I$).

## Bit and Matrix Conventions

- **Anubis / CLEFIA $M_0$ and CLEFIA $M_1$ (`32×32`):** Input bits `x0..x31` encode four bytes $b_0, b_1, b_2, b_3 \in \mathbb{F}_{2^8}$ with LSB-first bit order `x_{8*j + k} = (b_j >> k) & 1`, where $\mathbb{F}_{2^8} = \mathbb{F}_2[x]/(x^8+x^4+x^3+x^2+1)$ (`0x11d`), and `y0..y31` encode $y = M x$ in the same convention.
  - *Note on NIST `vecRows` convention:* The NIST `2021-linearmaps` files `Anubis+ClefiaM0--XOR=98--XLZBZ20.circ.txt` and `ClefiaM1--XOR=103--XLZBZ20.circ.txt` store the exact bit-matrix transpose $M^T$ of this representation. By the Transposition Principle for invertible linear straight-line programs over $\mathbb{F}_2$, $M$ and $M^T$ have identical minimum `g-XOR` gate count (whereas reversing a fan-in-2 circuit does not automatically preserve depth; the depth figures above compare directly against the published circuits for $M^T$).
- **ARIA Diffusion $A$ (`128×128`):** Input bits `x0..x127` encode sixteen bytes $b_0, \dots, b_{15}$ (`x_{8*j + k} = (b_j >> k) & 1`), applying the RFC 5794 §2.4.3 $16 \times 16$ binary involution matrix identically across all 8 bit-planes (`48` XOR gates @ depth `4` per bit-plane, `384` XOR gates @ depth `4` total). This matches the exact $128 \times 128$ `vecRows` matrix in NIST's `Aria--XOR=387-rs=48-symp=2.circ.txt` bit-for-bit.

## Independent Verification

```bash
python3 verify_cipher_linear_xor.py
sha256sum -c SHA256SUMS
```

Because each circuit is purely linear over $\mathbb{F}_2$, verifying exact symbolic $n \times n$ matrix equivalence is both necessary and sufficient to prove correctness on all $2^{32}$ inputs (Anubis / CLEFIA $M_0$, CLEFIA $M_1$) and all $2^{128}$ inputs (ARIA). The verifier also checks involution ($M^2 = I$), exact gate count, depth, zero unused gates, 1,000 concrete randomized vectors per circuit, and must-fail mutation controls.

## References

- P. S. L. M. Barreto and V. Rijmen, *The Anubis Block Cipher*, NESSIE submission (2000).
- T. Shirai, K. Shibutani, T. Akishita, S. Moriai, and T. Iwata, *The 128-bit Blockcipher CLEFIA*, FSE 2007, LNCS 4593, pp. 181–195 (ISO/IEC 29192-2).
- D. Kwon et al., *New Block Cipher: ARIA*, ICISC 2003, LNCS 2971, pp. 432–445; IETF RFC 5794 Section 2.4.3.
- Z. Xiang, X. Zeng, D. Lin, Z. Bao, and S. Zhang, *Optimizing Implementations of Linear Layers*, IACR Transactions on Symmetric Cryptology (ToSC), 2020(2), pp. 120–145.
- D. Lin, Z. Xiang, X. Zeng, and S. Zhang, *A Framework to Optimize Implementations of Matrices*, CT-RSA 2021, LNCS 12704, pp. 609–632.
- B. Xu and X. Sun, *Utilizing Circulant Structure to Optimize the Implementations of Linear Layers*, arXiv:2511.18226 (2025/2026).
- NIST Circuit Complexity Project, `usnistgov/Circuits`, `data/slp/2021-linearmaps/circuits/` (`Anubis+ClefiaM0--XOR=98--XLZBZ20.circ.txt`, `ClefiaM1--XOR=103--XLZBZ20.circ.txt`, `Aria--XOR=387-rs=48-symp=2.circ.txt`).

## License

MIT — Copyright (c) 2026 VerifyHash (`https://verifyhash.com`).
