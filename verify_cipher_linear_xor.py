#!/usr/bin/env python3
"""
Independent zero-dependency verifier for VerifyHash symmetric-cipher linear-layer
2-input XOR straight-line programs (SLPs):
  - Anubis / CLEFIA M0 (32x32 involutory Hadamard MDS over GF(2^8) mod 0x11d)
  - CLEFIA M1          (32x32 involutory Hadamard MDS over GF(2^8) mod 0x11d)
  - ARIA Diffusion A   (128x128 involutory diffusion layer, RFC 5794 Section 2.4.3)

Performs:
  1. Strict SLP syntax, single-assignment, DAG topological, and 0-unused-gate checks.
  2. Exact GF(2) symbolic matrix equivalence (proves correctness across all 2^n inputs).
  3. Reference matrix involution verification (M^2 == I_n over GF(2)).
  4. Concrete randomized vector spot checks (1,000 vectors per circuit).
  5. Must-fail mutation control (mutating one gate input must be rejected).
"""
import pathlib
import random
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent


def gf256_mul(a: int, b: int, poly: int) -> int:
    r = 0
    for _ in range(8):
        if b & 1:
            r ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= poly & 0xFF
        b >>= 1
    return r


def build_gf256_mds_matrix(mat_bytes: list[list[int]], poly: int) -> list[int]:
    """Build exact (8k x 8k) GF(2) row bitmasks for y = M * x (LSB-first per byte)."""
    k = len(mat_bytes)
    n = 8 * k
    rows = [0] * n
    for col_byte in range(k):
        for col_bit in range(8):
            in_bit = col_byte * 8 + col_bit
            x = 1 << col_bit
            for row_byte in range(k):
                prod = gf256_mul(mat_bytes[row_byte][col_byte], x, poly)
                for rb in range(8):
                    if (prod >> rb) & 1:
                        out_bit = row_byte * 8 + rb
                        rows[out_bit] |= 1 << in_bit
    return rows


def build_aria_matrix() -> list[int]:
    """Build exact 128x128 GF(2) row bitmasks for ARIA diffusion A (RFC 5794 Section 2.4.3)."""
    byte_rows = [
        (3, 4, 6, 8, 9, 13, 14),
        (2, 5, 7, 8, 9, 12, 15),
        (1, 4, 6, 10, 11, 12, 15),
        (0, 5, 7, 10, 11, 13, 14),
        (0, 2, 5, 8, 11, 14, 15),
        (1, 3, 4, 9, 10, 14, 15),
        (0, 2, 7, 9, 10, 12, 13),
        (1, 3, 6, 8, 11, 12, 13),
        (0, 1, 4, 7, 10, 13, 15),
        (0, 1, 5, 6, 11, 12, 14),
        (2, 3, 5, 6, 8, 13, 15),
        (2, 3, 4, 7, 9, 12, 14),
        (1, 2, 6, 7, 9, 11, 12),
        (0, 3, 6, 7, 8, 10, 13),
        (0, 3, 4, 5, 9, 11, 14),
        (1, 2, 4, 5, 8, 10, 15),
    ]
    rows = [0] * 128
    for out_byte, in_bytes in enumerate(byte_rows):
        for bit in range(8):
            mask = 0
            for in_byte in in_bytes:
                mask |= 1 << (in_byte * 8 + bit)
            rows[out_byte * 8 + bit] = mask
    return rows


def check_involution(rows: list[int]) -> bool:
    """Verify M^2 == I over GF(2)."""
    n = len(rows)
    for i in range(n):
        acc = 0
        r = rows[i]
        for j in range(n):
            if (r >> j) & 1:
                acc ^= rows[j]
        if acc != (1 << i):
            return False
    return True


def parse_slp(path: pathlib.Path, n: int):
    gates = []
    defined = {f"x{i}" for i in range(n)}
    outputs = {}
    for lineno, raw in enumerate(path.read_text().splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m_gate = re.match(r"^([A-Za-z0-9_]+)\s*=\s*([A-Za-z0-9_]+)\s*\^\s*([A-Za-z0-9_]+)$", line)
        if m_gate:
            out, a, b = m_gate.groups()
            if out in defined:
                raise ValueError(f"{path.name}:{lineno}: wire '{out}' redefined")
            if a not in defined or b not in defined:
                raise ValueError(f"{path.name}:{lineno}: undefined input wire in '{line}'")
            defined.add(out)
            gates.append((out, a, b))
            if out.startswith("y"):
                outputs[out] = out
            continue
        m_alias = re.match(r"^(y\d+)\s*=\s*([A-Za-z0-9_]+)$", line)
        if m_alias:
            out, src = m_alias.groups()
            if src not in defined:
                raise ValueError(f"{path.name}:{lineno}: undefined source wire '{src}'")
            if out in outputs:
                raise ValueError(f"{path.name}:{lineno}: output '{out}' redefined")
            outputs[out] = src
            continue
        raise ValueError(f"{path.name}:{lineno}: unrecognized line '{line}'")
    if len(outputs) != n:
        raise ValueError(f"{path.name}: expected {n} outputs, got {len(outputs)}")
    return gates, outputs


def eval_symbolic(gates: list[tuple[str, str, str]], outputs: dict[str, str], n: int):
    vals = {f"x{i}": 1 << i for i in range(n)}
    depths = {f"x{i}": 0 for i in range(n)}
    gate_map = {}
    for out, a, b in gates:
        vals[out] = vals[a] ^ vals[b]
        depths[out] = max(depths[a], depths[b]) + 1
        gate_map[out] = (a, b)

    used = set()
    stack = [outputs[f"y{i}"] for i in range(n)]
    while stack:
        w = stack.pop()
        if w in used or w not in gate_map:
            continue
        used.add(w)
        a, b = gate_map[w]
        stack.append(a)
        stack.append(b)
    unused = len(gates) - len(used)
    out_rows = [vals[outputs[f"y{i}"]] for i in range(n)]
    max_depth = max(depths[outputs[f"y{i}"]] for i in range(n))
    return out_rows, max_depth, unused


def mat_vec_mul(rows: list[int], x: int) -> int:
    y = 0
    for i, r in enumerate(rows):
        if (r & x).bit_count() & 1:
            y |= 1 << i
    return y


def eval_concrete(gates: list[tuple[str, str, str]], outputs: dict[str, str], n: int, x: int) -> int:
    vals = {f"x{i}": (x >> i) & 1 for i in range(n)}
    for out, a, b in gates:
        vals[out] = vals[a] ^ vals[b]
    y = 0
    for i in range(n):
        if vals[outputs[f"y{i}"]]:
            y |= 1 << i
    return y


def verify_one(name: str, rel_path: str, n: int, ref_rows: list[int], exp_gates: int, exp_depth: int):
    assert check_involution(ref_rows), f"{name}: reference matrix is not involutory!"
    path = ROOT / rel_path
    gates, outputs = parse_slp(path, n)
    out_rows, depth, unused = eval_symbolic(gates, outputs, n)

    assert len(gates) == exp_gates, f"{name}: expected {exp_gates} XOR gates, got {len(gates)}"
    assert depth == exp_depth, f"{name}: expected depth {exp_depth}, got {depth}"
    assert unused == 0, f"{name}: found {unused} unused gates"
    assert out_rows == ref_rows, f"{name}: symbolic GF(2) matrix mismatch!"

    rng = random.Random(20261211 + n)
    for _ in range(1000):
        x = rng.getrandbits(n)
        assert eval_concrete(gates, outputs, n, x) == mat_vec_mul(ref_rows, x), f"{name}: concrete mismatch"

    # Must-fail mutation control: swap one gate's second input to a different input bit
    mutated = list(gates)
    o0, a0, b0 = mutated[0]
    alt = "x0" if (a0 != "x0" and b0 != "x0") else ("x1" if (a0 != "x1" and b0 != "x1") else "x2")
    mutated[0] = (o0, a0, alt)
    mut_rows, _, _ = eval_symbolic(mutated, outputs, n)
    assert mut_rows != ref_rows, f"{name}: mutation control failed to detect altered gate!"

    print(
        f"[PASS] {rel_path} | {name} | {len(gates)} XOR gates | depth={depth} | "
        f"unused=0 | exact GF(2) {n}x{n} + 1000/1000 concrete + involution + control OK"
    )


def main():
    anubis_m0 = build_gf256_mds_matrix(
        [[1, 2, 4, 6], [2, 1, 6, 4], [4, 6, 1, 2], [6, 4, 2, 1]], 0x11D
    )
    clefia_m1 = build_gf256_mds_matrix(
        [[1, 8, 2, 10], [8, 1, 10, 2], [2, 10, 1, 8], [10, 2, 8, 1]], 0x11D
    )
    aria_a = build_aria_matrix()

    verify_one("Anubis / CLEFIA M0", "circuits/anubis_clefia_m0_91xor_d6.slp", 32, anubis_m0, 91, 6)
    verify_one("CLEFIA M1", "circuits/clefia_m1_101xor_d7.slp", 32, clefia_m1, 101, 7)
    verify_one("ARIA Diffusion A", "circuits/aria_diffusion_384xor_d4.slp", 128, aria_a, 384, 4)
    print("[ALL PASS] 3/3 symmetric-cipher linear-layer XOR circuits verified exactly.")


if __name__ == "__main__":
    main()
