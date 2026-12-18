# Laggy Tetris -- recover the xorshift128+ state from four leaked high scores.
# Per the writeup this is a minimal reconstruction of the recovery step, not the
# full original solve (which also ported the Rust engine to C and ran a beam search).
# Check the shift constants (23, 17, 26) and where the output is sampled against
# the challenge engine source before running against the service.
from z3 import BitVec, LShR, Or, Solver, sat

M = (1 << 64) - 1


def step(s0, s1, shr):
    """One xorshift128+ step. Works on ints and on z3 bit-vectors."""
    out = (s0 + s1) & M
    x = s0 ^ ((s0 << 23) & M)
    return s1, x ^ s1 ^ shr(x, 17) ^ shr(s1, 26), out


def recover(scores):
    a, b = BitVec("s0", 64), BitVec("s1", 64)
    s0, s1, solver = a, b, Solver()
    for score in scores:
        s0, s1, out = step(s0, s1, LShR)
        solver.add(LShR(out, 12) == score)
    roots = []
    while solver.check() == sat:
        m = solver.model()
        r = (m.eval(a, True).as_long(), m.eval(b, True).as_long())
        roots.append(r)
        solver.add(Or(a != r[0], b != r[1]))
    return roots
