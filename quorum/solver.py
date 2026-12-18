# Quorum (Shaastra CTF) -- break Shamir's Secret Sharing whose coefficients are
# never zero, using two custodians' share histories (Meera x=2, Kabir x=5).
# Reference solver from the writeup appendix. The reduction polynomial 0x11B must
# match the one used by the challenge.
def gmul(a, b, poly=0x11B):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a <<= 1
        if a & 0x100:
            a ^= poly
        b >>= 1
    return r


def ginv(a):
    return next(b for b in range(1, 256) if gmul(a, b) == 1)


X1, X2 = 2, 5                         # Meera, Kabir
Q1, Q2 = gmul(X1, X1), gmul(X2, X2)   # 4 and 17
DET_INV = ginv(gmul(X1, Q2) ^ gmul(X2, Q1))


def recover_byte(pairs):
    """pairs = [(y2, y5), ...], one entry per hour"""
    alive = set(range(256))
    for y2, y5 in pairs:
        for s in list(alive):
            u, v = y2 ^ s, y5 ^ s
            a1 = gmul(DET_INV, gmul(u, Q2) ^ gmul(v, Q1))
            a2 = gmul(DET_INV, gmul(X1, v) ^ gmul(X2, u))
            if a1 == 0 or a2 == 0:
                alive.discard(s)
    return alive


def recover_key(meera, kabir):
    """meera[h], kabir[h] = 32-byte share for hour h"""
    key = bytearray()
    for i in range(32):
        alive = recover_byte([(m[i], k[i]) for m, k in zip(meera, kabir)])
        assert len(alive) == 1, f"byte {i}: {len(alive)} candidates left"
        key.append(alive.pop())
    return bytes(key)
