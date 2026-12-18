# Torsion (Shaastra CTF) -- invert a self-modifying Befunge-93 flag checker.
# The keystream comes only from the program source (not the input), so all 128
# rounds can be undone in reverse. Run beside torsion.bf.
L = open('torsion.bf').read().split('\n')
g = lambda x, y: ord(L[y][x]) if x < len(L[y]) else 32

# Target bytes from rows 2 and 3
B = [(g(i + 1, 2) - 65) * 16 + g(i + 1, 3) - 65 for i in range(32)]

# Precompute the keystream
s, S = 137, []
for n in range(128):
    r = s % 3
    s = (s * 7 + g((s + n % 32 * 3 + n // 32) % 79, r + r // 2 + 6)) % 251
    S.append(s)

# Undo the rounds in reverse
for n in range(127, -1, -1):
    i = n % 32
    l, r = B[i - 1], B[(i + 1) % 32]
    m, o = (1 + l % 9, -1 if l % 2 else 1) if n else (3, 1)
    B[i] = (B[i] - S[n] - o * l * r) * pow(m, -1, 251) % 251

print(bytes(B).decode())
