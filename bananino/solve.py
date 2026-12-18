from string import ascii_uppercase, digits

CHARSET = (ascii_uppercase + digits).encode()
T = [41, 239, 53, 235, 73, 44, 230, 27, 234, 49, 36]
A = bytes.fromhex("015c39473d046b1d771a327b590f0734"
                  "7d4979a38bae8283c9c384bfece298e9")


def build_key(first):
    key = [first]
    for t in T:
        nxt = (t - 3 * key[-1]) % 256
        if nxt not in CHARSET:
            return None
        key.append(nxt)
    return bytes(key)


def xor_all(data):
    x = 0
    for b in data:
        x ^= b
    return x


for first in CHARSET:
    key = build_key(first)
    if key and xor_all(key) == 9:
        flag = bytes(a ^ key[i % 12] ^ (7 * i & 0xFF)
                     for i, a in enumerate(A))
        print("Key :", key.decode())
        print("Flag:", flag.decode())
