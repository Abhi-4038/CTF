from ctaes import expand_key, encrypt_block, decrypt_block


def read(name):
    return open(name, "rb").read()


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def blocks(data):
    return [data[i:i + 16] for i in range(0, len(data), 16)]


memo = read("memo.txt")
pad = 16 - len(memo) % 16
memo += bytes([pad]) * pad

rk0 = expand_key(bytes(16))          # any key works; use all zeros

# delta = c_K ^ c_0, and it must be identical for every memo block
deltas = {xor(c, encrypt_block(p, rk0))
          for p, c in zip(blocks(memo), blocks(read("memo.txt.enc")))}
assert len(deltas) == 1
delta = deltas.pop()

pt = b"".join(decrypt_block(xor(c, delta), rk0)
              for c in blocks(read("vault.txt.enc")))
print(pt[:-pt[-1]].decode())
