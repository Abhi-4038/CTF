#!/usr/bin/env python3
# Time Capsule (Shaastra CTF) -- AES-128-CBC key is SHA256(str(unix_ms))[:16].
# The note gives the minute (28 Nov 2026, 23:47 IST), so brute-force 60,000 ms.
import hashlib
from datetime import datetime, timezone, timedelta
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

data = open("capsule.bin", "rb").read()
iv, ct = data[:16], data[16:]

IST = timezone(timedelta(hours=5, minutes=30))
start = int(datetime(2026, 11, 28, 23, 47, tzinfo=IST).timestamp() * 1000)

for ms in range(start, start + 60_000):         # every ms in 23:47 IST
    key = hashlib.sha256(str(ms).encode()).digest()[:16]
    pt = AES.new(key, AES.MODE_CBC, iv).decrypt(ct)
    try:
        pt = unpad(pt, 16)
    except ValueError:
        continue
    if b"Shaastra{" in pt:
        print(ms, datetime.fromtimestamp(ms / 1000, IST))
        print(pt.decode())
        break
