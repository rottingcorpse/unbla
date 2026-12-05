#!/usr/bin/env python3
"""unbla harness — GGUF structural probe.

Prints version/tensor/KV counts, the sorted KV key list, and a sha256 of the
tensor-data region. BLA grafts decoy KVs (enclave.*/bla.*, BLA-MODEL-SHIELD
description); the stripped model must present exactly the clean KV surface and
byte-identical tensor data. Usage: python3 gguf-inspect.py <model.gguf>

Parses BLA's gguf-layout convention (tensor dims as u64), which is also what
the gguf-weave fixture ships.
"""
import hashlib
import struct
import sys

buf = open(sys.argv[1], "rb").read()
if buf[:4] != b"GGUF":
    print("bad magic")
    sys.exit(1)
ver, ntensors, nkv = struct.unpack_from("<IQQ", buf, 4)
print(f"ver {ver} tensors {ntensors} kvs {nkv}")

ELEMENT_SIZES = {0: 4, 1: 1, 2: 1, 3: 2, 4: 4, 5: 4, 6: 4, 7: 1,
                 10: 8, 11: 8, 12: 8, 13: 8, 14: 8}

i = 24
keys = []
for _ in range(nkv):
    klen = struct.unpack_from("<Q", buf, i)[0]
    i += 8
    keys.append(buf[i:i + klen].decode())
    i += klen
    vtype = struct.unpack_from("<I", buf, i)[0]
    i += 4
    if vtype == 8:  # string
        slen = struct.unpack_from("<Q", buf, i)[0]
        i += 8 + slen
    elif vtype == 9:  # array
        et, n = struct.unpack_from("<II", buf, i)
        i += 8 + n * ELEMENT_SIZES.get(et, 4)
    else:
        i += ELEMENT_SIZES.get(vtype, 8)
print("kv keys:", sorted(keys))

for _ in range(ntensors):
    klen = struct.unpack_from("<Q", buf, i)[0]
    i += 8 + klen
    ndims = struct.unpack_from("<I", buf, i)[0]
    i += 4
    i += 8 * ndims  # dims (u64 each, BLA convention)
    i += 4  # ggml type
    i += 8  # offset

align = 32
data_start = (i + align - 1) // align * align
print("data sha256:", hashlib.sha256(buf[data_start:]).hexdigest())
