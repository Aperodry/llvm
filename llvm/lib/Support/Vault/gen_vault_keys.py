#!/usr/bin/env python3
"""Generate embedded X25519 public/secret key includes for llvm-vault v2.

Outputs two separate include files in the build directory:
  1. VaultEmbeddedPublicKey.inc  (ToolchainId + 32-byte X25519 public key)
  2. VaultEmbeddedSecretKey.inc  (masked multi-share representation of SK)

Pure Python 3 standard library only; files are rewritten only on content change
to preserve Ninja incremental builds.
"""

import argparse
import hashlib
import os
import secrets
import struct
import sys

P25519 = (1 << 255) - 19
A24 = 121665

BLAKE3_IV = (
    0x6A09E667,
    0xBB67AE85,
    0x3C6EF372,
    0xA54FF53A,
    0x510E527F,
    0x9B05688C,
    0x1F83D9AB,
    0x5BE0CD19,
)

BLAKE3_MSG_PERM = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)


def _rotr32(x, n):
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF


def _rotl64(x, n):
    return ((x << n) | (x >> (64 - n))) & 0xFFFFFFFFFFFFFFFF


def _blake3_g(state, a, b, c, d, mx, my):
    state[a] = (state[a] + state[b] + mx) & 0xFFFFFFFF
    state[d] = _rotr32(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] = _rotr32(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b] + my) & 0xFFFFFFFF
    state[d] = _rotr32(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] = _rotr32(state[b] ^ state[c], 7)


def _blake3_round(state, m):
    _blake3_g(state, 0, 4, 8, 12, m[0], m[1])
    _blake3_g(state, 1, 5, 9, 13, m[2], m[3])
    _blake3_g(state, 2, 6, 10, 14, m[4], m[5])
    _blake3_g(state, 3, 7, 11, 15, m[6], m[7])
    _blake3_g(state, 0, 5, 10, 15, m[8], m[9])
    _blake3_g(state, 1, 6, 11, 12, m[10], m[11])
    _blake3_g(state, 2, 7, 8, 13, m[12], m[13])
    _blake3_g(state, 3, 4, 9, 14, m[14], m[15])


def blake3_single_block(data):
    """Exact unkeyed BLAKE3 hash for messages <= 64 bytes."""
    assert len(data) <= 64
    padded = data + b"\x00" * (64 - len(data))
    m = list(struct.unpack("<16I", padded))
    state = [
        BLAKE3_IV[0],
        BLAKE3_IV[1],
        BLAKE3_IV[2],
        BLAKE3_IV[3],
        BLAKE3_IV[4],
        BLAKE3_IV[5],
        BLAKE3_IV[6],
        BLAKE3_IV[7],
        BLAKE3_IV[0],
        BLAKE3_IV[1],
        BLAKE3_IV[2],
        BLAKE3_IV[3],
        0,  # counter low
        0,  # counter high
        len(data),
        1 | 2 | 8,  # CHUNK_START | CHUNK_END | ROOT
    ]
    for r in range(7):
        _blake3_round(state, m)
        if r < 6:
            m = [m[i] for i in BLAKE3_MSG_PERM]
    out_words = [(state[i] ^ state[i + 8]) & 0xFFFFFFFF for i in range(8)]
    return struct.pack("<8I", *out_words)


def x25519_clamp(sk):
    b = bytearray(sk)
    b[0] &= 248
    b[31] &= 127
    b[31] |= 64
    return bytes(b)


def x25519_scalarmult(scalar_bytes, u_bytes):
    """RFC 7748 Section 5 X25519 scalar multiplication."""
    k = int.from_bytes(x25519_clamp(scalar_bytes), "little")
    u_arr = bytearray(u_bytes)
    u_arr[31] &= 0x7F
    u = int.from_bytes(u_arr, "little") % P25519

    x_1 = u
    x_2 = 1
    z_2 = 0
    x_3 = u
    z_3 = 1
    swap = 0

    for t in range(254, -1, -1):
        k_t = (k >> t) & 1
        swap ^= k_t
        if swap:
            x_2, x_3 = x_3, x_2
            z_2, z_3 = z_3, z_2
        swap = k_t

        a = (x_2 + z_2) % P25519
        aa = (a * a) % P25519
        b = (x_2 - z_2) % P25519
        bb = (b * b) % P25519
        e = (aa - bb) % P25519
        c = (x_3 + z_3) % P25519
        d = (x_3 - z_3) % P25519
        da = (d * a) % P25519
        cb = (c * b) % P25519
        x_3 = pow(da + cb, 2, P25519)
        z_3 = (x_1 * pow(da - cb, 2, P25519)) % P25519
        x_2 = (aa * bb) % P25519
        z_2 = (e * (aa + A24 * e)) % P25519

    if swap:
        x_2, x_3 = x_3, x_2
        z_2, z_3 = z_3, z_2

    res = (x_2 * pow(z_2, P25519 - 2, P25519)) % P25519
    return res.to_bytes(32, "little")


def x25519_public_from_secret(sk):
    basepoint = bytes([9]) + b"\x00" * 31
    return x25519_scalarmult(sk, basepoint)


def _format_byte_array(data):
    lines = []
    for i in range(0, len(data), 8):
        chunk = ", ".join(f"0x{b:02X}" for b in data[i : i + 8])
        lines.append(f"    {chunk},")
    return "\n".join(lines)


def _write_if_changed(path, content):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    if os.path.exists(path):
        with open(path, "r", encoding="ascii", newline="\n") as f:
            if f.read() == content:
                return False
    with open(path, "w", encoding="ascii", newline="\n") as f:
        f.write(content)
    return True


def _derive_stream(seed_bytes, label, count):
    out = bytearray()
    counter = 0
    while len(out) < count:
        h = hashlib.sha256()
        h.update(label)
        h.update(struct.pack("<I", counter))
        h.update(seed_bytes)
        out.extend(h.digest())
        counter += 1
    return bytes(out[:count])


def main():
    parser = argparse.ArgumentParser(
        description="Generate LVLT v2 embedded public and split-secret headers"
    )
    parser.add_argument("--seed", default="", help="Explicit seed string/hex")
    parser.add_argument(
        "--seed-file",
        default="",
        help="Path to auto-generated persistent seed file when --seed is empty",
    )
    parser.add_argument("--out-public", required=True)
    parser.add_argument("--out-secret", required=True)
    args = parser.parse_args()

    if args.seed:
        seed_text = args.seed.strip()
    elif args.seed_file:
        if os.path.exists(args.seed_file):
            with open(args.seed_file, "r", encoding="ascii") as f:
                seed_text = f.read().strip()
        else:
            seed_text = secrets.token_hex(32)
            os.makedirs(
                os.path.dirname(os.path.abspath(args.seed_file)), exist_ok=True
            )
            with open(args.seed_file, "w", encoding="ascii", newline="\n") as f:
                f.write(seed_text + "\n")
    else:
        print("error: either --seed or --seed-file must be set", file=sys.stderr)
        return 1

    seed_bytes = seed_text.encode("utf-8")
    raw_sk = hashlib.sha256(b"llvm-vault/v2/embed-sk\x00" + seed_bytes).digest()
    sk = x25519_clamp(raw_sk)
    pk = x25519_public_from_secret(sk)

    toolchain_id = blake3_single_block(b"llvm-vault/v2/toolchain-id\x00" + pk)[
        :8
    ]

    # Split SK (4 x uint64_t LE) into deterministic masked arithmetic shares.
    sk_words = list(struct.unpack("<4Q", sk))
    rand_bytes = _derive_stream(
        seed_bytes, b"llvm-vault/v2/share-mask\x00", 4 * 25
    )

    share_a = []
    mask_a = []
    share_b = []
    share_c = []
    rot = []
    for i in range(4):
        off = i * 25
        m_a, s_b, s_c = struct.unpack_from("<3Q", rand_bytes, off)
        r = (rand_bytes[off + 24] % 61) + 2  # [2..62]
        u = sk_words[i] ^ s_c
        v = (u + _rotl64(s_b, r)) & 0xFFFFFFFFFFFFFFFF
        s_a = v ^ m_a
        # Self-verify exact reconstruction before writing header.
        rec = (
            ((s_a ^ m_a) - _rotl64(s_b, r)) & 0xFFFFFFFFFFFFFFFF
        ) ^ s_c
        assert rec == sk_words[i]
        share_a.append(s_a)
        mask_a.append(m_a)
        share_b.append(s_b)
        share_c.append(s_c)
        rot.append(r)

    pub_inc = (
        "// Auto-generated by gen_vault_keys.py -- DO NOT EDIT.\n"
        "// Contains ONLY the public X25519 key and ToolchainId.\n\n"
        "static constexpr uint8_t EmbeddedToolchainId[8] = {\n"
        f"{_format_byte_array(toolchain_id)}\n"
        "};\n\n"
        "static constexpr uint8_t EmbeddedPublicKey[32] = {\n"
        f"{_format_byte_array(pk)}\n"
        "};\n"
    )

    def fmt_u64(arr):
        return ", ".join(f"0x{v:016X}ULL" for v in arr)

    def fmt_u8(arr):
        return ", ".join(str(v) for v in arr)

    sec_inc = (
        "// Auto-generated by gen_vault_keys.py -- DO NOT EDIT.\n"
        "// PRIVATE to LLVMVaultDecrypt/VaultKeyStore.cpp.\n\n"
        f"static constexpr uint64_t SecretShareA[4] = {{{fmt_u64(share_a)}}};\n"
        f"static constexpr uint64_t SecretMaskA[4] = {{{fmt_u64(mask_a)}}};\n"
        f"static constexpr uint64_t SecretShareB[4] = {{{fmt_u64(share_b)}}};\n"
        f"static constexpr uint64_t SecretShareC[4] = {{{fmt_u64(share_c)}}};\n"
        f"static constexpr unsigned SecretRot[4] = {{{fmt_u8(rot)}}};\n"
    )

    _write_if_changed(args.out_public, pub_inc)
    _write_if_changed(args.out_secret, sec_inc)
    print(f"LVLT v2 ToolchainId: {toolchain_id.hex()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
