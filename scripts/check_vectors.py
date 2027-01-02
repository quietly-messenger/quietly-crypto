#!/usr/bin/env python3
"""Second implementation of the v2 formats, written from PROTOCOL.md.

It reads the known answers that the Go tests produce and recomputes them with
the Python package `cryptography` (version 48 or later, for ML-KEM and ML-DSA).
It shares no code with the library. Usage: python3 scripts/check_vectors.py
"""
import base64
import hashlib
import json
import pathlib
import struct

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa, mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

ROOT = pathlib.Path(__file__).resolve().parent.parent
SUITE, ALG = b"\x02\x01", b"\x00\x01"
Z32 = bytes(32)
count = 0


def load(path):
    return json.loads((ROOT / path).read_text())


def b64(s):
    return base64.b64decode(s)


def same(name, got, want):
    global count
    count += 1
    if got != want:
        raise SystemExit(f"{name}: differs\n  got  {got!r:.200}\n  want {want!r:.200}")


def sha(x):
    return hashlib.sha256(x).digest()


def LH(label, x):
    return sha(label.encode() + b"\0" + x)


def hkdf(ikm, salt, info, n):
    return HKDF(hashes.SHA256(), n, salt, info).derive(ikm)


def KDF(ikm, salt, label, ctx, n):
    return hkdf(ikm, salt, label.encode() + b"\0" + SUITE + ctx, n)


def raw(key):
    return key.public_key().public_bytes_raw()


class Composite:
    """ML-DSA-65 + Ed25519 from a 64-byte seed."""

    def __init__(self, seed):
        self.pub = raw(mldsa.MLDSA65PrivateKey.from_seed_bytes(seed[:32])) + raw(
            ed25519.Ed25519PrivateKey.from_private_bytes(seed[32:]))


def comp_verify(name, pub, ctx, msg, sig):
    global count
    count += 1
    label = b"COMPSIG-MLDSA65-Ed25519-SHA512"
    ctx = ctx.encode()
    m = b"CompositeAlgorithmSignatures2025" + label + bytes([len(ctx)]) + ctx + hashlib.sha512(msg).digest()
    same(name + " length", (len(pub), len(sig)), (1984, 3373))
    mldsa.MLDSA65PublicKey.from_public_bytes(pub[:1952]).verify(sig[:3309], m, label)
    ed25519.Ed25519PublicKey.from_public_bytes(pub[1952:]).verify(sig[3309:], m)


class Hybrid:
    """X25519 + ML-KEM from the 96-byte private encoding."""

    def __init__(self, priv, size):
        self.x = x25519.X25519PrivateKey.from_private_bytes(priv[:32])
        cls = {768: mlkem.MLKEM768PrivateKey, 1024: mlkem.MLKEM1024PrivateKey}[size]
        self.kem = cls.from_seed_bytes(priv[32:])
        self.pub = raw(self.x) + raw(self.kem)


CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def code_text(code):
    bits = "".join(f"{b:08b}" for b in code)
    bits += "0" * (-len(bits) % 5)
    bits += "".join(f"{b:08b}" for b in LH("quietly/2 check", code))[:10]
    s = "".join(CROCKFORD[int(bits[i:i + 5], 2)] for i in range(0, len(bits), 5))
    return "-".join(s[i:i + 4] for i in range(0, len(s), 4))


def account_key(code):
    return Composite(hkdf(code, Z32, b"quietly/2 account-seed\0" + ALG, 64))


def digits(fp):
    h = LH("quietly/2 safety-number", fp)
    for _ in range(5200):
        h = sha(h + fp)
    return "".join(f"{int.from_bytes(h[i:i + 5], 'big') % 100000:05d}" for i in range(0, 30, 5))


def zero_bits(digest):
    return 256 - int.from_bytes(digest, "big").bit_length()


def check_account():
    v = load("account/testdata/vectors.json")
    for k, x in v.items():
        if isinstance(x, str) and k not in ("recovery_text", "invite_text", "user_id", "username", "host", "list_ref",
                                            "safety_number", "request_canonical"):
            v[k] = b64(x)
    now = v["created_at"]
    same("recovery code text", code_text(v["recovery_code"]), v["recovery_text"])
    same("invite text", code_text(v["invite_code"]), v["invite_text"])
    aik = account_key(v["recovery_code"])
    new = account_key(v["new_recovery_code"])
    same("account key", aik.pub, v["aik_pub"])

    uid = bytearray(LH("quietly/2 user-id", ALG + aik.pub)[:16])
    uid[6], uid[8] = uid[6] & 15 | 0x80, uid[8] & 63 | 0x80
    uid = bytes(uid)
    h = uid.hex()
    same("user id", "-".join([h[:8], h[8:12], h[12:16], h[16:20], h[20:]]), v["user_id"])
    fp = LH("quietly/2 account-key", ALG + uid + aik.pub)
    fp2 = LH("quietly/2 account-key", ALG + uid + new.pub)
    same("fingerprint", fp, v["aik_fp"])
    same("new fingerprint", fp2, v["new_aik_fp"])

    dsk = Composite(v["device_keys"][:64])
    idk = Hybrid(v["device_keys"][64:], 768)
    record = b"\x02" + SUITE + uid + struct.pack(">HQ", 1, now) + dsk.pub + idk.pub
    same("record", record, v["record"])
    rh = LH("quietly/2 device-record", record)
    same("record hash", rh, v["record_hash"])
    same("device identity", LH("quietly/2 device-identity", fp + b"\0\1" + rh), v["device_ident"])

    name, host = v["username"].encode(), v["host"].encode()
    lst = (b"\x02" + ALG + uid + struct.pack(">IQH", 3, now, 4) + bytes([len(name)]) + name + bytes([len(host)]) + host
           + b"\x02" + b"\0\1\1" + SUITE + rh + b"\0\3\0" + SUITE + bytes(range(0xA0, 0xC0)))
    same("device list", lst, v["list"])
    comp_verify("list signature", aik.pub, "quietly/2 device-list", lst, v["list_sig"])
    same("list reference", "3:" + base64.urlsafe_b64encode(sha(lst)[:8]).decode().rstrip("="), v["list_ref"])

    spk, otpk = Hybrid(v["signed_prekey_priv"], 1024), Hybrid(v["one_time_prekey_priv"], 1024)
    man = (b"\x02" + SUITE + uid + struct.pack(">HIQI", 1, 7, now, 11) + spk.pub + b"\1"
           + struct.pack(">I", 100) + LH("quietly/2 one-time-prekey", otpk.pub))
    same("manifest", man, v["manifest"])
    comp_verify("manifest signature", dsk.pub, "quietly/2 prekey-manifest", man, v["manifest_sig"])

    reset = uid + ALG + aik.pub + new.pub + sha(lst)
    same("reset statement", reset, v["reset_statement"])
    comp_verify("reset signature", aik.pub, "quietly/2 identity-reset", reset, v["reset_sig"])
    comp_verify("delete signature", aik.pub, "quietly/2 account-delete", uid + struct.pack(">Q", now), v["delete_sig"])

    lo, hi = sorted([fp, fp2])
    same("safety number", digits(lo) + digits(hi), v["safety_number"])
    same("safety code", b"\x02" + lo + hi, v["safety_code"])

    canonical = "\n".join(["0201", v["host"], "PUT", "/v2/device-list?x=1", str(now), "AAECAwQFBgcICQoLDA0ODw",
                           hashlib.sha256(v["request_body"]).hexdigest()])
    same("canonical request", canonical, v["request_canonical"])
    comp_verify("request signature", dsk.pub, "quietly/2 request", canonical.encode(), v["request_sig"])

    def smallest(f):
        n = 0
        while zero_bits(f(n)) < v["pow_bits"]:
            n += 1
        return n

    same("registration work", smallest(
        lambda n: sha(b"quietly/2 pow\0" + v["pow_challenge"] + name + b"\0" + str(n).encode())), v["pow_nonce"])
    same("first contact work", smallest(
        lambda n: LH("quietly/2 intro-pow", struct.pack(">Q", now) + uid + b"\0\1" + sha(v["intro_sealed"])
                     + struct.pack(">Q", n))), v["intro_nonce"])


def padme(n):
    e = n.bit_length() - 1
    low = e - e.bit_length()
    return (n + (1 << low) - 1) >> low << low


def check_attachments():
    for v in load("attachment/testdata/vectors.json"):
        size = v["size"]
        plain = bytes((i * 7 + (i >> 8)) & 255 for i in range(size))
        data = struct.pack(">Q", size) + plain
        data += bytes(max(padme(len(data)), 32768) - len(data))
        aead = ChaCha20Poly1305(KDF(bytes.fromhex(v["key"]), Z32, "quietly/2 attachment", b"", 32))
        pieces = [data[i:i + 65536] for i in range(0, len(data), 65536)]
        obj = b"".join(aead.encrypt(i.to_bytes(11, "big") + bytes([i == len(pieces) - 1]), p, None)
                       for i, p in enumerate(pieces))
        same(f"attachment of {size} bytes", (len(obj), hashlib.sha256(obj).hexdigest()), (v["object_size"], v["digest"]))


if __name__ == "__main__":
    check_account()
    check_attachments()
    print(f"{count} checks passed")
