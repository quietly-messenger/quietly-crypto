#!/usr/bin/env python3
"""Second implementation of the v2 formats, written from PROTOCOL.md.

It reads the known answers that the Go tests produce and recomputes them with
the Python package `cryptography` (version 48 or later, for ML-KEM and ML-DSA).
It shares no code with the library. Usage: python3 scripts/check_vectors.py
"""
import base64
import hashlib
import hmac as hmaclib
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


def hmac(key, x):
    return hmaclib.new(key, x, hashlib.sha256).digest()


def hchacha20(key, nonce):
    """HChaCha20, which turns ChaCha20-Poly1305 into XChaCha20-Poly1305."""
    s = list(struct.unpack("<16I", b"expand 32-byte k" + key + nonce))

    def quarter(a, b, c, d):
        for x, y, z, r in ((a, b, d, 16), (c, d, b, 12), (a, b, d, 8), (c, d, b, 7)):
            s[x] = (s[x] + s[y]) & 0xFFFFFFFF
            v = s[z] ^ s[x]
            s[z] = (v << r | v >> (32 - r)) & 0xFFFFFFFF

    for _ in range(10):
        for i in range(4):
            quarter(i, 4 + i, 8 + i, 12 + i)
        for i in range(4):
            quarter(i, 4 + (i + 1) % 4, 8 + (i + 2) % 4, 12 + (i + 3) % 4)
    return struct.pack("<8I", *(s[:4] + s[12:]))


def xchacha_open(key, nonce, ct, aad):
    return ChaCha20Poly1305(hchacha20(key, nonce[:16])).decrypt(bytes(4) + nonce[16:], ct, aad)


def dh(priv, pub):
    return priv.exchange(x25519.X25519PublicKey.from_public_bytes(pub))


def x_priv(b):
    return x25519.X25519PrivateKey.from_private_bytes(b)


class Party:
    def __init__(self, v):
        self.uid, self.did = b64(v["user_id"]), v["device_id"]
        self.ident = b64(v["device_ident"])
        self.idk = Hybrid(b64(v["idk_priv"]), 768)
        self.spk = Hybrid(b64(v["spk_priv"]), 1024)
        self.otpk = Hybrid(b64(v["otpk_priv"]), 1024)
        self.spk_id, self.otpk_id = v["spk_id"], v["otpk_id"]


def unseal(me, sender, tag, m):
    """Sealed sender, sections 7 and 8. Returns type and inner message."""
    blob = b64(m["blob"])
    same("bucket", len(blob) in (4096, 8192, 16384, 65536), True)
    same("blob header", blob[:3], b"\x02" + SUITE)
    e_pub, ct, nonce = blob[3:35], blob[35:1123], blob[1123:1147]
    k = KDF(me.idk.kem.decapsulate(ct) + dh(me.idk.x, e_pub), Z32, "quietly/2 sealed-sender",
            sha(e_pub + ct + me.idk.pub + me.uid + struct.pack(">H", me.did)), 64)
    p = xchacha_open(k[:32], nonce, blob[1147:], blob[:1123])
    inner = p[49:]
    same("payload", p[:49], b"\x02" + sender.uid + struct.pack(">H", sender.did) + bytes(17) + inner[1:2] + tag
         + struct.pack(">I", len(inner)))
    # The hedged ephemeral key and the nonce. The draws of 32 bytes are, at the
    # end of each message, the sealing randomness and the one of ML-KEM.
    rnd = b64(m["random"][-2])
    e_x = KDF(rnd + sender.idk.x.private_bytes_raw() + sha(p), Z32, "quietly/2 sealed-ephemeral", b"", 32)
    same("sealed ephemeral", raw(x_priv(e_x)), e_pub)
    same("sealed nonce", hmac(k[32:], rnd + p)[:24], nonce)
    return inner


def check_session(a, b, v):
    """Plays the receiver of every message, with a ratchet of its own."""
    ek, ra_seed = (b64(x) for x in v["start_random"][:2])
    ek, ra = x_priv(ek), Hybrid(ra_seed, 768)
    ad = LH("quietly/2 session-ad", a.ident + b.ident)
    tag = b64(v["session_tag"])
    first = next(m for m in v["messages"] if m["from"] == "A")
    prefix = unseal(b, a, tag, first)[:2864]
    otpk_id = b.otpk_id if v["one_time"] else 0
    same("initial prefix", prefix[:80], b"\x02\x01" + SUITE + a.ident + raw(ek)
         + struct.pack(">III", v["generation"], b.spk_id, otpk_id))
    same("first ratchet key", prefix[1648:], ra.pub)
    ct = prefix[80:1648]
    th = LH("quietly/2 transcript", SUITE + ad + struct.pack(">I", v["generation"]) + raw(ek)
            + struct.pack(">I", b.spk_id) + b.spk.pub + struct.pack(">I", otpk_id)
            + (b.otpk.pub if otpk_id else b"") + ct + ra.pub)
    same("transcript", th, b64(v["th"]))
    same("session tag", LH("quietly/2 session-tag", th)[:8], tag)
    secrets = ((b.otpk if otpk_id else b.spk).kem.decapsulate(ct)
               + dh(a.idk.x, b.spk.pub[:32]) + dh(ek, b.idk.pub[:32]) + dh(ek, b.spk.pub[:32]))
    if otpk_id:
        secrets += dh(ek, b.otpk.pub[:32])
    k = KDF(secrets, Z32, "quietly/2 handshake", th, 64)

    root = k[:32]
    chains = {sha(ra.pub): k[32:]}          # H(part) -> chain key of message 0
    waiting = {"A": ra, "B": None}          # ratchet key that the other side has not answered
    for m in v["messages"]:
        sender, me = (a, b) if m["from"] == "A" else (b, a)
        inner = unseal(me, sender, tag, m)
        if inner[1] == 1:
            head, part = inner[:2868], inner[1648:2864]
            same("initial prefix repeats", inner[:2864], prefix)
        else:
            head = inner[:{2: 2316, 3: 3404}[inner[1]]]
            part = head[4:-8]
        cid, n = sha(part), struct.unpack(">I", head[-4:])[0]
        if cid not in chains:
            own = waiting["B" if m["from"] == "A" else "A"]
            ikm, ctx = own.kem.decapsulate(part[1216:2304]), part + own.pub
            if inner[1] == 3:
                ikm += a.idk.kem.decapsulate(part[2304:])
                ctx += a.idk.pub
            k = KDF(ikm + dh(own.x, part[:32]), root, "quietly/2 ratchet-root", sha(ctx), 64)
            root, chains[cid] = k[:32], k[32:]
            # Later messages in this chain were made without new ratchet keys.
            seed = next(b64(r) for r in m["random"] if len(b64(r)) == 96) if any(
                len(b64(r)) == 96 for r in m["random"]) else None
            if seed is None:                # the chain's first message arrives later
                seed = next(b64(r) for x in v["messages"] if x["from"] == m["from"] for r in x["random"]
                            if len(b64(r)) == 96 and Hybrid(b64(r), 768).pub == part[:1216])
            waiting[m["from"]] = Hybrid(seed, 768)
            same("ratchet key", waiting[m["from"]].pub, part[:1216])
        ck = chains[cid]
        for _ in range(n):
            ck = hmac(ck, b"\2")
        k = KDF(hmac(ck, b"\1"), Z32, "quietly/2 ratchet-msg", b"", 44)
        plain = ChaCha20Poly1305(k[:32]).decrypt(k[32:], inner[len(head):], ad + head)
        size = struct.unpack(">I", plain[:4])[0]
        same("message", plain[4:4 + size].decode(), m["text"])
        same("zero padding", any(plain[4 + size:]), False)


def check_sessions():
    v = load("session/testdata/vectors.json")
    a, b = Party(v["A"]), Party(v["B"])
    for s in v["sessions"]:
        check_session(a, b, s)


def check_link():
    v = load("link/testdata/vectors.json")
    lk, keys = Hybrid(b64(v["lk_priv"]), 768), b64(v["device_keys"])
    link_id, secret, hello, reveal = (b64(v[k]) for k in ("link_id", "link_secret", "hello", "reveal"))
    name, user, host = (v[k].encode() for k in ("device_name", "username", "host"))
    offer = (b"\2\1" + lk.pub + Composite(keys[:64]).pub + Hybrid(keys[64:], 768).pub
             + sha(reveal))
    same("link offer", offer, b64(v["offer"]))
    offer_hash = LH("quietly/2 link-offer", link_id + offer)
    same("link code", b"\2" + link_id + secret + offer_hash + bytes([len(host)]) + host + bytes([len(name)]) + name, b64(v["code"]))
    e_pub, ct, nonce, sealed = hello[:32], hello[32:1120], hello[1120:1144], hello[1144:]
    k = KDF(lk.kem.decapsulate(ct) + dh(lk.x, e_pub) + secret, Z32, "quietly/2 link-grant",
            sha(e_pub + ct + lk.pub + offer_hash), 64)
    same("link hello", xchacha_open(k[:32], nonce, sealed, offer_hash),
         b64(v["user_id"]) + b64(v["aik_pub"]) + bytes([len(user)]) + user + bytes([len(host)]) + host)
    number = struct.unpack(">I", LH("quietly/2 link-confirm", offer_hash + sha(hello) + reveal + secret)[:4])[0]
    same("link digits", f"{number % 10**6:06}", v["digits"])
    content, nonce = v["content"].encode(), b64(v["grant_nonce"])
    plain = (struct.pack(">I", len(content)) + content).ljust(32768 - 40, b"\0")
    grant = nonce + ChaCha20Poly1305(hchacha20(k[32:], nonce[:16])).encrypt(
        bytes(4) + nonce[16:], plain, offer_hash + sha(hello))
    same("link grant", sha(grant), b64(v["grant_sha256"]))


if __name__ == "__main__":
    check_account()
    check_attachments()
    check_sessions()
    check_link()
    print(f"{count} checks passed")
