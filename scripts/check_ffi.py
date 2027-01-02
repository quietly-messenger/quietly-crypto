#!/usr/bin/env python3
"""Use the built shared library as the client does: through the C interface.

Two accounts exchange messages, a photo is encrypted and decrypted, and a
too small buffer and a wrong call behave as ffi/V2.md says. Only the standard
library is needed.

Usage: make build && python3 scripts/check_ffi.py [library]
"""

import ctypes
import os
import re
import sys
import time

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
LIB = ctypes.CDLL(os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "dist", "libquietly_crypto.so")))


def pack(fields):
    return b"".join(len(f).to_bytes(4, "big") + f for f in fields)


def unpack(b):
    out = []
    while b:
        n = int.from_bytes(b[:4], "big")
        assert len(b) >= 4 + n
        out.append(b[4 : 4 + n])
        b = b[4 + n :]
    return out


def raw(name, data, cap):
    f = getattr(LIB, "quietly_v2_" + name)
    f.restype = ctypes.c_int
    f.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.POINTER(ctypes.c_int)]
    out, n = ctypes.create_string_buffer(max(cap, 1)), ctypes.c_int(-7)
    code = f(data, len(data), out, cap, ctypes.byref(n))
    return code, n.value, out.raw[: n.value] if code == 0 else out.raw


def call(name, *fields):
    code, n, out = raw(name, pack(fields), 1 << 20)
    assert code == 0, f"{name}: {code}"
    return unpack(out)


def u(size, v):
    return v.to_bytes(size, "big")


NOW = u(8, int(time.time() * 1000))
HOST = b"quietly.example.org"


class User:
    def __init__(self, name):
        self.name = name
        self.code, self.text = call("code_new", u(1, 1))
        self.aik, self.id = call("account_key", self.code)
        keys, _, _ = call("device_new")
        (self.record,) = call("record_new", keys, self.id, u(2, 1), NOW)
        (self.me,) = call("self_new", keys, self.aik, self.record)
        self.list, self.sig = call("list_first", self.code, self.record, name, HOST, NOW)
        self.manifest, self.manifest_sig, self.spk, otpks = call("prekeys_new", self.me, u(4, 1), NOW, u(4, 1), u(4, 100), u(1, 5))
        self.otpks = [unpack(x) for x in unpack(otpks)]

    def peer(self, other):
        r = call("identity_verify", other.id, HOST, other.name, b"", b"", b"", other.aik, b"", other.list, other.sig, pack([other.record]))
        return unpack(unpack(r[3])[0])[4]

    def seal(self, text):
        blob, self.session, self.info = call("session_seal", self.me, self.session, text, u(4, 0), NOW)
        return blob

    def open(self, blob):
        env = call("envelope_open", self.me, blob)[0]
        text, self.session, self.info = call("session_open", self.me, self.session, env, NOW)
        return text


def messages():
    a, b = User(b"alice"), User(b"bob")
    key = b.otpks[2]
    a.session, a.info, _, withheld = call("session_initiate", a.me, a.peer(b), b.manifest, b.manifest_sig, key[0], key[1], u(4, 0), NOW, u(4, 1))
    assert withheld == b"\0"
    env, sender, _, kind, _, initial = call("envelope_open", b.me, a.seal("привіт".encode()))
    assert (sender, kind) == (a.id, b"\1")
    spk_id, otpk_id = unpack(initial)[3:]
    assert otpk_id == key[0]
    text, b.session, b.info = call("session_respond", b.me, b.peer(a), env, spk_id, b.spk, otpk_id, key[2], NOW)
    assert text.decode() == "привіт"
    for i in range(20):
        size = i * 2000
        assert a.open(b.seal(bytes(size))) == bytes(size)
        assert b.open(a.seal(bytes(size))) == bytes(size)
    blob = a.seal(b"once")
    b.open(blob)
    env = call("envelope_open", b.me, blob)[0]
    assert raw("session_open", pack([b.me, b.session, env, NOW]), 1 << 20)[0] == -22
    assert raw("envelope_open", pack([a.me, blob]), 1 << 20)[0] == -20


def photo():
    data = os.urandom(3_000_000)
    size = u(8, len(data))
    handle, key = call("attachment_encrypt", size)
    obj = b"".join(call("attachment_update", handle, data[i : i + 262144])[0] for i in range(0, len(data), 262144))
    last, digest = call("attachment_finish", handle)
    obj += last
    assert call("attachment_size", size)[0] == u(8, len(obj))
    (handle,) = call("attachment_decrypt", key, digest, size)
    back = b"".join(call("attachment_update", handle, obj[i : i + 262144])[0] for i in range(0, len(obj), 262144))
    call("attachment_finish", handle)
    assert back == data


def edges():
    code, need, out = raw("code_new", pack([u(1, 1)]), 10)
    assert code == -2 and need > 10 and out == bytes(10)
    assert raw("code_new", pack([u(1, 1)]), need)[0] == 0
    assert raw("code_new", b"", 100)[0] == -1
    assert raw("code_new", b"\xff\xff\xff\xff", 100)[0] == -1
    f = LIB.quietly_v2_code_new
    assert f(None, 5, None, 0, None) < 0, "null pointers"
    assert f(None, -1, None, -1, None) < 0, "negative lengths"
    n, out = ctypes.c_int(-7), ctypes.create_string_buffer(200)
    for args in ((None, 5, out, 200), (None, 0, out, 200), (b"", -1, out, 200), (pack([u(1, 1)]), 5, out, -1)):
        assert f(*args, ctypes.byref(n)) == -1 and n.value == 0, args[1:]
    assert f(pack([u(1, 1)]), 5, None, 200, ctypes.byref(n)) == -2 and n.value > 0, "no output buffer"


def surface():
    doc = open(os.path.join(ROOT, "ffi", "V2.md"), encoding="utf-8").read()
    names = re.findall(r"^\| `([a-z_]+)` \|", doc, re.M)
    assert len(names) > 30
    for n in names:
        getattr(LIB, "quietly_v2_" + n)


for check in (surface, edges, messages, photo):
    check()
    print("ok:", check.__name__)
