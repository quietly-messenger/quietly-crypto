# Quietly crypto

Cryptographic core of [Quietly](https://github.com/quietly-messenger) — a messenger with Telegram-level UX and a Signal/Matrix-level security model. This repository was originally a Zig crate and has been migrated to a Go library.

The library provides the full client crypto stack — X3DH session establishment, the Double Ratchet, sealed sender, plus the shared primitives, proof of work, and safety numbers — and it can be consumed two ways:

1. **As a Go module** — import `github.com/quietly-messenger/quietly-crypto` (packages `cryptocore`, `protocol`, `pow`, `safety`) from any Go program.
2. **As a C shared library** — compile to a `.so` / `.dll` / `.dylib` (plus a generated C header) and load it from any FFI consumer, most importantly Flutter via `dart:ffi`.

> **Status:** early development, no stable release yet. APIs will change without notice until v1. No cryptographic primitive here is hand-rolled — everything is backed by the Go standard library or `golang.org/x/crypto`.

## Contents

- [What's implemented](#whats-implemented)
- [Layout](#layout)
- [Building](#building)
- [Using from Go](#using-from-go)
- [Using from Flutter (FFI)](#using-from-flutter-ffi)
- [C API reference](#c-api-reference)
- [Security notes](#security-notes)
- [License](#license)

## What's implemented

| Primitive | Backing | Purpose |
|---|---|---|
| Ed25519 identity keys | `crypto/ed25519` | Long-term device identity; request/signature verification |
| X25519 key exchange | `crypto/ecdh` | One-time and signed prekeys, Diffie-Hellman for X3DH |
| HKDF-SHA256 | `crypto/hkdf` | X3DH and ratchet key derivation (RFC 5869) |
| HMAC-SHA256 | `crypto/hmac` | Double Ratchet chain KDF |
| Argon2id | `golang.org/x/crypto/argon2` | Recovery-phrase → backup key |
| ChaCha20-Poly1305 (IETF) | `golang.org/x/crypto/chacha20poly1305` | Ratchet message encryption |
| XChaCha20-Poly1305 | `golang.org/x/crypto/chacha20poly1305` | Sealed sender |
| CSPRNG | `crypto/rand` | Nonces, salts, key generation |

The `protocol` package implements X3DH (§8), the Double Ratchet (§9), and
sealed sender (§10) on top of those primitives, and encodes the frozen binary
wire formats and domain-separation constants from the server's
`api/v1/PROTOCOL.md`. The `pow` and `safety` packages implement the shared
proof-of-work (§4) and safety-number fingerprint (§9.5).

### Protocol v2

Protocol v2 (`quietly-server/api/v2/PROTOCOL.md`) is being added next to v1, and v1 will be removed once the server and the client have moved. The v2 code does not read v1 constants or keys, and there is no fallback from v2 to v1.

| Package | What it holds |
|---|---|
| `cryptocore` | composite ML-DSA-65 + Ed25519 signatures, X25519 + ML-KEM-768 / 1024 key pairs, `LabelHash`, `KDF` |
| `account` | account key, recovery code, device records, signed device list, resets, prekey manifests and bundles, safety number, request signatures; used by client and server |
| `session` | the conversation between two devices: hybrid handshake, ratchet with ML-KEM in every step, sealed sender, padding, choice between sessions; client only |
| `attachment` | photos and files: streaming encryption and decryption, padding, `ObjectSize`, `ValidObjectSize` for the server |
| `capi` | the C interface of v2 in plain Go; `ffi` only adds pointers. Reference: [`ffi/V2.md`](./ffi/V2.md) |
| `link` | linking a second device: offer, hello, comparison digits, grant; client only |
| `pow` | `NewChallenge`, `SolveRegistration`, `Intro`: proof of work for registration and first contact |

Known answers are in `*/testdata`. `scripts/check_vectors.py` recomputes them in Python without using this library. `scripts/check_ffi.py` runs two accounts through the built shared library.

## Layout

```
quietly/          shared protocol constants: version + domain strings
cryptocore/       shared primitives (package cryptocore)
account/          shared v2 identity: account key, device list, prekeys (package account)
session/          client-only v2 handshake, ratchet, sealed sender (package session)
attachment/       v2 attachment encryption and sizes (package attachment)
link/             client-only v2 device linking (package link)
capi/             client-only v2 C interface without cgo (package capi)
identity/         shared identity keys, bundles, signatures (package identity)
auth/             shared request authentication (package auth)
protocol/         client-only X3DH, Double Ratchet, sealed sender (package protocol)
pow/              shared proof of work (package pow)
safety/           shared safety-number fingerprints (package safety)
ffi/              package main: C ABI exports for the shared library
Makefile          build, test, and cross-compile targets
ARCHITECTURE.md   shared-vs-client-only layering + server integration map
```

See [ARCHITECTURE.md](./ARCHITECTURE.md) for how the server (Go import) and the
client (FFI) consume the same code, and which packages each may use.

## Building

Prerequisites:

- Go 1.27.5+ (ML-DSA is in the standard library since 1.27)
- A C compiler for cgo (`gcc`/`clang`; for Windows cross-compiles, `mingw-w64`)

Release builds are fully optimized: reproducible (`-trimpath -buildvcs=false`), stripped (`-ldflags "-s -w"`), and the cgo shim is compiled with `-O3`.

```bash
make build            # host OS: .so on Linux, .dylib on macOS, .dll on Windows
make build-linux      # dist/libquietly_crypto.so
make build-windows    # dist/quietly_crypto.dll (amd64, via mingw-w64)
make build-windows-arm64
make build-darwin     # .dylib (needs osxcross; normally run on a Mac)
make build-android    # all three Android ABIs → dist/android/ (needs the NDK)
make android-check    # verify the Android artifacts (ELF, 16 KB pages, symbols)
make all              # linux + windows

make test             # go test -race ./...
make vet              # go vet ./...
make fmt              # gofmt
make clean            # remove dist/ (including dist/android)
```

Each build emits both the library and a generated C header (`libquietly_crypto.h` or `quietly_crypto.h`) into `dist/`.

Android builds use the pinned NDK **r28c (`28.2.13676358`, API 26)** — recorded as `NDK_VERSION` in the Makefile and discovered through `ANDROID_NDK_HOME` (or the newest install under `$ANDROID_HOME/ndk`). `make build-android` produces `dist/android/{arm64-v8a,armeabi-v7a,x86_64}/libquietly_crypto.so`, a shared `libquietly_crypto.h`, and a `COMMIT` file (`git rev-parse HEAD`). CI builds and verifies the same three ABIs and uploads them with the commit SHA; `make android-check` is the permanent check for the 16 KB page alignment Play requires for targetSdk 35+. See `ffi/README.md` for the Flutter consumption contract.

### Building without make

The equivalent raw command for the host OS is:

```bash
go build -buildmode=c-shared -trimpath -buildvcs=false \
    -ldflags "-s -w" -o dist/libquietly_crypto.so ./ffi
```

## Using from Go

```go
package main

import (
	"fmt"

	"github.com/quietly-messenger/quietly-crypto/cryptocore"
)

func main() {
	kp, _ := cryptocore.GenerateIdentityKeyPair()
	sig, _ := kp.Sign([]byte("hello"))
	ok := cryptocore.VerifyIdentitySignature(kp.PublicKey, []byte("hello"), sig)
	fmt.Println(ok) // true
}
```

## Using from Flutter (FFI)

Build the library for each target platform, bundle it as a Flutter asset, and bind it with `dart:ffi`:

```dart
import 'dart:ffi';
import 'package:ffi/ffi.dart';

typedef _VersionC = Pointer<Utf8> Function();
typedef _VersionDart = Pointer<Utf8> Function();

final DynamicLibrary lib = DynamicLibrary.open('libquietly_crypto.so');
final _VersionDart version = lib
    .lookupFunction<_VersionC, _VersionDart>('quietly_version');
print(version().toDartString()); // 0.1.0
```

## C API reference

All byte buffers are caller-owned; functions write into caller-provided buffers and return `0` on success, `-1` on error (`quietly_identity_verify`/`quietly_bundle_verify`/`quietly_pow_verify` return `1` for a valid value, `0` for invalid). Fixed-size buffers carry their length in the parameter name (`pub32`, `priv64`, `sig64`, `nonce24`, …). See the generated header for exact prototypes.

The session layer is exposed through opaque integer handles — Go owns the
session objects and their keys, so the Dart side never holds ratchet state or
reassembles the protocol.

### Primitives

| Function | Description |
|---|---|
| `quietly_version()` | Library version (static string, do not free) |
| `quietly_random_bytes(out, n)` | Fill `out` with `n` CSPRNG bytes |
| `quietly_identity_keypair_generate(pub32, priv64)` | Generate an Ed25519 keypair |
| `quietly_identity_sign(sig64, priv64, msg, msgLen)` | Sign a message |
| `quietly_identity_verify(pub32, msg, msgLen, sig64)` | Verify a signature |
| `quietly_prekey_generate(pub32, priv32)` | Generate an X25519 keypair |
| `quietly_x25519(shared32, priv32, pub32)` | Compute an X25519 shared secret |
| `quietly_hkdf_sha256(out, outLen, ikm, ikmLen, salt, saltLen, info, infoLen)` | Derive keys via HKDF-SHA256 |
| `quietly_argon2id(out, outLen, password, passwordLen, salt, saltLen, time, memory, threads)` | Derive a key via Argon2id |
| `quietly_aead_seal(out, outCap, outLen, key32, nonce24, plaintext, plaintextLen, aad, aadLen)` | Encrypt with XChaCha20-Poly1305 |
| `quietly_aead_open(out, outCap, outLen, key32, nonce24, ciphertext, ciphertextLen, aad, aadLen)` | Decrypt and authenticate |
| `quietly_aead_seal_random(out, outCap, outLen, key32, plaintext, plaintextLen, aad, aadLen)` | Encrypt with a fresh random nonce (prepended) |
| `quietly_aead_open_random(out, outCap, outLen, key32, sealed, sealedLen, aad, aadLen)` | Decrypt the random-nonce output |

### Sessions (opaque handles)

| Function | Description |
|---|---|
| `quietly_session_initiate(keys, bundle, plaintext, …) → handle` | Establish as initiator; writes the initial message |
| `quietly_session_respond(keys, spk, otpk, expectedIKDH, expectedIKSig, initial, …) → handle` | Establish as responder; writes the first plaintext. Fails unless the initial message carries exactly the expected (registered) identity keys of the claimed sender |
| `quietly_initial_message_identity(initial, …, outIKDH32, outIKSig32, outSPKID, outOTPKID)` | Parse an initial message's (untrusted) initiator keys and prekey ids, without key agreement |
| `quietly_session_encrypt(handle, plaintext, …)` | Encrypt → normal-message wire bytes |
| `quietly_session_decrypt(handle, msg, …)` | Decrypt a normal-message wire frame |
| `quietly_session_export(handle, out, outCap, outLen)` | Serialize the session (incl. skipped keys + peer identity) into an opaque blob |
| `quietly_session_import(blob, blobLen) → handle` | Validate a blob and create an independent session; `0` on any failure |
| `quietly_session_peer_identity(handle, outIKDH32, outIKSig32)` | Write the peer device's identity public keys (both roles) |
| `quietly_session_export_max_bytes()` | Fixed upper bound on an export blob, for one-shot buffer allocation |
| `quietly_session_free(handle)` | Release a session (wipes keys; safe to call twice) |
| `quietly_bundle_verify(ikSig, ikDH, binding, spkID, spk, spkSig)` | Verify a bundle's signatures |
| `quietly_identity_binding_sign(sigPriv, dhPub, out)` | Sign the identity binding |
| `quietly_signed_prekey_sign(sigPriv, spkID, spkPub, out)` | Sign a signed prekey |
| `quietly_seal_sender(…, inner, …)` | Seal a ratchet message for a recipient |
| `quietly_open_sender(…, blob, …)` | Open a sealed blob → sender + inner |
| `quietly_safety_number(userIDa, ikDHa, ikSiga, userIDb, ikDHb, ikSigb, …)` | Combined safety number |
| `quietly_pad_payload(plaintext, plaintextLen, kind, out, outCap, outLen)` | Pad app content to a §16 size bucket (`kind`: 0 = normal, 1 = initial) |
| `quietly_unpad_payload(padded, paddedLen, out, outCap, outLen)` | Reverse `quietly_pad_payload` |

### Request authentication (§5) and proof of work (§4)

| Function | Description |
|---|---|
| `quietly_auth_nonce(out, outCap, outLen)` | Fresh base64url nonce for `X-Quietly-Nonce` |
| `quietly_auth_body_hash(body, bodyLen, out)` | 64 hex chars: `SHA-256(body)` |
| `quietly_auth_canonical_string(method, path, ts, nonce, body, out, outCap, outLen)` | The §5.1 canonical request string |
| `quietly_auth_sign_request(priv64, method, path, ts, nonce, body, out64)` | Raw Ed25519 signature over the canonical string |
| `quietly_pow_solve(username, ts, difficulty, outNonce)` | Solve the §4 proof of work (refuses difficulty above 32; the search is bounded) |
| `quietly_pow_verify(username, timestampMS, nonce, difficulty)` | Verify a proof of work |

### Session lifecycle (client contract)

Keep exactly **one live session per peer device**, keyed on
`(user_id, device_id)`, and deduplicate incoming envelopes on their `id`.
Never call `quietly_session_respond` twice for the same initial envelope: a
second responder session for the same peer forks the ratchet and strands
everything the first session produces (PROTOCOL.md §8.3). The session registry
holds at most 1024 live sessions; the oldest is evicted (and wiped) beyond
that, and handles are opaque and randomly masked.

**Verify the sender before responding.** The sealed-sender layer does not
authenticate the sender (PROTOCOL.md §10.4): `sender_user_id` and
`sender_device_id` are whatever the sealer wrote. For an initial message:

1. `quietly_open_sender` → claimed sender + inner bytes.
2. `quietly_initial_message_identity` → the initiator keys the message carries
   and the prekey ids it used.
3. Resolve the claimed sender device's registered `identity_key_dh` /
   `identity_key_sig` (directory lookup, then your TOFU pin store).
4. `quietly_session_respond(..., expectedIKDH, expectedIKSig, ...)` — it fails
   if the message carries any other keys. If the directory keys differ from a
   pinned contact's keys, surface an identity change and do not establish the
   session silently.

**Replay of initial messages.** A server can redeliver an initial message
under a new envelope `id`. If it used no one-time prekey, or the one-time
prekey is still retained for the §7.2.1 idempotency window, it will decrypt
again. Keep a set of `SHA-256(EK_A)` (bytes 66..98 of the initial message) for
every accepted initial message, for at least `spk_rotation_days +
spk_grace_days`, and drop repeats before calling `quietly_session_respond`.

Calls against one handle are serialized by the library: `quietly_session_free`
and registry eviction wait for an in-flight encrypt/decrypt on the same handle
before wiping it, so releasing a handle from another thread cannot tear a live
operation. Different handles are independent.

Sessions are **persistable** (TASK-003 P1): after every operation that mutates
a session (`initiate`/`respond`/`encrypt`/`decrypt`) the client exports it with
`quietly_session_export`, stores the blob only inside its encrypted database,
and re-imports with `quietly_session_import` when the session is needed again
(for example after an app restart or a registry eviction). The registry cap is
therefore an eviction policy, not a correctness limit. The blob is checksummed
but **not encrypted** — it contains secret key material, so confidentiality is
the client's job. Details and exact failure semantics: `ffi/README.md`.

## Security notes

- Secrets are plain Go `[]byte` values. The `protocol` package zeroizes DH
  outputs, ephemeral keys, and derived keys as they go out of scope, but this is
  best-effort: the Go runtime may move or copy a slice, so it is not a hard
  guarantee that no copy remains in memory.
- There is no `mlock` and no fork-safety: a forked child inherits session key
  material, and process memory dumps are not scrubbed of best-effort-wiped
  secrets. Treat the host process as trusted.
- X25519 rejects low-order public keys (`crypto/ecdh` returns an error), which mitigates small-subgroup attacks during X3DH.
- All randomness comes from `crypto/rand` (the OS CSPRNG).
- The protocol logic is covered by known-answer test vectors (X3DH, the ratchet
  KDF chain) generated against an independent reference implementation, plus
  property tests for forward secrecy, post-compromise security, and out-of-order
  delivery.

## License

AGPL-3.0 — see [LICENSE](./LICENSE).
