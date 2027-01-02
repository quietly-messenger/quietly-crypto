# FFI layer

**Protocol v2 has its own interface: see [V2.md](./V2.md).** The sections about sessions below are about v1. Building and the Android artifacts are the same for both.

`ffi/` is the C ABI of `quietly-crypto`, compiled to a shared library
(`dist/libquietly_crypto.so` / `.dll` / `.dylib`) plus a generated C header.
The Flutter client binds it with `dart:ffi`; the full function reference lives
in the repository `README.md` ("C API reference"). This file documents the
session-handle layer and the persistence contract the client is built against.

## Conventions

- Byte buffers are **caller-owned**: functions write into caller-provided
  buffers and return `0` on success, `-1` on error. Predicates return `1`/`0`.
- Sessions are exposed as opaque `uint64_t` handles: Go owns the session
  objects and their keys, and no Go pointer crosses the ABI. Handle `0` is
  never valid.
- Inputs are bounds-checked and copied into Go memory; a nil pointer, a
  negative length, or an absurd length is a clean error, never a panic.
- The library never panics across the ABI boundary.

## Session persistence (TASK-003 P1)

| Function | Semantics |
|---|---|
| `int quietly_session_export(handle, uchar *out, int outCap, int *outLen)` | Writes an opaque, self-contained, versioned blob. `0` = ok, `-1` = error (unknown handle, buffer too small, or a session that is not persistable). Does **not** free or mutate the session. |
| `uint64_t quietly_session_import(const uchar *blob, int blobLen)` | New independent handle, or `0` on **any** validation failure (bad version, bad framing, oversized, bad checksum). Never panics on garbage. Failure leaves no state behind; the internal temp copy of the blob is zeroized. |
| `int quietly_session_peer_identity(handle, uchar *outIKDH32, uchar *outIKSig32)` | Writes the peer device's identity public keys (32 bytes each). `0` = ok, `-1` = unknown handle. Works for sessions created by **both** `initiate` and `respond`. |
| `int quietly_session_export_max_bytes(void)` | Fixed upper bound on any exported blob, so the caller allocates one output buffer up front (currently ~400 KiB; exact value depends only on the library version). |

### Client contract

- **Export after every operation that mutates a session**: `initiate`,
  `respond`, `encrypt`, `decrypt`. Store the blob **only inside the encrypted
  local database** (SQLCipher) — it is checksummed for corruption detection,
  but it is *not encrypted*: it contains root keys, chain keys, the ratchet
  private key, and skipped message keys.
- **Re-import on demand** (after a restart, or after the process dropped a
  handle). Import returns a fresh session; the caller may wipe its copy of the
  blob immediately afterwards.
- **Treat any import failure as corruption**: do not retry, discard the blob.
- **The blob is opaque**: never parse, patch, or rely on its layout; store and
  return it as-is. Only the checksum is verified by the library.
- The registry holds at most 1024 live sessions and evicts the oldest beyond
  that; because sessions are persistable, that cap is an eviction policy, not
  a correctness limit.
- An export failure (other than unknown handle / undersized buffer) means the
  session state has grown past what a blob can carry — reachable only under
  sustained adversarial out-of-order delivery (see `protocol.Export`). Treat
  the session as one to reset, per `PROTOCOL.md` §9.4.

### Blob properties

- Versioned: the first byte is a format version; unknown versions fail import.
- Self-contained: associated data, root key, ratchet keypair, chain keys,
  counters, the skipped-message-key store with its chain order, and the peer
  identity keys — enough to resume encrypt/decrypt exactly.
- Integrity-protected: a SHA-256 trailer over the preceding bytes, verified on
  import before any state is built.
- Not confidential: see the client contract above.

## Building

```sh
make build        # host OS → dist/
make all          # linux + windows
make build-android  # all three Android ABIs → dist/android/ (needs the NDK)
make android-check  # verify the Android artifacts
make android        # alias for build-android
```

The generated header (`dist/libquietly_crypto.h`) carries the exact
prototypes; see the repository `README.md` for every other function.

### Android (TASK-004 R1)

`make build-android` cross-compiles with the Android NDK — pinned to **r28c
(`28.2.13676358`), API 26** (`NDK_VERSION` in the Makefile; CI installs exactly
this version) — and produces:

```
dist/android/
  libquietly_crypto.h              # the generated header (shared)
  COMMIT                           # `git rev-parse HEAD` of the built commit
  arm64-v8a/libquietly_crypto.so
  armeabi-v7a/libquietly_crypto.so
  x86_64/libquietly_crypto.so
```

`make android-check` is the machine verification, run on every build in CI:
each library is an ELF shared object of the right class and machine, every
`LOAD` segment is 16 KB aligned (`Align 0x4000`), the dynamic export surface
matches the generated header exactly, and the header/COMMIT files exist.

**Why 16 KB:** Play requires 16 KB page support for apps targeting
targetSdk 35+ (and 16 KB devices are shipping). For a `c-shared` library this
is an ELF property — the maximum page size the linker assumes — not a code
change; Go's runtime is ready (`go.mod`), and the Makefile passes
`-extldflags=-Wl,-z,max-page-size=16384`. Without the flag the binary links
mis-aligned and is silently wrong on 16 KB devices, which is exactly what
`android-check` catches.

**Consumption contract (Flutter/Dart):**

- Artifacts are consumed from a known commit: there are no versioned releases,
  so record `COMMIT` in the client repo (or vendor the artifacts) alongside the
  copy you ship.
- Copy each `libquietly_crypto.so` into the app's
  `android/app/src/main/jniLibs/<abi>/` directory (Flutter packages all three
  ABIs automatically) and load it with
  `DynamicLibrary.open('libquietly_crypto.so')`.
- At startup, call `quietly_version` and compare it with the version the
  client was built against; a mismatch means a stale artifact.
- Session persistence: re-export after **every** session-mutating call — see
  the client contract above (cross-linked deliberately: the Android artifacts
  and the export contract ship together).
