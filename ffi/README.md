# FFI layer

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
```

The generated header (`dist/libquietly_crypto.h`) carries the exact
prototypes; see the repository `README.md` for every other function.
