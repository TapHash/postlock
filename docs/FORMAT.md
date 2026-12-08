# Postlock file format

A Postlock file (`.plk`) is two independent encryption layers:

```
PLK1 outer layer ( age v1 inner layer ( plaintext ) )
```

- **Inner layer:** a standard [age v1](https://age-encryption.org/v1) file. Key mode uses age's
  hybrid `mlkem768x25519` recipient (X-Wing: ML-KEM-768 + X25519); password mode uses age's
  `scrypt` recipient (N = 2^18). Payload: ChaCha20-Poly1305 STREAM, 64 KiB chunks.
- **Outer layer (PLK1, this document):** ML-KEM-1024 or Argon2id, AES-256-GCM STREAM, a 256-bit
  file key. All new code, built from standard primitives, structured like age.

Each layer has its **own random file key**, and in key mode its **own key pair**. Nothing in
one layer helps decrypt the other. The outer layer is decrypted first and its output is the
complete inner age file.

Reference implementations: `desktop/internal/plk` (Go) and `web/public/assets/plk.js`
(JavaScript). Both are tested against each other byte for byte (`web/test/vectors`).

## Notation

- `||` is concatenation. Integers are big-endian.
- `HKDF(ikm, salt, info)` is HKDF-SHA-512 (RFC 5869) with 32 bytes of output. A missing salt
  is the RFC default (64 zero bytes).
- `AEAD(k, n, m, aad)` is AES-256-GCM with a 12-byte nonce and 16-byte tag; output `ct || tag`.
- `ZERO` is 12 zero bytes. Wrapping keys are single-use (fresh salt or fresh KEM
  encapsulation for every file), so a zero nonce is safe for them.

## Header

```
magic      8 bytes   "POSTLOCK"
version    1 byte    0x01
kind       1 byte    0x01 = password, 0x02 = keys, 0x03 = dual-factor
body       see below
mac        32 bytes  HMAC-SHA-512(HKDF(file_key, -, "postlock/v1 header"), magic..body)[:32]
salt       32 bytes  payload salt, random
```

### kind 0x01: password

```
memory     4 bytes   Argon2id memory in KiB   (writers: 262144 = 256 MiB)
time       1 byte    Argon2id passes          (writers: 3)
lanes      1 byte    Argon2id parallelism     (writers: 4)
a_salt     32 bytes  random
wrapped    48 bytes  AEAD(kek, ZERO, file_key, aad = magic..a_salt)
```

`kek = Argon2id(password UTF-8, a_salt, time, memory, lanes, 32 bytes)` (RFC 9106, version 0x13).

Readers reject `lanes` outside 1..4, `time` outside 1..3, and `memory` above 256 MiB or below
`8 × lanes`, before doing any work. A password file has exactly one wrapped key. Official Postlock
writers use 256 MiB, 3 passes and 4 lanes; larger non-standard PLK1 profiles are rejected to bound
resource use. The inner age password stanza is limited to scrypt work factor 2^18, matching the
Postlock writer.

### kind 0x02: keys

```
count      1 byte    number of recipients, 1..16
count ×:
  ct       1568 bytes  ML-KEM-1024 ciphertext (FIPS 203)
  wrapped  48 bytes    AEAD(kek, ZERO, file_key, aad = magic..count || ct)
```

`(shared, ct) = ML-KEM-1024.Encaps(ek)`, `kek = HKDF(shared, -, "postlock/v1 mlkem1024")`.

Readers try every stanza with every key they hold. ML-KEM decapsulation never fails (implicit
rejection); a wrong key shows up as an AEAD failure. There are no key identifiers, so a file
doesn't reveal who it's for.

After finding `file_key`, readers **must** verify `mac` (constant time) before using the payload.

### kind 0x03: dual-factor

The outer header has the same body as kind 0x02 and is wrapped to one or more ML-KEM-1024
recipients. The inner age file must contain exactly one scrypt recipient (N = 2^18).

- The matching Postlock private key opens the outer PLK1 layer.
- A separate second-factor password opens the inner age layer.
- Both are required. The password is not used to wrap the outer file key.
- The X-Wing half of the Postlock public key is not used in this profile.

The writer marks the outer header as `0x03`; readers reject a dual-factor file whose inner age
header is not exactly one scrypt recipient. Older Postlock versions that do not recognize
`0x03` cannot open these new files. Existing `0x01` and `0x02` files remain unchanged.


## Payload

`payload_key = HKDF(file_key, salt, "postlock/v1 payload")`.

The plaintext (the inner age file) is split into 64 KiB chunks; every chunk except the last is
exactly 65,536 bytes. Chunk `i` is `AEAD(payload_key, nonce_i, chunk_i, -)` with

```
nonce_i = i as 11-byte big-endian || last_flag (0x01 for the final chunk, else 0x00)
```

This is the STREAM construction (same as age's payload). The final chunk may be shorter, and
may be empty only if it's the only chunk. A reader must detect the final chunk by reaching
end of input, and must reject: a final chunk that fails with the last flag, an empty final
chunk after other chunks, and any data after the final chunk. This makes truncation,
reordering and extension detectable.

## Keys

A Postlock key pair is two pairs:

| Layer | Algorithm | Private | Public |
|---|---|---|---|
| outer | ML-KEM-1024 | 64-byte seed `d || z` (FIPS 203) | 1,568-byte encapsulation key |
| inner | X-Wing via age | `AGE-SECRET-KEY-PQ-1…` | `age1pq1…` |

Text encodings (`b64u` is base64url without padding, `sum(p, x)` is `SHA-256(p || x)[:4]`):

```
secret line:  "POSTLOCK-SECRET-KEY-1" || b64u(seed || sum("POSTLOCK-SECRET-KEY-1", seed))
public key:   "plk1" || b64u(payload || sum("plk1", payload)),  payload = ek || "age1pq1…" (ASCII)
```

A key file contains one `AGE-SECRET-KEY-PQ-1…` line and one `POSTLOCK-SECRET-KEY-1…` line
(lines starting with `#` are comments). The ML-KEM value is the 64-byte FIPS 203 seed
`d || z`, not the expanded decapsulation-key encoding; Go's `crypto/mlkem` regenerates
the expanded key when the identity is loaded.

The 4-byte checksum detects accidental damage and copy/paste mistakes only. It is not a
cryptographic authenticator and does not make an unsealed key file safe to share or store.
Postlock stores the key-file text locked with the user's passphrase: the key file itself is a
Postlock password file, armored.

## Armor

For text channels, a Postlock file can be armored:

```
-----BEGIN POSTLOCK MESSAGE-----
<standard base64 with padding, 64 characters per line, last line may be shorter>
-----END POSTLOCK MESSAGE-----
```

Readers accept surrounding whitespace and CRLF line endings, but require canonical base64.

## Why two layers

- **Independent access factors are available.** Key mode requires ML-KEM-1024 and
  X-Wing. Password mode uses one password for both layers. Dual-Factor mode requires a
  Postlock private key for the outer layer and a separate password for the inner layer.
- **Cipher diversity.** AES-256-GCM outside, ChaCha20-Poly1305 inside.
- **Defense against implementation bugs.** The outer layer is new code; the inner layer is
  age's mature implementations. A flaw in the outer layer still leaves the inner layer, with its
  own independent keys, intact.
- **Security margin.** 256-bit outer keys keep 128-bit security even against Grover's
  algorithm, and ML-KEM-1024 is NIST category 5 (the level of AES-256).

The cost is speed and size: two passes of encryption and about 3.4 KB of headers for
a single key recipient. Password-only mode runs Argon2id and scrypt, but because the same
password is used for both layers, a guess can be checked at the outer layer; the KDF costs do
not add. Dual-Factor mode runs scrypt only after the outer key has been opened.
