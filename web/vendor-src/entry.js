// Everything the web app takes from npm, exposed as the global `pqlib`.
// Only what's listed here ends up in the bundle.

// Inner layer: the age file format (typage, by age's author).
export { Encrypter, Decrypter, generateHybridIdentity, identityToRecipient } from "age-encryption";

// Outer layer primitives (noble: audited, dependency-free).
export { ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
export { argon2idAsync } from "@noble/hashes/argon2.js";
export { hkdf } from "@noble/hashes/hkdf.js";
export { hmac } from "@noble/hashes/hmac.js";
export { sha256, sha512 } from "@noble/hashes/sha2.js";
export { base64, base64urlnopad } from "@scure/base";
