# RustCrypto ML-KEM interoperability oracle

This is a test-only tool. It is not linked into Postlock and does not affect
the production encryption implementation.

The tool uses RustCrypto `ml-kem` 0.3.4 to reconstruct ML-KEM-1024 keypairs
from the same 64-byte FIPS 203 `d || z` seeds used by the Go and browser tests.
It rejects any vector for which its derived 1,568-byte encapsulation key
differs from the Go implementation, then writes the verified vectors for the
JavaScript and Go test suites to consume independently.

The CI workflow runs the oracle between Go vector generation and the browser
interop suite, then asks Go to validate the RustCrypto vectors again.

RustCrypto's crate documentation explicitly states that the implementation
has not been independently audited. This oracle therefore provides
implementation diversity and interoperability coverage, not a cryptographic
audit or a FIPS validation claim.
