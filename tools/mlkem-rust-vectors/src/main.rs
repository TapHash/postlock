use std::{env, error::Error, fs, io, path::PathBuf};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ml_kem::{DecapsulationKey1024, KeyExport, Seed};
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize, Serialize)]
struct SeedVector {
    seed: String,
    encapsulation_key: String,
}

fn run() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = env::args_os().collect();
    if args.len() != 3 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "usage: {} <go-seed-vectors.json> <rust-seed-vectors.json>",
                PathBuf::from(&args[0]).display()
            ),
        )
        .into());
    }

    let input = fs::read(&args[1])?;
    let vectors: Vec<SeedVector> = serde_json::from_slice(&input)?;
    if vectors.len() != 16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "expected 16 deterministic seed vectors, got {}",
                vectors.len()
            ),
        )
        .into());
    }

    let mut verified = Vec::with_capacity(vectors.len());
    for (index, vector) in vectors.iter().enumerate() {
        let seed_bytes = URL_SAFE_NO_PAD.decode(&vector.seed)?;
        let seed_array: [u8; 64] = seed_bytes.as_slice().try_into().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("vector {index}: ML-KEM seed must be exactly 64 bytes"),
            )
        })?;
        let seed: Seed = seed_array.into();

        // RustCrypto's seed-based key generation is a separate FIPS 203
        // implementation. The zeroize feature clears key material on drop.
        let decapsulation_key = DecapsulationKey1024::from_seed(seed);
        let exported_seed = decapsulation_key.to_bytes();
        if exported_seed.as_slice() != seed_bytes.as_slice() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("vector {index}: RustCrypto did not preserve the 64-byte seed"),
            )
            .into());
        }

        let encapsulation_key = decapsulation_key.encapsulation_key().to_bytes();
        if encapsulation_key.as_slice().len() != 1568 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("vector {index}: RustCrypto returned a non-1568-byte ML-KEM-1024 key"),
            )
            .into());
        }

        let encoded_public_key = URL_SAFE_NO_PAD.encode(encapsulation_key.as_slice());
        if encoded_public_key != vector.encapsulation_key {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "vector {index}: RustCrypto public key differs from the Go ML-KEM-1024 output"
                ),
            )
            .into());
        }

        verified.push(SeedVector {
            seed: vector.seed.clone(),
            encapsulation_key: encoded_public_key,
        });
    }

    let output = serde_json::to_vec_pretty(&verified)?;
    let mut output = output;
    output.push(b'\\n');
    fs::write(&args[2], output)?;
    println!(
        "RustCrypto ml-kem 0.3.4: verified {} ML-KEM-1024 seed/public-key vectors against Go",
        verified.len()
    );
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("ML-KEM Rust interoperability check failed: {error}");
        std::process::exit(1);
    }
}
