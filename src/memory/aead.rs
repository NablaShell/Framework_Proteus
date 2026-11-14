// Copyright (C) 2026 NablaShell. All rights reserved.
// Licensed under the Functional Source License, Version 1.1, ALv2 Future License.
// See LICENSE file for details.

//! Прямые AEAD-операции (шифрование/расшифровка) для скриптовых движков.
//!
//! Алгоритмы и правила разбора имён переиспользуются из
//! [`crate::memory::bruteforce::AeadAlgorithm`], чтобы Lua API и DAG-шаг
//! `bruteforce_aead` принимали одинаковые имена шифров.
//! Шифртекст в обеих функциях хранится вместе с 16-байтным тегом.

use crate::error::{FrameworkError, Result};
use crate::memory::bruteforce::AeadAlgorithm;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce as AesNonce};
use chacha20poly1305::{
    ChaCha20Poly1305, Nonce as ChaChaNonce, XChaCha20Poly1305, XNonce as XChaChaNonce,
};

/// Длина тега Poly1305/GCM.
pub const AEAD_TAG_LEN: usize = 16;

fn validate_key_and_nonce(algorithm: AeadAlgorithm, key: &[u8], nonce: &[u8]) -> Result<()> {
    if !algorithm.is_key_size_supported(key.len()) {
        return Err(FrameworkError::CryptoError(format!(
            "{} requires a {}-byte key, got {} bytes",
            algorithm.name(),
            algorithm.default_key_size(),
            key.len()
        )));
    }

    if nonce.len() != algorithm.nonce_len() {
        return Err(FrameworkError::CryptoError(format!(
            "{} requires a {}-byte nonce, got {} bytes",
            algorithm.name(),
            algorithm.nonce_len(),
            nonce.len()
        )));
    }

    Ok(())
}

/// Шифрует `plaintext` и возвращает `ciphertext || tag`.
pub fn encrypt(
    algorithm: AeadAlgorithm,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    validate_key_and_nonce(algorithm, key, nonce)?;

    let payload = Payload {
        msg: plaintext,
        aad,
    };

    let result = match algorithm {
        AeadAlgorithm::ChaCha20Poly1305 => {
            let cipher = ChaCha20Poly1305::new_from_slice(key).map_err(|_| {
                FrameworkError::CryptoError("Invalid ChaCha20-Poly1305 key".to_string())
            })?;
            cipher.encrypt(ChaChaNonce::from_slice(nonce), payload)
        }
        AeadAlgorithm::XChaCha20Poly1305 => {
            let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| {
                FrameworkError::CryptoError("Invalid XChaCha20-Poly1305 key".to_string())
            })?;
            cipher.encrypt(XChaChaNonce::from_slice(nonce), payload)
        }
        AeadAlgorithm::Aes128Gcm => {
            let cipher = Aes128Gcm::new_from_slice(key).map_err(|_| {
                FrameworkError::CryptoError("Invalid AES-128-GCM key".to_string())
            })?;
            cipher.encrypt(AesNonce::from_slice(nonce), payload)
        }
        AeadAlgorithm::Aes256Gcm => {
            let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| {
                FrameworkError::CryptoError("Invalid AES-256-GCM key".to_string())
            })?;
            cipher.encrypt(AesNonce::from_slice(nonce), payload)
        }
    };

    result.map_err(|_| {
        FrameworkError::CryptoError("AEAD encryption failed".to_string())
    })
}

/// Расшифровывает `ciphertext || tag`, проверяя тег аутентификации.
///
/// При неверном ключе, nonce, AAD или повреждённом шифртексте возвращается
/// [`FrameworkError::CryptoError`], а не паника.
pub fn decrypt(
    algorithm: AeadAlgorithm,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    validate_key_and_nonce(algorithm, key, nonce)?;

    if ciphertext.len() < AEAD_TAG_LEN {
        return Err(FrameworkError::CryptoError(format!(
            "Ciphertext must include a {}-byte AEAD tag (got {} bytes)",
            AEAD_TAG_LEN,
            ciphertext.len()
        )));
    }

    let payload = Payload {
        msg: ciphertext,
        aad,
    };

    let result = match algorithm {
        AeadAlgorithm::ChaCha20Poly1305 => {
            let cipher = ChaCha20Poly1305::new_from_slice(key).map_err(|_| {
                FrameworkError::CryptoError("Invalid ChaCha20-Poly1305 key".to_string())
            })?;
            cipher.decrypt(ChaChaNonce::from_slice(nonce), payload)
        }
        AeadAlgorithm::XChaCha20Poly1305 => {
            let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| {
                FrameworkError::CryptoError("Invalid XChaCha20-Poly1305 key".to_string())
            })?;
            cipher.decrypt(XChaChaNonce::from_slice(nonce), payload)
        }
        AeadAlgorithm::Aes128Gcm => {
            let cipher = Aes128Gcm::new_from_slice(key).map_err(|_| {
                FrameworkError::CryptoError("Invalid AES-128-GCM key".to_string())
            })?;
            cipher.decrypt(AesNonce::from_slice(nonce), payload)
        }
        AeadAlgorithm::Aes256Gcm => {
            let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| {
                FrameworkError::CryptoError("Invalid AES-256-GCM key".to_string())
            })?;
            cipher.decrypt(AesNonce::from_slice(nonce), payload)
        }
    };

    result.map_err(|_| {
        FrameworkError::CryptoError(
            "AEAD authentication failed: invalid key/nonce/AAD or corrupted ciphertext"
                .to_string(),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(algorithm: AeadAlgorithm) -> Vec<u8> {
        (0..algorithm.default_key_size())
            .map(|index| index as u8)
            .collect()
    }

    #[test]
    fn roundtrip_supported_algorithms() {
        for algorithm in [
            AeadAlgorithm::ChaCha20Poly1305,
            AeadAlgorithm::XChaCha20Poly1305,
            AeadAlgorithm::Aes128Gcm,
            AeadAlgorithm::Aes256Gcm,
        ] {
            let key = key(algorithm);
            let nonce = vec![0x5a; algorithm.nonce_len()];
            let plaintext = b"binary\x00payload\xff".to_vec();

            let ciphertext = encrypt(algorithm, &key, &nonce, b"aad", &plaintext)
                .expect("encryption should succeed");
            assert_eq!(ciphertext.len(), plaintext.len() + AEAD_TAG_LEN);

            let decrypted = decrypt(algorithm, &key, &nonce, b"aad", &ciphertext)
                .expect("decryption should succeed");
            assert_eq!(decrypted, plaintext);
        }
    }

    #[test]
    fn rejects_corrupted_tag() {
        let algorithm = AeadAlgorithm::ChaCha20Poly1305;
        let key = key(algorithm);
        let nonce = vec![7u8; algorithm.nonce_len()];

        let mut ciphertext =
            encrypt(algorithm, &key, &nonce, b"", b"secret").expect("encryption");
        let last = ciphertext.len() - 1;
        ciphertext[last] ^= 0xff;

        assert!(decrypt(algorithm, &key, &nonce, b"", &ciphertext).is_err());
    }
}
