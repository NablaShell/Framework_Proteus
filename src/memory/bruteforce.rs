// Copyright (C) 2026 NablaShell. All rights reserved.
// Licensed under the Functional Source License, Version 1.1, ALv2 Future License.
// See LICENSE file for details.

//! Поиск ключа AEAD в дампе памяти.
//!
//! Модуль перебирает 32-байтные окна дампа и проверяет каждое окно как
//! кандидат в ключ ChaCha20-Poly1305 / AES-GCM. Проверка идёт по настоящему
//! AEAD-тегу, поэтому ложные срабатывания практически исключены (2^-128).
//! Перебор распараллелен через `rayon` и останавливается на первом совпадении.

use crate::error::{FrameworkError, Result};
use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce as AesNonce, Tag as AesTag};
use chacha20poly1305::{
    ChaCha20Poly1305, Nonce as ChaChaNonce, Tag as ChaChaTag, XChaCha20Poly1305,
    XNonce as XChaChaNonce,
};
use rayon::prelude::*;

const AEAD_TAG_LEN: usize = 16;

/// Поддерживаемые AEAD-алгоритмы.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AeadAlgorithm {
    ChaCha20Poly1305,
    XChaCha20Poly1305,
    Aes128Gcm,
    Aes256Gcm,
}

impl AeadAlgorithm {
    /// Разбирает имя алгоритма из параметра шага.
    ///
    /// Принимаются как «канонические» имена (`chacha20-poly1305`,
    /// `aes-256-gcm`), так и компактные варианты (`chacha20poly1305`,
    /// `aes256gcm`).
    pub fn parse(value: &str) -> Result<Self> {
        let normalized = value
            .trim()
            .to_ascii_lowercase()
            .replace([' ', '_'], "-");

        match normalized.as_str() {
            "chacha20-poly1305" | "chacha20poly1305" | "chacha20" => {
                Ok(Self::ChaCha20Poly1305)
            }
            "xchacha20-poly1305" | "xchacha20poly1305" | "xchacha20" => {
                Ok(Self::XChaCha20Poly1305)
            }
            "aes-128-gcm" | "aes128gcm" | "aes128-gcm" => Ok(Self::Aes128Gcm),
            "aes-256-gcm" | "aes256gcm" | "aes256-gcm" | "aes-gcm" => Ok(Self::Aes256Gcm),
            other => Err(FrameworkError::StepError(format!(
                "Unsupported AEAD cipher '{}'. Use chacha20-poly1305, xchacha20-poly1305 or aes-256-gcm",
                other
            ))),
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Self::ChaCha20Poly1305 => "chacha20-poly1305",
            Self::XChaCha20Poly1305 => "xchacha20-poly1305",
            Self::Aes128Gcm => "aes-128-gcm",
            Self::Aes256Gcm => "aes-256-gcm",
        }
    }

    /// Длина nonce для выбранного алгоритма.
    pub fn nonce_len(&self) -> usize {
        match self {
            Self::XChaCha20Poly1305 => 24,
            _ => 12,
        }
    }

    /// Разрешённые размеры ключа.
    pub fn is_key_size_supported(&self, key_size: usize) -> bool {
        match self {
            Self::Aes128Gcm => key_size == 16,
            Self::Aes256Gcm => key_size == 32,
            Self::ChaCha20Poly1305 | Self::XChaCha20Poly1305 => key_size == 32,
        }
    }

    pub fn default_key_size(&self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            _ => 32,
        }
    }
}

/// Параметры перебора, не зависящие от источника байтов.
#[derive(Debug, Clone)]
pub struct BruteforceJob {
    pub algorithm: AeadAlgorithm,
    pub key_size: usize,
    /// Шаг скользящего окна: 8 по умолчанию, 1 — все позиции.
    pub stride: usize,
    /// Минимальное число уникальных байт в окне (быстрый предфильтр).
    pub min_unique_bytes: usize,
    pub nonce: Vec<u8>,
    /// Шифртекст вместе с 16-байтным тегом.
    pub ciphertext: Vec<u8>,
    pub aad: Vec<u8>,
    /// Необязательный ожидаемый plaintext для дополнительной проверки.
    pub expected_plaintext: Option<Vec<u8>>,
}

impl BruteforceJob {
    pub fn validate(&self) -> Result<()> {
        if self.key_size == 0 {
            return Err(FrameworkError::StepError(
                "AEAD key_size must be greater than zero".to_string(),
            ));
        }
        if !self.algorithm.is_key_size_supported(self.key_size) {
            return Err(FrameworkError::StepError(format!(
                "key_size {} is not supported by {}",
                self.key_size,
                self.algorithm.name()
            )));
        }
        if self.stride == 0 {
            return Err(FrameworkError::StepError(
                "AEAD stride/window_step must be greater than zero".to_string(),
            ));
        }
        if self.nonce.len() != self.algorithm.nonce_len() {
            return Err(FrameworkError::StepError(format!(
                "{} requires a {}-byte nonce, got {} bytes",
                self.algorithm.name(),
                self.algorithm.nonce_len(),
                self.nonce.len()
            )));
        }
        if self.ciphertext.len() < AEAD_TAG_LEN {
            return Err(FrameworkError::StepError(format!(
                "Ciphertext must include a {}-byte AEAD tag (got {} bytes)",
                AEAD_TAG_LEN,
                self.ciphertext.len()
            )));
        }
        Ok(())
    }
}

/// Найденный ключ и его позиция в дампе.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyMatch {
    pub offset: usize,
    pub key: Vec<u8>,
}

impl KeyMatch {
    pub fn key_hex(&self) -> String {
        hex::encode(&self.key)
    }
}

/// Перебирает `key_size`-байтные окна в срезе и возвращает первое окно,
/// которое успешно расшифровывает проверочный блок.
///
/// `find_any` в rayon останавливает остальные потоки, как только один из них
/// нашёл совпадение, поэтому после успеха перебор не продолжается.
pub fn bruteforce_key_in_slice(data: &[u8], job: &BruteforceJob) -> Result<Option<KeyMatch>> {
    job.validate()?;

    if data.len() < job.key_size {
        return Ok(None);
    }

    let windows = (data.len() - job.key_size) / job.stride + 1;
    let ciphertext_len = job.ciphertext.len() - AEAD_TAG_LEN;

    let found = (0..windows)
        .into_par_iter()
        .map_init(
            || vec![0u8; ciphertext_len],
            |plaintext, window_index| {
                let offset = window_index * job.stride;
                let key = &data[offset..offset + job.key_size];

                if unique_byte_count(key) < job.min_unique_bytes {
                    return None;
                }

                if try_key(job, key, plaintext) {
                    Some(offset)
                } else {
                    None
                }
            },
        )
        .find_any(|candidate| candidate.is_some())
        .flatten();

    let Some(found) = found else {
        return Ok(None);
    };

    Ok(Some(KeyMatch {
        offset: found,
        key: data[found..found + job.key_size].to_vec(),
    }))
}

/// Проверяет одно окно как ключ. Возвращает `true` только при валидном теге
/// (и совпадении с ожидаемым plaintext, если он задан).
fn try_key(job: &BruteforceJob, key: &[u8], plaintext: &mut [u8]) -> bool {
    let (ciphertext, tag) = job.ciphertext.split_at(job.ciphertext.len() - AEAD_TAG_LEN);
    plaintext.copy_from_slice(ciphertext);

    let valid = match job.algorithm {
        AeadAlgorithm::ChaCha20Poly1305 => {
            let Ok(cipher) = ChaCha20Poly1305::new_from_slice(key) else {
                return false;
            };
            let nonce = ChaChaNonce::from_slice(&job.nonce);
            let tag = ChaChaTag::from_slice(tag);
            cipher
                .decrypt_in_place_detached(nonce, &job.aad, plaintext, tag)
                .is_ok()
        }
        AeadAlgorithm::XChaCha20Poly1305 => {
            let Ok(cipher) = XChaCha20Poly1305::new_from_slice(key) else {
                return false;
            };
            let nonce = XChaChaNonce::from_slice(&job.nonce);
            let tag = ChaChaTag::from_slice(tag);
            cipher
                .decrypt_in_place_detached(nonce, &job.aad, plaintext, tag)
                .is_ok()
        }
        AeadAlgorithm::Aes128Gcm => {
            let Ok(cipher) = Aes128Gcm::new_from_slice(key) else {
                return false;
            };
            let nonce = AesNonce::from_slice(&job.nonce);
            let tag = AesTag::from_slice(tag);
            cipher
                .decrypt_in_place_detached(nonce, &job.aad, plaintext, tag)
                .is_ok()
        }
        AeadAlgorithm::Aes256Gcm => {
            let Ok(cipher) = Aes256Gcm::new_from_slice(key) else {
                return false;
            };
            let nonce = AesNonce::from_slice(&job.nonce);
            let tag = AesTag::from_slice(tag);
            cipher
                .decrypt_in_place_detached(nonce, &job.aad, plaintext, tag)
                .is_ok()
        }
    };

    if !valid {
        return false;
    }

    match &job.expected_plaintext {
        Some(expected) => plaintext == expected.as_slice(),
        None => true,
    }
}

/// Считает количество уникальных байт в окне через 256-битный bitset.
fn unique_byte_count(window: &[u8]) -> usize {
    let mut bits = [0u64; 4];
    for &byte in window {
        bits[(byte >> 6) as usize] |= 1u64 << (byte & 63);
    }
    bits.iter().map(|word| word.count_ones() as usize).sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unique_byte_count_works() {
        assert_eq!(unique_byte_count(&[0; 32]), 1);
        assert_eq!(unique_byte_count(&[1, 2, 3, 4]), 4);
        let all: Vec<u8> = (0..32).collect();
        assert_eq!(unique_byte_count(&all), 32);
    }

    #[test]
    fn parses_algorithm_aliases() {
        assert_eq!(
            AeadAlgorithm::parse("chacha20-poly1305").unwrap(),
            AeadAlgorithm::ChaCha20Poly1305
        );
        assert_eq!(
            AeadAlgorithm::parse("AES256GCM").unwrap(),
            AeadAlgorithm::Aes256Gcm
        );
        assert_eq!(
            AeadAlgorithm::parse("xchacha20poly1305").unwrap(),
            AeadAlgorithm::XChaCha20Poly1305
        );
    }

    #[test]
    fn rejects_bad_key_size() {
        let job = BruteforceJob {
            algorithm: AeadAlgorithm::ChaCha20Poly1305,
            key_size: 16,
            stride: 1,
            min_unique_bytes: 0,
            nonce: vec![0u8; 12],
            ciphertext: vec![0u8; 16],
            aad: Vec::new(),
            expected_plaintext: None,
        };
        assert!(job.validate().is_err());
    }
}
