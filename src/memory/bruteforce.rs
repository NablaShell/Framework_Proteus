// Copyright (C) 2026 NablaShell. All rights reserved.
// Licensed under the Functional Source License, Version 1.1, ALv2 Future License.
// See LICENSE file for details.

//! Поиск ключа в дампе памяти.
//!
//! Модуль перебирает окна дампа и проверяет каждое окно как кандидат в ключ.
//! Для AEAD (ChaCha20-Poly1305 / AES-GCM) проверка идёт по настоящему тегу,
//! поэтому ложные срабатывания практически исключены (2^-128). Для блочных
//! режимов AES (ECB/CBC/CTR) тега нет — ключ проверяется по известному
//! plaintext-блоку.
//! Перебор распараллелен через `rayon` и останавливается на первом совпадении.

use crate::error::{FrameworkError, Result};
use crate::memory::blockcipher::{self, BlockCipherMode, AES_BLOCK_LEN};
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

/// Алгоритм, для которого перебирается ключ.
///
/// AEAD-режимы проверяются по тегу, блочные (AES-ECB/CBC/CTR) — по
/// известному plaintext, так как тега аутентификации у них нет.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAlgorithm {
    Aead(AeadAlgorithm),
    Block(BlockCipherMode),
}

impl KeyAlgorithm {
    pub fn parse(value: &str) -> Result<Self> {
        match AeadAlgorithm::parse(value) {
            Ok(algorithm) => Ok(Self::Aead(algorithm)),
            Err(aead_error) => match BlockCipherMode::parse(value) {
                Ok(mode) => Ok(Self::Block(mode)),
                Err(_) => Err(aead_error),
            },
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Self::Aead(algorithm) => algorithm.name(),
            Self::Block(mode) => mode.name(),
        }
    }

    /// Размер ключа по умолчанию для алгоритма.
    pub fn key_size(&self) -> usize {
        match self {
            Self::Aead(algorithm) => algorithm.default_key_size(),
            Self::Block(mode) => mode.key_size(),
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

/// Способ проверки ключа-кандидата.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyVerification {
    /// Проверка по AEAD-тегу.
    Aead,
    /// Проверка по известному plaintext (для блочных режимов без тега).
    KnownPlaintext,
    /// Поиск развёрнутого ключевого расписания AES: ключ можно найти без
    /// знания plaintext, если программа хранит round keys в памяти.
    KeySchedule,
}

/// Универсальные параметры перебора: AEAD по тегу, блочный шифр по
/// известному plaintext или ключевое расписание AES.
#[derive(Debug, Clone)]
pub struct KeySearchJob {
    pub algorithm: KeyAlgorithm,
    pub verification: KeyVerification,
    pub key_size: usize,
    /// Шаг скользящего окна: 8 по умолчанию, 1 — все позиции.
    pub stride: usize,
    /// Минимальное число уникальных байт в окне (быстрый предфильтр).
    pub min_unique_bytes: usize,
    /// Nonce для AEAD-режимов.
    pub nonce: Vec<u8>,
    /// IV/счётчик для CBC/CTR.
    pub iv: Vec<u8>,
    /// Шифртекст; для AEAD — вместе с 16-байтным тегом.
    pub ciphertext: Vec<u8>,
    pub aad: Vec<u8>,
    /// Ожидаемый plaintext. Обязателен для блочных режимов.
    pub expected_plaintext: Option<Vec<u8>>,
}

impl KeySearchJob {
    pub fn validate(&self) -> Result<()> {
        if self.key_size == 0 {
            return Err(FrameworkError::StepError(
                "key_size must be greater than zero".to_string(),
            ));
        }
        if self.stride == 0 {
            return Err(FrameworkError::StepError(
                "stride/window_step must be greater than zero".to_string(),
            ));
        }

        match self.verification {
            KeyVerification::KeySchedule => {
                if blockcipher::key_schedule_len(self.key_size) == 0 {
                    return Err(FrameworkError::StepError(format!(
                        "Key-schedule search supports only 16/24/32-byte AES keys, got {} bytes",
                        self.key_size
                    )));
                }
                match self.algorithm {
                    KeyAlgorithm::Aead(AeadAlgorithm::Aes128Gcm) if self.key_size != 16 => {
                        Err(FrameworkError::StepError(format!(
                            "aes-128-gcm requires a 16-byte key, got {}",
                            self.key_size
                        )))
                    }
                    KeyAlgorithm::Aead(AeadAlgorithm::Aes256Gcm) if self.key_size != 32 => {
                        Err(FrameworkError::StepError(format!(
                            "aes-256-gcm requires a 32-byte key, got {}",
                            self.key_size
                        )))
                    }
                    KeyAlgorithm::Aead(
                        AeadAlgorithm::ChaCha20Poly1305 | AeadAlgorithm::XChaCha20Poly1305,
                    ) => Err(FrameworkError::StepError(
                        "Key-schedule search is supported only for AES, not ChaCha20".to_string(),
                    )),
                    KeyAlgorithm::Block(mode) if self.key_size != mode.key_size() => {
                        Err(FrameworkError::StepError(format!(
                            "{} requires a {}-byte key, got key_size {}",
                            mode.name(),
                            mode.key_size(),
                            self.key_size
                        )))
                    }
                    _ => Ok(()),
                }
            }
            KeyVerification::Aead => {
                let KeyAlgorithm::Aead(algorithm) = self.algorithm else {
                    return Err(FrameworkError::StepError(
                        "AEAD verification requires an AEAD cipher (chacha20-poly1305 or aes-*-gcm)"
                            .to_string(),
                    ));
                };
                if !algorithm.is_key_size_supported(self.key_size) {
                    return Err(FrameworkError::StepError(format!(
                        "key_size {} is not supported by {}",
                        self.key_size,
                        algorithm.name()
                    )));
                }
                if self.nonce.len() != algorithm.nonce_len() {
                    return Err(FrameworkError::StepError(format!(
                        "{} requires a {}-byte nonce, got {} bytes",
                        algorithm.name(),
                        algorithm.nonce_len(),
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
            KeyVerification::KnownPlaintext => {
                let KeyAlgorithm::Block(mode) = self.algorithm else {
                    return Err(FrameworkError::StepError(
                        "Known-plaintext verification requires a block cipher (aes-128/192/256-ecb|cbc|ctr)"
                            .to_string(),
                    ));
                };
                if self.key_size != mode.key_size() {
                    return Err(FrameworkError::StepError(format!(
                        "{} requires a {}-byte key, got key_size {}",
                        mode.name(),
                        mode.key_size(),
                        self.key_size
                    )));
                }
                if mode.needs_iv() && self.iv.len() != AES_BLOCK_LEN {
                    return Err(FrameworkError::StepError(format!(
                        "{} requires a {}-byte iv, got {} bytes",
                        mode.name(),
                        AES_BLOCK_LEN,
                        self.iv.len()
                    )));
                }
                if self.ciphertext.is_empty() {
                    return Err(FrameworkError::StepError(
                        "Block cipher search requires a non-empty ciphertext".to_string(),
                    ));
                }
                if !mode.is_ctr() && !self.ciphertext.len().is_multiple_of(AES_BLOCK_LEN) {
                    return Err(FrameworkError::StepError(format!(
                        "{} requires ciphertext length to be a multiple of {}, got {}",
                        mode.name(),
                        AES_BLOCK_LEN,
                        self.ciphertext.len()
                    )));
                }
                match &self.expected_plaintext {
                    Some(expected) if expected.is_empty() => {
                        Err(FrameworkError::StepError(
                            "Known-plaintext search requires a non-empty expected plaintext"
                                .to_string(),
                        ))
                    }
                    Some(expected) if expected.len() > self.ciphertext.len() => {
                        Err(FrameworkError::StepError(format!(
                            "Expected plaintext ({} bytes) is longer than ciphertext ({} bytes)",
                            expected.len(),
                            self.ciphertext.len()
                        )))
                    }
                    Some(_) => Ok(()),
                    None => Err(FrameworkError::StepError(format!(
                        "{} has no authentication tag: 'expected_plaintext' (or 'expected_plaintext_hex') is required",
                        mode.name()
                    ))),
                }
            }
        }
    }

    /// Сколько байт нужно накрыть одним окном перебора.
    pub fn window_span(&self) -> usize {
        match self.verification {
            KeyVerification::KeySchedule => blockcipher::key_schedule_len(self.key_size),
            _ => self.key_size,
        }
    }

    /// Сколько байт plaintext достаточно расшифровать для проверки окна.
    fn plaintext_scratch_len(&self) -> usize {
        match self.verification {
            KeyVerification::KeySchedule => 0,
            KeyVerification::Aead => self.ciphertext.len().saturating_sub(AEAD_TAG_LEN),
            KeyVerification::KnownPlaintext => {
                let KeyAlgorithm::Block(mode) = self.algorithm else {
                    return 0;
                };
                let want = self
                    .expected_plaintext
                    .as_ref()
                    .map_or(0, |expected| expected.len())
                    .min(self.ciphertext.len());

                if mode.is_ctr() {
                    want
                } else {
                    want.div_ceil(AES_BLOCK_LEN) * AES_BLOCK_LEN
                }
            }
        }
    }

    /// Проверяет один ключ-кандидат, начинающийся по смещению `offset`.
    /// `plaintext` — переиспользуемый буфер длиной
    /// [`KeySearchJob::plaintext_scratch_len`].
    fn verify_candidate(&self, data: &[u8], offset: usize, plaintext: &mut [u8]) -> bool {
        if self.verification == KeyVerification::KeySchedule {
            let span = self.window_span();
            let Some(end) = offset.checked_add(span) else {
                return false;
            };
            if end > data.len() {
                return false;
            }
            return blockcipher::key_from_schedule(&data[offset..end], self.key_size).is_some();
        }

        let key = &data[offset..offset + self.key_size];

        match (self.verification, self.algorithm) {
            (KeyVerification::Aead, KeyAlgorithm::Aead(algorithm)) => {
                let ciphertext_len = self.ciphertext.len() - AEAD_TAG_LEN;
                let (ciphertext, tag) = self.ciphertext.split_at(ciphertext_len);
                if plaintext.len() != ciphertext_len {
                    return false;
                }
                plaintext.copy_from_slice(ciphertext);

                if !aead_decrypt_detached(
                    algorithm,
                    key,
                    &self.nonce,
                    &self.aad,
                    plaintext,
                    tag,
                ) {
                    return false;
                }

                match &self.expected_plaintext {
                    Some(expected) => plaintext == expected.as_slice(),
                    None => true,
                }
            }
            (KeyVerification::KnownPlaintext, KeyAlgorithm::Block(mode)) => {
                let Some(expected) = &self.expected_plaintext else {
                    return false;
                };
                let len = plaintext.len().min(self.ciphertext.len());
                if len == 0 {
                    return false;
                }

                if blockcipher::decrypt_into(
                    mode,
                    key,
                    &self.iv,
                    &self.ciphertext[..len],
                    &mut plaintext[..len],
                )
                .is_err()
                {
                    return false;
                }

                let compare_len = expected.len().min(len);
                plaintext[..compare_len] == expected[..compare_len]
            }
            _ => false,
        }
    }
}

impl From<&BruteforceJob> for KeySearchJob {
    fn from(job: &BruteforceJob) -> Self {
        Self {
            algorithm: KeyAlgorithm::Aead(job.algorithm),
            verification: KeyVerification::Aead,
            key_size: job.key_size,
            stride: job.stride,
            min_unique_bytes: job.min_unique_bytes,
            nonce: job.nonce.clone(),
            iv: Vec::new(),
            ciphertext: job.ciphertext.clone(),
            aad: job.aad.clone(),
            expected_plaintext: job.expected_plaintext.clone(),
        }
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
/// которое успешно проходит проверку (AEAD-тег или известный plaintext).
///
/// `find_any` в rayon останавливает остальные потоки, как только один из них
/// нашёл совпадение, поэтому после успеха перебор не продолжается.
pub fn search_key_in_slice(data: &[u8], job: &KeySearchJob) -> Result<Option<KeyMatch>> {
    job.validate()?;

    let span = job.window_span();
    if span == 0 || data.len() < span {
        return Ok(None);
    }

    let windows = (data.len() - span) / job.stride + 1;
    let scratch_len = job.plaintext_scratch_len();

    let found = (0..windows)
        .into_par_iter()
        .map_init(
            || vec![0u8; scratch_len],
            |plaintext, window_index| {
                let offset = window_index * job.stride;
                let candidate = &data[offset..offset + span];

                if unique_byte_count(&candidate[..job.key_size]) < job.min_unique_bytes {
                    return None;
                }

                if job.verify_candidate(data, offset, plaintext) {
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

    let key = if job.verification == KeyVerification::KeySchedule {
        blockcipher::key_from_schedule(&data[found..], job.key_size)
            .unwrap_or_else(|| data[found..found + job.key_size].to_vec())
    } else {
        data[found..found + job.key_size].to_vec()
    };

    Ok(Some(KeyMatch { offset: found, key }))
}

/// Совместимая обёртка над [`search_key_in_slice`] для AEAD-перебора.
pub fn bruteforce_key_in_slice(data: &[u8], job: &BruteforceJob) -> Result<Option<KeyMatch>> {
    let job = KeySearchJob::from(job);
    search_key_in_slice(data, &job)
}

/// Проверяет AEAD-тег для одного ключа, расшифровывая `plaintext` на месте.
fn aead_decrypt_detached(
    algorithm: AeadAlgorithm,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    plaintext: &mut [u8],
    tag: &[u8],
) -> bool {
    match algorithm {
        AeadAlgorithm::ChaCha20Poly1305 => {
            let Ok(cipher) = ChaCha20Poly1305::new_from_slice(key) else {
                return false;
            };
            let nonce = ChaChaNonce::from_slice(nonce);
            let tag = ChaChaTag::from_slice(tag);
            cipher
                .decrypt_in_place_detached(nonce, aad, plaintext, tag)
                .is_ok()
        }
        AeadAlgorithm::XChaCha20Poly1305 => {
            let Ok(cipher) = XChaCha20Poly1305::new_from_slice(key) else {
                return false;
            };
            let nonce = XChaChaNonce::from_slice(nonce);
            let tag = ChaChaTag::from_slice(tag);
            cipher
                .decrypt_in_place_detached(nonce, aad, plaintext, tag)
                .is_ok()
        }
        AeadAlgorithm::Aes128Gcm => {
            let Ok(cipher) = Aes128Gcm::new_from_slice(key) else {
                return false;
            };
            let nonce = AesNonce::from_slice(nonce);
            let tag = AesTag::from_slice(tag);
            cipher
                .decrypt_in_place_detached(nonce, aad, plaintext, tag)
                .is_ok()
        }
        AeadAlgorithm::Aes256Gcm => {
            let Ok(cipher) = Aes256Gcm::new_from_slice(key) else {
                return false;
            };
            let nonce = AesNonce::from_slice(nonce);
            let tag = AesTag::from_slice(tag);
            cipher
                .decrypt_in_place_detached(nonce, aad, plaintext, tag)
                .is_ok()
        }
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

    #[test]
    fn parses_block_and_aead_algorithms() {
        assert_eq!(
            KeyAlgorithm::parse("aes-256-ecb").unwrap(),
            KeyAlgorithm::Block(BlockCipherMode::Aes256Ecb)
        );
        assert_eq!(
            KeyAlgorithm::parse("AES256CTR").unwrap(),
            KeyAlgorithm::Block(BlockCipherMode::Aes256Ctr)
        );
        assert_eq!(
            KeyAlgorithm::parse("chacha20-poly1305").unwrap(),
            KeyAlgorithm::Aead(AeadAlgorithm::ChaCha20Poly1305)
        );
        assert!(KeyAlgorithm::parse("rot13").is_err());
    }

    #[test]
    fn finds_aes256_ecb_key_by_known_plaintext() {
        let key: Vec<u8> = (0..32).map(|value| (value * 3 + 1) as u8).collect();
        let plaintext: Vec<u8> = (0..64).map(|value| (value * 5 + 7) as u8).collect();
        let ciphertext =
            blockcipher::encrypt(BlockCipherMode::Aes256Ecb, &key, &[], &plaintext).unwrap();

        let mut data = vec![0xAAu8; 4096];
        data[1000..1032].copy_from_slice(&key);

        let job = KeySearchJob {
            algorithm: KeyAlgorithm::Block(BlockCipherMode::Aes256Ecb),
            verification: KeyVerification::KnownPlaintext,
            key_size: 32,
            stride: 1,
            min_unique_bytes: 0,
            nonce: Vec::new(),
            iv: Vec::new(),
            ciphertext,
            aad: Vec::new(),
            expected_plaintext: Some(plaintext),
        };

        let found = search_key_in_slice(&data, &job)
            .expect("search should succeed")
            .expect("key should be found");
        assert_eq!(found.offset, 1000);
        assert_eq!(found.key, key);
    }

    #[test]
    fn finds_aes256_cbc_key_with_iv() {
        let key: Vec<u8> = (0..32).map(|value| 0xFF - value as u8).collect();
        let iv: Vec<u8> = (0..16).map(|value| value as u8).collect();
        let plaintext = b"READY OR NOT PAK ENTRY HEADER 00".to_vec();
        let ciphertext =
            blockcipher::encrypt(BlockCipherMode::Aes256Cbc, &key, &iv, &plaintext).unwrap();

        let mut data = vec![0u8; 512];
        data[200..232].copy_from_slice(&key);

        let job = KeySearchJob {
            algorithm: KeyAlgorithm::Block(BlockCipherMode::Aes256Cbc),
            verification: KeyVerification::KnownPlaintext,
            key_size: 32,
            stride: 4,
            min_unique_bytes: 0,
            nonce: Vec::new(),
            iv,
            ciphertext,
            aad: Vec::new(),
            expected_plaintext: Some(plaintext),
        };

        let found = search_key_in_slice(&data, &job)
            .expect("search should succeed")
            .expect("key should be found");
        assert_eq!(found.offset, 200);
        assert_eq!(found.key, key);
    }

    #[test]
    fn block_search_requires_known_plaintext() {
        let job = KeySearchJob {
            algorithm: KeyAlgorithm::Block(BlockCipherMode::Aes256Ecb),
            verification: KeyVerification::KnownPlaintext,
            key_size: 32,
            stride: 1,
            min_unique_bytes: 0,
            nonce: Vec::new(),
            iv: Vec::new(),
            ciphertext: vec![0u8; 16],
            aad: Vec::new(),
            expected_plaintext: None,
        };
        assert!(job.validate().is_err());
    }

    #[test]
    fn finds_aes_key_schedule_without_known_plaintext() {
        let key: Vec<u8> = (0..32).map(|value| (value * 11 + 3) as u8).collect();
        let schedule = blockcipher::expand_key_schedule(&key).expect("schedule");

        let mut data = vec![0x5Au8; 4096];
        data[1234..1234 + schedule.len()].copy_from_slice(&schedule);

        let job = KeySearchJob {
            algorithm: KeyAlgorithm::Block(BlockCipherMode::Aes256Ecb),
            verification: KeyVerification::KeySchedule,
            key_size: 32,
            stride: 1,
            min_unique_bytes: 0,
            nonce: Vec::new(),
            iv: Vec::new(),
            ciphertext: Vec::new(),
            aad: Vec::new(),
            expected_plaintext: None,
        };

        let found = search_key_in_slice(&data, &job)
            .expect("search should succeed")
            .expect("key schedule should be found");
        assert_eq!(found.offset, 1234);
        assert_eq!(found.key, key);
    }

    #[test]
    fn schedule_search_normalizes_word_swapped_key() {
        let key: Vec<u8> = (0..32).map(|value| (value * 17 + 9) as u8).collect();
        let mut schedule = blockcipher::expand_key_schedule(&key).expect("schedule");
        for word in schedule.as_chunks_mut::<4>().0 {
            word.reverse();
        }

        let mut data = vec![0x33u8; 2048];
        data[512..512 + schedule.len()].copy_from_slice(&schedule);

        let job = KeySearchJob {
            algorithm: KeyAlgorithm::Block(BlockCipherMode::Aes256Ecb),
            verification: KeyVerification::KeySchedule,
            key_size: 32,
            stride: 1,
            min_unique_bytes: 0,
            nonce: Vec::new(),
            iv: Vec::new(),
            ciphertext: Vec::new(),
            aad: Vec::new(),
            expected_plaintext: None,
        };

        let found = search_key_in_slice(&data, &job)
            .expect("search should succeed")
            .expect("key schedule should be found");
        assert_eq!(found.offset, 512);
        assert_eq!(found.key, key);
    }
}
