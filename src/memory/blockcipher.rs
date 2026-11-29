// Copyright (C) 2026 NablaShell. All rights reserved.
// Licensed under the Functional Source License, Version 1.1, ALv2 Future License.
// See LICENSE file for details.

//! Блочные режимы AES без AEAD-тега.
//!
//! UE4 пакует зашифрованные записи `.pak` в режиме **AES-256-ECB**, а
//! IoStore (`.utoc/.ucas`) использует **AES-256-CTR**. В отличие от AEAD здесь
//! нет тега аутентификации, поэтому корректность ключа проверяется по
//! известному plaintext-блоку (см. [`crate::memory::bruteforce`]).
//!
//! Все функции работают с сырыми байтами и не выделяют память при вызове
//! `*_into` — это важно для перебора миллионов окон в дампе.

use crate::error::{FrameworkError, Result};
use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::{Aes128, Aes192, Aes256};

/// Длина блока AES в байтах.
pub const AES_BLOCK_LEN: usize = 16;

/// Таблица замен AES (S-box).
#[rustfmt::skip]
const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const RCON: [u8; 10] = [
    0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36,
];

/// Длина развёрнутого ключевого расписания AES в байтах.
///
/// AES-128 — 176, AES-192 — 208, AES-256 — 240 байт.
pub fn key_schedule_len(key_len: usize) -> usize {
    match key_len {
        16 => 176,
        24 => 208,
        32 => 240,
        _ => 0,
    }
}

/// Разворачивает AES-ключ в ключевое расписание (round keys).
pub fn expand_key_schedule(key: &[u8]) -> Result<Vec<u8>> {
    let key_len = key.len();
    if !matches!(key_len, 16 | 24 | 32) {
        return Err(FrameworkError::CryptoError(format!(
            "AES key must be 16, 24 or 32 bytes, got {}",
            key_len
        )));
    }

    let nk = key_len / 4;
    let rounds = nk + 6;
    let total_words = 4 * (rounds + 1);

    let mut words = vec![0u32; total_words];
    for (index, chunk) in key.as_chunks::<4>().0.iter().enumerate() {
        words[index] = u32::from_be_bytes(*chunk);
    }

    for index in nk..total_words {
        let mut temp = words[index - 1];
        if index % nk == 0 {
            temp = sub_word(temp.rotate_left(8)) ^ ((RCON[index / nk - 1] as u32) << 24);
        } else if nk > 6 && index % nk == 4 {
            temp = sub_word(temp);
        }
        words[index] = words[index - nk] ^ temp;
    }

    let mut schedule = Vec::with_capacity(total_words * 4);
    for word in words {
        schedule.extend_from_slice(&word.to_be_bytes());
    }
    Ok(schedule)
}

/// Проверяет, что `data` начинается с валидного ключевого расписания AES,
/// первые `key_len` байт которого являются исходным ключом.
///
/// Поддерживаются оба распространённых представления: big-endian байты
/// (стандартное) и little-endian u32-слова (UE4/OpenSSL хранят round keys
/// как массив `u32`). Также распознаётся расписание расшифровки, которое
/// OpenSSL `AES_set_decrypt_key` получает из расписания шифрования.
pub fn key_schedule_matches(data: &[u8], key_len: usize) -> bool {
    key_from_schedule(data, key_len).is_some()
}

/// Если `data` начинается с валидного ключевого расписания AES, возвращает
/// исходный ключ в нормальном байтовом порядке.
///
/// Для little-endian раскладки ключ в памяти записан пословно в обратном
/// порядке — функция разворачивает его обратно. Расписание расшифровки
/// (`AES_set_decrypt_key`) отличается от расписания шифрования тем, что к
/// средним раундам применён InvMixColumns; такие окна тоже распознаются.
pub fn key_from_schedule(data: &[u8], key_len: usize) -> Option<Vec<u8>> {
    let needed = key_schedule_len(key_len);
    if needed == 0 || data.len() < needed {
        return None;
    }

    let schedule = &data[..needed];
    let read_be = |chunk: &[u8]| u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    let read_le = |chunk: &[u8]| u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);

    let next_word = |first: u32, last: u32| {
        first ^ sub_word(last.rotate_left(8)) ^ ((RCON[0] as u32) << 24)
    };

    // Извлекает ключ из начала или конца расписания. При little-endian
    // раскладке каждое 4-байтное слово записано в обратном порядке.
    let extract_key = |offset: usize, swapped: bool| {
        let mut key = schedule[offset..offset + key_len].to_vec();
        if swapped {
            for word in key.as_chunks_mut::<4>().0 {
                word.reverse();
            }
        }
        key
    };
    let read_word = |chunk: &[u8], swapped: bool| {
        if swapped {
            read_le(chunk)
        } else {
            read_be(chunk)
        }
    };

    // 1. Расписание шифрования: ключ лежит в начале.
    for swapped in [false, true] {
        let key = extract_key(0, swapped);
        let encrypt_next = next_word(
            u32::from_be_bytes([key[0], key[1], key[2], key[3]]),
            u32::from_be_bytes([
                key[key_len - 4],
                key[key_len - 3],
                key[key_len - 2],
                key[key_len - 1],
            ]),
        );

        // Быстрая проверка первого слова после исходного ключа: для
        // случайного окна отсеивает ~2^32 вариантов.
        if read_word(&schedule[key_len..key_len + 4], swapped) != encrypt_next {
            continue;
        }

        if let Ok(expected) = expand_key_schedule(&key) {
            if schedule_matches(schedule, &expected, needed, swapped) {
                return Some(key);
            }
        }
    }

    // 2. Расписание расшифровки OpenSSL/BoringSSL: раунды идут в обратном
    // порядке, ключ лежит в конце, а к средним раундам применён
    // InvMixColumns.
    for swapped in [false, true] {
        if let Some(key) = decrypt_schedule_key(schedule, key_len, swapped) {
            return Some(key);
        }
    }

    None
}

/// Восстанавливает ключ из расписания расшифровки OpenSSL/BoringSSL и
/// проверяет его полным разворачиванием.
///
/// В таком расписании группы round keys идут в обратном порядке, а к средним
/// применён InvMixColumns. Ключ AES-128 — это последняя группа целиком;
/// ключ AES-256 — последняя группа (слова 0..3) плюс MixColumns от
/// предпоследней группы (слова 4..7). AES-192 здесь не поддерживается:
/// его ключ размазан по группам нерегулярно.
fn decrypt_schedule_key(schedule: &[u8], key_len: usize, swapped: bool) -> Option<Vec<u8>> {
    if !matches!(key_len, 16 | 32) {
        return None;
    }

    let needed = key_schedule_len(key_len);
    let rounds = needed / 16 - 1;
    let read_word = |offset: usize| {
        let chunk = &schedule[offset..offset + 4];
        if swapped {
            u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])
        } else {
            u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])
        }
    };

    let words: Vec<u32> = if key_len == 16 {
        let last = rounds * 16;
        let key_words = [
            read_word(last),
            read_word(last + 4),
            read_word(last + 8),
            read_word(last + 12),
        ];

        let encrypt_next = first_expansion_word(key_words[0], key_words[3]);
        let decrypt_next = inv_mix_column(encrypt_next);
        if read_word((rounds - 1) * 16) != decrypt_next {
            return None;
        }

        key_words.to_vec()
    } else {
        let last = rounds * 16;
        let second = (rounds - 1) * 16;

        let w0 = read_word(last);
        let w1 = read_word(last + 4);
        let w2 = read_word(last + 8);
        let w3 = read_word(last + 12);

        // Вторая половина ключа AES-256 лежит в предпоследней группе, к
        // которой применён InvMixColumns; MixColumns возвращает четыре
        // слова ключа w4..w7.
        let w4 = mix_column(read_word(second));
        let w5 = mix_column(read_word(second + 4));
        let w6 = mix_column(read_word(second + 8));
        let w7 = mix_column(read_word(second + 12));

        let encrypt_next = first_expansion_word(w0, w7);
        let decrypt_next = inv_mix_column(encrypt_next);
        if read_word((rounds - 2) * 16) != decrypt_next {
            return None;
        }

        vec![w0, w1, w2, w3, w4, w5, w6, w7]
    };

    let key: Vec<u8> = words
        .iter()
        .flat_map(|word| word.to_be_bytes())
        .collect();

    let encrypt_schedule = expand_key_schedule(&key).ok()?;
    let expected = to_decrypt_schedule(&encrypt_schedule);

    schedule_matches(schedule, &expected, needed, swapped).then_some(key)
}

/// Первое слово расширения ключа: `w[nk] = w[0] ^ SubWord(RotWord(w[nk-1])) ^ Rcon`.
fn first_expansion_word(first: u32, last: u32) -> u32 {
    first ^ sub_word(last.rotate_left(8)) ^ ((RCON[0] as u32) << 24)
}

/// Сравнивает сохранённое расписание с ожидаемым. При `swapped` каждое
/// 4-байтное слово сохранено в обратном порядке (little-endian `u32`).
fn schedule_matches(data: &[u8], expected: &[u8], needed: usize, swapped: bool) -> bool {
    let stored = &data[..needed];

    if !swapped {
        return stored == expected;
    }

    stored
        .as_chunks::<4>()
        .0
        .iter()
        .zip(expected.as_chunks::<4>().0.iter())
        .all(|(stored_word, expected_word)| {
            stored_word[0] == expected_word[3]
                && stored_word[1] == expected_word[2]
                && stored_word[2] == expected_word[1]
                && stored_word[3] == expected_word[0]
        })
}

/// Преобразует расписание шифрования в эквивалентное расписание расшифровки
/// так же, как OpenSSL/BoringSSL `AES_set_decrypt_key`: раунды идут в
/// обратном порядке, к средним раундам применяется InvMixColumns, первый и
/// последний раунды остаются без изменений.
pub fn to_decrypt_schedule(encrypt_schedule: &[u8]) -> Vec<u8> {
    let groups = encrypt_schedule.len() / 16;
    let mut schedule = Vec::with_capacity(encrypt_schedule.len());

    for group in (0..groups).rev() {
        let chunk = &encrypt_schedule[group * 16..group * 16 + 16];

        // Первая (последний раунд шифрования) и последняя (исходный ключ)
        // группы не проходят через InvMixColumns.
        if group == 0 || group == groups - 1 {
            schedule.extend_from_slice(chunk);
            continue;
        }

        for word in chunk.as_chunks::<4>().0 {
            let value = u32::from_be_bytes(*word);
            schedule.extend_from_slice(&inv_mix_column(value).to_be_bytes());
        }
    }

    schedule
}

/// Предвычисленная таблица умножения на константу в GF(2^8).
const fn mul_table(factor: u8) -> [u8; 256] {
    let mut table = [0u8; 256];
    let mut index = 0;

    while index < 256 {
        let mut left = index as u8;
        let mut right = factor;
        let mut product = 0u8;
        let mut bit = 0;

        while bit < 8 {
            if right & 1 != 0 {
                product ^= left;
            }
            let high_bit = left & 0x80;
            left <<= 1;
            if high_bit != 0 {
                left ^= 0x1b;
            }
            right >>= 1;
            bit += 1;
        }

        table[index] = product;
        index += 1;
    }

    table
}

const MUL2: [u8; 256] = mul_table(2);
const MUL3: [u8; 256] = mul_table(3);
const MUL9: [u8; 256] = mul_table(9);
const MUL11: [u8; 256] = mul_table(11);
const MUL13: [u8; 256] = mul_table(13);
const MUL14: [u8; 256] = mul_table(14);

/// MixColumns для одного 4-байтного слова (колонки состояния AES).
fn mix_column(word: u32) -> u32 {
    let [a0, a1, a2, a3] = word.to_be_bytes();

    u32::from_be_bytes([
        MUL2[a0 as usize] ^ MUL3[a1 as usize] ^ a2 ^ a3,
        a0 ^ MUL2[a1 as usize] ^ MUL3[a2 as usize] ^ a3,
        a0 ^ a1 ^ MUL2[a2 as usize] ^ MUL3[a3 as usize],
        MUL3[a0 as usize] ^ a1 ^ a2 ^ MUL2[a3 as usize],
    ])
}

/// InvMixColumns для одного 4-байтного слова (колонки состояния AES).
fn inv_mix_column(word: u32) -> u32 {
    let [a0, a1, a2, a3] = word.to_be_bytes();

    u32::from_be_bytes([
        MUL14[a0 as usize] ^ MUL11[a1 as usize] ^ MUL13[a2 as usize] ^ MUL9[a3 as usize],
        MUL9[a0 as usize] ^ MUL14[a1 as usize] ^ MUL11[a2 as usize] ^ MUL13[a3 as usize],
        MUL13[a0 as usize] ^ MUL9[a1 as usize] ^ MUL14[a2 as usize] ^ MUL11[a3 as usize],
        MUL11[a0 as usize] ^ MUL13[a1 as usize] ^ MUL9[a2 as usize] ^ MUL14[a3 as usize],
    ])
}

fn sub_word(word: u32) -> u32 {
    let bytes = word.to_be_bytes();
    u32::from_be_bytes([
        SBOX[bytes[0] as usize],
        SBOX[bytes[1] as usize],
        SBOX[bytes[2] as usize],
        SBOX[bytes[3] as usize],
    ])
}

/// Поддерживаемые режимы AES.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockCipherMode {
    Aes128Ecb,
    Aes192Ecb,
    Aes256Ecb,
    Aes128Cbc,
    Aes192Cbc,
    Aes256Cbc,
    Aes128Ctr,
    Aes192Ctr,
    Aes256Ctr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ModeKind {
    Ecb,
    Cbc,
    Ctr,
}

impl BlockCipherMode {
    /// Разбирает имя режима. Принимает `aes-256-ecb`, `AES256ECB`,
    /// `aes_256_ecb`, а также короткие `ecb`/`aes-256` (по умолчанию ECB).
    pub fn parse(value: &str) -> Result<Self> {
        let normalized = value
            .trim()
            .to_ascii_lowercase()
            .replace([' ', '_'], "-");

        match normalized.as_str() {
            "aes-128-ecb" | "aes128ecb" | "aes128-ecb" => Ok(Self::Aes128Ecb),
            "aes-192-ecb" | "aes192ecb" | "aes192-ecb" => Ok(Self::Aes192Ecb),
            "aes-256-ecb" | "aes256ecb" | "aes256-ecb" | "aes-256" | "aes256" | "ecb" => {
                Ok(Self::Aes256Ecb)
            }
            "aes-128-cbc" | "aes128cbc" | "aes128-cbc" => Ok(Self::Aes128Cbc),
            "aes-192-cbc" | "aes192cbc" | "aes192-cbc" => Ok(Self::Aes192Cbc),
            "aes-256-cbc" | "aes256cbc" | "aes256-cbc" | "cbc" => Ok(Self::Aes256Cbc),
            "aes-128-ctr" | "aes128ctr" | "aes128-ctr" => Ok(Self::Aes128Ctr),
            "aes-192-ctr" | "aes192ctr" | "aes192-ctr" => Ok(Self::Aes192Ctr),
            "aes-256-ctr" | "aes256ctr" | "aes256-ctr" | "ctr" => Ok(Self::Aes256Ctr),
            other => Err(FrameworkError::CryptoError(format!(
                "Unsupported block cipher '{}'. Use aes-128/192/256-ecb|cbc|ctr",
                other
            ))),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Aes128Ecb => "aes-128-ecb",
            Self::Aes192Ecb => "aes-192-ecb",
            Self::Aes256Ecb => "aes-256-ecb",
            Self::Aes128Cbc => "aes-128-cbc",
            Self::Aes192Cbc => "aes-192-cbc",
            Self::Aes256Cbc => "aes-256-cbc",
            Self::Aes128Ctr => "aes-128-ctr",
            Self::Aes192Ctr => "aes-192-ctr",
            Self::Aes256Ctr => "aes-256-ctr",
        }
    }

    pub fn key_size(self) -> usize {
        match self {
            Self::Aes128Ecb | Self::Aes128Cbc | Self::Aes128Ctr => 16,
            Self::Aes192Ecb | Self::Aes192Cbc | Self::Aes192Ctr => 24,
            Self::Aes256Ecb | Self::Aes256Cbc | Self::Aes256Ctr => 32,
        }
    }

    fn kind(self) -> ModeKind {
        match self {
            Self::Aes128Ecb | Self::Aes192Ecb | Self::Aes256Ecb => ModeKind::Ecb,
            Self::Aes128Cbc | Self::Aes192Cbc | Self::Aes256Cbc => ModeKind::Cbc,
            Self::Aes128Ctr | Self::Aes192Ctr | Self::Aes256Ctr => ModeKind::Ctr,
        }
    }

    /// Нужен ли 16-байтный IV (CBC стартует с него, CTR — счётчик).
    pub fn needs_iv(self) -> bool {
        !matches!(self.kind(), ModeKind::Ecb)
    }

    pub fn is_ctr(self) -> bool {
        matches!(self.kind(), ModeKind::Ctr)
    }
}

/// Шифрует `input` и возвращает новый буфер.
pub fn encrypt(
    mode: BlockCipherMode,
    key: &[u8],
    iv: &[u8],
    input: &[u8],
) -> Result<Vec<u8>> {
    let mut output = vec![0u8; input.len()];
    encrypt_into(mode, key, iv, input, &mut output)?;
    Ok(output)
}

/// Расшифровывает `input` и возвращает новый буфер.
pub fn decrypt(
    mode: BlockCipherMode,
    key: &[u8],
    iv: &[u8],
    input: &[u8],
) -> Result<Vec<u8>> {
    let mut output = vec![0u8; input.len()];
    decrypt_into(mode, key, iv, input, &mut output)?;
    Ok(output)
}

/// Шифрует `input` в `output` без выделения памяти.
pub fn encrypt_into(
    mode: BlockCipherMode,
    key: &[u8],
    iv: &[u8],
    input: &[u8],
    output: &mut [u8],
) -> Result<()> {
    validate(mode, key, iv, input, output)?;

    macro_rules! run {
        ($cipher:ty) => {{
            let cipher = <$cipher>::new_from_slice(key).map_err(|_| {
                FrameworkError::CryptoError(format!(
                    "Invalid {}-bit AES key",
                    mode.key_size() * 8
                ))
            })?;
            match mode.kind() {
                ModeKind::Ecb => ecb_encrypt(&cipher, input, output),
                ModeKind::Cbc => cbc_encrypt(&cipher, iv, input, output),
                ModeKind::Ctr => ctr_xor(&cipher, iv, input, output),
            }
        }};
    }

    match mode.key_size() {
        16 => run!(Aes128),
        24 => run!(Aes192),
        32 => run!(Aes256),
        _ => {
            return Err(FrameworkError::CryptoError(format!(
                "Unsupported AES key size {}",
                mode.key_size()
            )))
        }
    }
    Ok(())
}

/// Расшифровывает `input` в `output` без выделения памяти.
pub fn decrypt_into(
    mode: BlockCipherMode,
    key: &[u8],
    iv: &[u8],
    input: &[u8],
    output: &mut [u8],
) -> Result<()> {
    validate(mode, key, iv, input, output)?;

    macro_rules! run {
        ($cipher:ty) => {{
            let cipher = <$cipher>::new_from_slice(key).map_err(|_| {
                FrameworkError::CryptoError(format!(
                    "Invalid {}-bit AES key",
                    mode.key_size() * 8
                ))
            })?;
            match mode.kind() {
                ModeKind::Ecb => ecb_decrypt(&cipher, input, output),
                ModeKind::Cbc => cbc_decrypt(&cipher, iv, input, output),
                ModeKind::Ctr => ctr_xor(&cipher, iv, input, output),
            }
        }};
    }

    match mode.key_size() {
        16 => run!(Aes128),
        24 => run!(Aes192),
        32 => run!(Aes256),
        _ => {
            return Err(FrameworkError::CryptoError(format!(
                "Unsupported AES key size {}",
                mode.key_size()
            )))
        }
    }
    Ok(())
}

fn validate(
    mode: BlockCipherMode,
    key: &[u8],
    iv: &[u8],
    input: &[u8],
    output: &[u8],
) -> Result<()> {
    if key.len() != mode.key_size() {
        return Err(FrameworkError::CryptoError(format!(
            "{} requires a {}-byte key, got {} bytes",
            mode.name(),
            mode.key_size(),
            key.len()
        )));
    }

    if input.len() != output.len() {
        return Err(FrameworkError::CryptoError(format!(
            "{} input/output length mismatch: {} vs {}",
            mode.name(),
            input.len(),
            output.len()
        )));
    }

    if mode.needs_iv() && iv.len() != AES_BLOCK_LEN {
        return Err(FrameworkError::CryptoError(format!(
            "{} requires a {}-byte IV, got {} bytes",
            mode.name(),
            AES_BLOCK_LEN,
            iv.len()
        )));
    }

    if !mode.is_ctr() && !input.len().is_multiple_of(AES_BLOCK_LEN) {
        return Err(FrameworkError::CryptoError(format!(
            "{} requires input length to be a multiple of {}, got {}",
            mode.name(),
            AES_BLOCK_LEN,
            input.len()
        )));
    }

    Ok(())
}

fn ecb_encrypt<C: BlockEncrypt>(cipher: &C, input: &[u8], output: &mut [u8]) {
    let (blocks, _) = input.as_chunks::<AES_BLOCK_LEN>();
    let (out_blocks, _) = output.as_chunks_mut::<AES_BLOCK_LEN>();

    for (src, dst) in blocks.iter().zip(out_blocks.iter_mut()) {
        let mut block = GenericArray::clone_from_slice(src);
        cipher.encrypt_block(&mut block);
        dst.copy_from_slice(&block);
    }
}

fn ecb_decrypt<C: BlockDecrypt>(cipher: &C, input: &[u8], output: &mut [u8]) {
    let (blocks, _) = input.as_chunks::<AES_BLOCK_LEN>();
    let (out_blocks, _) = output.as_chunks_mut::<AES_BLOCK_LEN>();

    for (src, dst) in blocks.iter().zip(out_blocks.iter_mut()) {
        let mut block = GenericArray::clone_from_slice(src);
        cipher.decrypt_block(&mut block);
        dst.copy_from_slice(&block);
    }
}

fn cbc_encrypt<C: BlockEncrypt>(cipher: &C, iv: &[u8], input: &[u8], output: &mut [u8]) {
    let mut prev = [0u8; AES_BLOCK_LEN];
    prev.copy_from_slice(&iv[..AES_BLOCK_LEN]);

    let (blocks, _) = input.as_chunks::<AES_BLOCK_LEN>();
    let (out_blocks, _) = output.as_chunks_mut::<AES_BLOCK_LEN>();

    for (src, dst) in blocks.iter().zip(out_blocks.iter_mut()) {
        let mut block = GenericArray::clone_from_slice(src);
        for (byte, previous) in block.iter_mut().zip(prev.iter()) {
            *byte ^= *previous;
        }
        cipher.encrypt_block(&mut block);
        dst.copy_from_slice(&block);
        prev.copy_from_slice(dst);
    }
}

fn cbc_decrypt<C: BlockDecrypt>(cipher: &C, iv: &[u8], input: &[u8], output: &mut [u8]) {
    let mut prev = [0u8; AES_BLOCK_LEN];
    prev.copy_from_slice(&iv[..AES_BLOCK_LEN]);

    let (blocks, _) = input.as_chunks::<AES_BLOCK_LEN>();
    let (out_blocks, _) = output.as_chunks_mut::<AES_BLOCK_LEN>();

    for (src, dst) in blocks.iter().zip(out_blocks.iter_mut()) {
        let mut block = GenericArray::clone_from_slice(src);
        cipher.decrypt_block(&mut block);
        for (i, byte) in block.iter().enumerate() {
            dst[i] = *byte ^ prev[i];
        }
        prev.copy_from_slice(src);
    }
}

fn ctr_xor<C: BlockEncrypt>(cipher: &C, iv: &[u8], input: &[u8], output: &mut [u8]) {
    let mut counter = u128::from_be_bytes(iv[..AES_BLOCK_LEN].try_into().unwrap_or([0u8; AES_BLOCK_LEN]));

    for (src, dst) in input
        .chunks(AES_BLOCK_LEN)
        .zip(output.chunks_mut(AES_BLOCK_LEN))
    {
        let mut keystream = GenericArray::clone_from_slice(&counter.to_be_bytes());
        cipher.encrypt_block(&mut keystream);

        for (i, byte) in src.iter().enumerate() {
            dst[i] = *byte ^ keystream[i];
        }

        counter = counter.wrapping_add(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes256_ecb_matches_nist_vector() {
        let key = hex::decode(
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        )
        .unwrap();
        let plaintext = hex::decode("00112233445566778899aabbccddeeff").unwrap();

        let ciphertext = encrypt(BlockCipherMode::Aes256Ecb, &key, &[], &plaintext).unwrap();
        assert_eq!(hex::encode(&ciphertext), "8ea2b7ca516745bfeafc49904b496089");

        let roundtrip = decrypt(BlockCipherMode::Aes256Ecb, &key, &[], &ciphertext).unwrap();
        assert_eq!(roundtrip, plaintext);
    }

    #[test]
    fn cbc_and_ctr_roundtrip() {
        let key: Vec<u8> = (0..32).collect();
        let iv: Vec<u8> = (0..16).map(|value| 0xff - value).collect();
        let data: Vec<u8> = (0..96).map(|value| (value * 7) as u8).collect();

        for mode in [BlockCipherMode::Aes256Cbc, BlockCipherMode::Aes256Ctr] {
            let encrypted = encrypt(mode, &key, &iv, &data).unwrap();
            assert_ne!(encrypted, data, "{} must change the input", mode.name());
            let decrypted = decrypt(mode, &key, &iv, &encrypted).unwrap();
            assert_eq!(decrypted, data, "{} roundtrip mismatch", mode.name());
        }
    }

    #[test]
    fn ctr_accepts_unaligned_length() {
        let key = vec![0x11u8; 32];
        let iv = vec![0x22u8; 16];
        let data = vec![0x33u8; 21];

        let encrypted = encrypt(BlockCipherMode::Aes256Ctr, &key, &iv, &data).unwrap();
        let decrypted = decrypt(BlockCipherMode::Aes256Ctr, &key, &iv, &encrypted).unwrap();
        assert_eq!(decrypted, data);
    }

    #[test]
    fn parses_aliases() {
        assert_eq!(
            BlockCipherMode::parse("AES_256_ECB").unwrap(),
            BlockCipherMode::Aes256Ecb
        );
        assert_eq!(
            BlockCipherMode::parse("aes256ctr").unwrap(),
            BlockCipherMode::Aes256Ctr
        );
        assert_eq!(BlockCipherMode::parse("ecb").unwrap(), BlockCipherMode::Aes256Ecb);
        assert!(BlockCipherMode::parse("rot13").is_err());
    }

    #[test]
    fn rejects_bad_key_and_alignment() {
        assert!(encrypt(BlockCipherMode::Aes256Ecb, &[0u8; 16], &[], &[0u8; 16]).is_err());
        assert!(encrypt(BlockCipherMode::Aes256Ecb, &[0u8; 32], &[], &[0u8; 15]).is_err());
        assert!(encrypt(BlockCipherMode::Aes256Cbc, &[0u8; 32], &[], &[0u8; 16]).is_err());
    }

    #[test]
    fn expands_aes128_schedule_from_nist_vector() {
        let key =
            hex::decode("2b7e151628aed2a6abf7158809cf4f3c").expect("valid hex key");
        let schedule = expand_key_schedule(&key).expect("schedule");

        assert_eq!(
            hex::encode(&schedule),
            concat!(
                "2b7e151628aed2a6abf7158809cf4f3c",
                "a0fafe1788542cb123a339392a6c7605",
                "f2c295f27a96b9435935807a7359f67f",
                "3d80477d4716fe3e1e237e446d7a883b",
                "ef44a541a8525b7fb671253bdb0bad00",
                "d4d1c6f87c839d87caf2b8bc11f915bc",
                "6d88a37a110b3efddbf98641ca0093fd",
                "4e54f70e5f5fc9f384a64fb24ea6dc4f",
                "ead27321b58dbad2312bf5607f8d292f",
                "ac7766f319fadc2128d12941575c006e",
                "d014f9a8c9ee2589e13f0cc8b6630ca6"
            )
        );
        assert!(key_schedule_matches(&schedule, 16));

        let mut corrupted = schedule.clone();
        corrupted[100] ^= 0x01;
        assert!(!key_schedule_matches(&corrupted, 16));
    }

    #[test]
    fn expands_aes192_and_aes256_schedules() {
        for (key_len, schedule_len) in [(24usize, 208usize), (32, 240)] {
            let key: Vec<u8> = (0..key_len).map(|value| value as u8 + 1).collect();
            let schedule = expand_key_schedule(&key).expect("schedule");
            assert_eq!(schedule.len(), schedule_len);
            assert!(key_schedule_matches(&schedule, key_len));
            assert!(!key_schedule_matches(&schedule[..schedule_len - 1], key_len));
        }
    }

    #[test]
    fn detects_word_swapped_schedule() {
        let key: Vec<u8> = (0..32).map(|value| 0xA0 + value as u8).collect();
        let schedule = expand_key_schedule(&key).expect("schedule");

        let mut swapped = schedule.clone();
        for word in swapped.as_chunks_mut::<4>().0 {
            word.reverse();
        }

        assert!(key_schedule_matches(&swapped, 32));
        assert_eq!(
            key_from_schedule(&swapped, 32).expect("key from schedule"),
            key
        );
    }

    #[test]
    fn decrypt_schedule_matches_openssl_reference() {
        let key: Vec<u8> = (0..32).collect();
        let encrypt_schedule = expand_key_schedule(&key).expect("schedule");
        let decrypt_schedule = to_decrypt_schedule(&encrypt_schedule);

        assert_eq!(
            hex::encode(&decrypt_schedule),
            concat!(
                "24fc79ccbf0979e9371ac23c6d68de36",
                "34f1d1ffbfceaa2ffce9e25f2558016e",
                "5e1648eb384c350a7571b746dc80e684",
                "c8a305808b3f7bd043274870d9b1e331",
                "b5708e13665a7de14d3d824ca9f151c2",
                "74da7ba3439c7e50c81833a09a96ab41",
                "3ca69715d32af3f22b67ffade4ccd38e",
                "f85fc4f3374605f38b844df0528e98e1",
                "de69409aef8c64e7f84d0c5fcfab2c23",
                "aed55816cf19c100bcc24803d90ad511",
                "15c668bd31e5247d17c168b837e6207c",
                "7fd7850f61cc991673db890365c89d12",
                "2a2840c924234cc026244cc5202748c4",
                "1a1f181d1e1b1c191217101516131411",
                "000102030405060708090a0b0c0d0e0f"
            )
        );
    }

    #[test]
    fn finds_openssl_decrypt_schedule() {
        let key: Vec<u8> = (0..32).map(|value| (value * 19 + 7) as u8).collect();
        let encrypt_schedule = expand_key_schedule(&key).expect("schedule");
        let decrypt_schedule = to_decrypt_schedule(&encrypt_schedule);

        // OpenSSL хранит uint32-слова так, что в памяти на little-endian
        // байты идут в обычном порядке AES.
        assert!(key_schedule_matches(&decrypt_schedule, 32));
        assert_eq!(
            key_from_schedule(&decrypt_schedule, 32).expect("key from decrypt schedule"),
            key
        );

        // На всякий случай проверяем и пословно-перевёрнутую раскладку.
        let mut swapped = decrypt_schedule.clone();
        for word in swapped.as_chunks_mut::<4>().0 {
            word.reverse();
        }
        assert!(key_schedule_matches(&swapped, 32));
        assert_eq!(
            key_from_schedule(&swapped, 32).expect("swapped decrypt schedule"),
            key
        );
    }
}
