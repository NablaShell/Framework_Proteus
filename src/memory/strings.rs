// Copyright (C) 2026 NablaShell. All rights reserved.
// Licensed under the Functional Source License, Version 1.1, ALv2 Future License.
// See LICENSE file for details.

//! Извлечение печатных строк (ASCII и UTF-16LE) из памяти или буферов.

use crate::error::{FrameworkError, Result};
use crate::memory::MemoryBackend;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StringEncoding {
    Ascii,
    Utf16Le,
}

impl StringEncoding {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ascii => "ascii",
            Self::Utf16Le => "utf16le",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StringScanMode {
    Ascii,
    Utf16Le,
    Both,
}

impl StringScanMode {
    pub fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "" | "both" | "all" => Ok(Self::Both),
            "ascii" => Ok(Self::Ascii),
            "utf16" | "utf16le" | "utf-16" | "utf-16le" | "wide" => Ok(Self::Utf16Le),
            other => Err(FrameworkError::StepError(format!(
                "Unsupported string encoding '{}'. Use ascii, utf16le or both",
                other
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedString {
    pub address: u64,
    pub encoding: StringEncoding,
    pub value: String,
}

fn is_printable_ascii(byte: u8) -> bool {
    (0x20..=0x7e).contains(&byte) || byte == b'\t'
}

/// Извлекает печатные строки из буфера байт.
pub fn extract_strings_from_bytes(
    data: &[u8],
    base_address: u64,
    min_len: usize,
    mode: StringScanMode,
) -> Vec<ExtractedString> {
    let min_len = min_len.max(1);
    let mut results = Vec::new();

    if matches!(mode, StringScanMode::Ascii | StringScanMode::Both) {
        let mut start = None;
        for (idx, &byte) in data.iter().enumerate() {
            if is_printable_ascii(byte) {
                if start.is_none() {
                    start = Some(idx);
                }
            } else if let Some(s) = start.take() {
                if idx - s >= min_len {
                    results.push(ExtractedString {
                        address: base_address + s as u64,
                        encoding: StringEncoding::Ascii,
                        value: String::from_utf8_lossy(&data[s..idx]).into_owned(),
                    });
                }
            }
        }
        if let Some(s) = start {
            if data.len() - s >= min_len {
                results.push(ExtractedString {
                    address: base_address + s as u64,
                    encoding: StringEncoding::Ascii,
                    value: String::from_utf8_lossy(&data[s..]).into_owned(),
                });
            }
        }
    }

    if matches!(mode, StringScanMode::Utf16Le | StringScanMode::Both) && data.len() >= 2 {
        for parity in 0..2 {
            let mut i = parity;
            let mut run_start = None;
            let mut chars = Vec::new();

            while i + 1 < data.len() {
                let lo = data[i];
                let hi = data[i + 1];
                if hi == 0 && is_printable_ascii(lo) {
                    if run_start.is_none() {
                        run_start = Some(i);
                    }
                    chars.push(lo);
                } else if let Some(s) = run_start.take() {
                    if chars.len() >= min_len {
                        results.push(ExtractedString {
                            address: base_address + s as u64,
                            encoding: StringEncoding::Utf16Le,
                            value: String::from_utf8_lossy(&chars).into_owned(),
                        });
                    }
                    chars.clear();
                }
                i += 2;
            }

            if let Some(s) = run_start {
                if chars.len() >= min_len {
                    results.push(ExtractedString {
                        address: base_address + s as u64,
                        encoding: StringEncoding::Utf16Le,
                        value: String::from_utf8_lossy(&chars).into_owned(),
                    });
                }
            }
        }
    }

    results.sort_by_key(|item| item.address);
    results
}

/// Извлекает строки из всех читаемых регионов бэкенда памяти.
pub fn extract_strings_from_backend(
    backend: &dyn MemoryBackend,
    min_len: usize,
    mode: StringScanMode,
    max_results: usize,
) -> Result<Vec<ExtractedString>> {
    let regions = backend.regions()?;
    let mut all = Vec::new();
    let chunk_size = 4 * 1024 * 1024;

    for region in regions {
        if !region.permissions.read || region.size == 0 {
            continue;
        }
        let mut cursor = region.start;
        while cursor < region.end {
            let remaining = (region.end - cursor) as usize;
            let to_read = remaining.min(chunk_size);
            if let Ok(bytes) = backend.read_bytes(cursor, to_read) {
                let mut found = extract_strings_from_bytes(&bytes, cursor, min_len, mode);
                all.append(&mut found);
                if max_results > 0 && all.len() >= max_results {
                    all.truncate(max_results);
                    return Ok(all);
                }
            }
            cursor += to_read as u64;
        }
    }

    Ok(all)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_ascii_and_utf16le_strings() {
        let mut data = Vec::new();
        data.extend_from_slice(b"\x00\x00hello_world\x00\x01\x02");
        for ch in b"WIDE_KEY" {
            data.push(*ch);
            data.push(0);
        }
        data.extend_from_slice(b"\x00\x00");

        let found = extract_strings_from_bytes(&data, 0x1000, 4, StringScanMode::Both);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].address, 0x1002);
        assert_eq!(found[0].encoding, StringEncoding::Ascii);
        assert_eq!(found[0].value, "hello_world");
        assert_eq!(found[1].encoding, StringEncoding::Utf16Le);
        assert_eq!(found[1].value, "WIDE_KEY");
    }
}
