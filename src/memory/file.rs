// Copyright (C) 2026 NablaShell. All rights reserved.
// Licensed under the Functional Source License, Version 1.1, ALv2 Future License.
// See LICENSE file for details.

//! Статический бэкенд памяти для анализа бинарных файлов (`TargetMode::File`).
//!
//! Автоматически распознаёт PE32/PE32+ и ELF32/ELF64, отображая секции и
//! загружаемые сегменты на их виртуальные адреса. Для прочих файлов создаётся
//! плоское отображение с базового адреса (по умолчанию `0`).

use crate::error::{FrameworkError, Result};
use crate::memory::{MemoryBackend, MemoryRegion, Permissions};
use parking_lot::RwLock;
use std::path::Path;

#[derive(Debug, Clone)]
struct MappedSlice {
    va_start: u64,
    va_end: u64,
    file_offset: usize,
    raw_size: usize,
    permissions: Permissions,
    name: Option<String>,
}

/// Бэкенд памяти поверх статического файла на диске.
pub struct FileMemory {
    name: String,
    data: RwLock<Vec<u8>>,
    base_address: u64,
    slices: Vec<MappedSlice>,
}

impl FileMemory {
    /// Загружает файл с диска и строит карту виртуальных адресов.
    pub fn open(path: &str, base_override: Option<u64>) -> Result<Self> {
        let bytes = std::fs::read(path).map_err(|e| {
            FrameworkError::MemoryError(format!("Failed to read file '{}': {}", path, e))
        })?;

        Self::from_bytes(path, bytes, base_override)
    }

    /// Создаёт `FileMemory` из буфера байт в памяти (удобно для тестов).
    pub fn from_bytes(name: &str, bytes: Vec<u8>, base_override: Option<u64>) -> Result<Self> {
        let (base_address, slices) = parse_image_layout(&bytes, base_override, name);

        Ok(Self {
            name: format!("file:{}", name),
            data: RwLock::new(bytes),
            base_address,
            slices,
        })
    }

    /// Сохраняет текущее (возможно пропатченное) содержимое файла на диск.
    pub fn save(&self, path: &Path) -> Result<()> {
        let guard = self.data.read();
        std::fs::write(path, &*guard).map_err(|e| {
            FrameworkError::IoError(std::io::Error::new(
                e.kind(),
                format!("Failed to save patched file '{}': {}", path.display(), e),
            ))
        })
    }

    /// Возвращает размер исходного файла в байтах.
    pub fn file_len(&self) -> usize {
        self.data.read().len()
    }

    /// Преобразует виртуальный адрес в файловое смещение, если адрес
    /// попадает в файлово-подкреплённую область.
    pub fn va_to_file_offset(&self, va: u64) -> Option<usize> {
        for slice in &self.slices {
            if va >= slice.va_start && va < slice.va_end {
                let rel = (va - slice.va_start) as usize;
                if rel < slice.raw_size {
                    return slice.file_offset.checked_add(rel);
                }
                return None;
            }
        }
        None
    }

    /// Преобразует файловое смещение в виртуальный адрес первого
    /// совпадающего отображения.
    pub fn file_offset_to_va(&self, offset: usize) -> Option<u64> {
        for slice in &self.slices {
            if offset >= slice.file_offset && offset < slice.file_offset + slice.raw_size {
                return Some(slice.va_start + (offset - slice.file_offset) as u64);
            }
        }
        None
    }

    fn find_slice(&self, address: u64) -> Option<&MappedSlice> {
        self.slices
            .iter()
            .find(|s| address >= s.va_start && address < s.va_end)
    }
}

impl MemoryBackend for FileMemory {
    fn read_bytes(&self, address: u64, size: usize) -> Result<Vec<u8>> {
        if size == 0 {
            return Ok(Vec::new());
        }

        let guard = self.data.read();
        let mut out = Vec::with_capacity(size);
        let mut cursor = address;

        while out.len() < size {
            let slice = self.find_slice(cursor).ok_or_else(|| {
                FrameworkError::MemoryError(format!(
                    "Address 0x{:x} is not mapped in '{}'",
                    cursor, self.name
                ))
            })?;

            let rel = (cursor - slice.va_start) as usize;
            let available_in_slice = (slice.va_end - cursor) as usize;
            let to_read = (size - out.len()).min(available_in_slice);

            for i in 0..to_read {
                let slice_offset = rel + i;
                if slice_offset < slice.raw_size {
                    let file_idx = slice.file_offset + slice_offset;
                    out.push(*guard.get(file_idx).unwrap_or(&0));
                } else {
                    out.push(0);
                }
            }

            cursor = cursor.checked_add(to_read as u64).ok_or_else(|| {
                FrameworkError::MemoryError("Address overflow while reading".to_string())
            })?;
        }

        Ok(out)
    }

    fn write_bytes(&self, address: u64, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }

        let mut guard = self.data.write();
        let mut cursor = address;
        let mut written = 0usize;

        while written < data.len() {
            let slice = self.find_slice(cursor).ok_or_else(|| {
                FrameworkError::MemoryError(format!(
                    "Address 0x{:x} is not mapped in '{}'",
                    cursor, self.name
                ))
            })?;

            let rel = (cursor - slice.va_start) as usize;
            let available_in_raw = slice.raw_size.saturating_sub(rel);
            if available_in_raw == 0 {
                return Err(FrameworkError::MemoryError(format!(
                    "Address 0x{:x} has no file-backed storage to patch",
                    cursor
                )));
            }

            let to_write = (data.len() - written).min(available_in_raw);
            let file_idx = slice.file_offset + rel;
            if file_idx + to_write > guard.len() {
                return Err(FrameworkError::MemoryError(format!(
                    "Write at 0x{:x} exceeds file bounds",
                    cursor
                )));
            }

            guard[file_idx..file_idx + to_write].copy_from_slice(&data[written..written + to_write]);
            written += to_write;
            cursor += to_write as u64;
        }

        Ok(())
    }

    fn regions(&self) -> Result<Vec<MemoryRegion>> {
        Ok(self
            .slices
            .iter()
            .map(|s| MemoryRegion {
                start: s.va_start,
                end: s.va_end,
                size: (s.va_end - s.va_start) as usize,
                permissions: s.permissions.clone(),
                name: s.name.clone(),
            })
            .collect())
    }

    fn base_address(&self) -> Result<u64> {
        Ok(self.base_address)
    }

    fn is_readable(&self, address: u64) -> bool {
        self.find_slice(address)
            .is_some_and(|s| s.permissions.read)
    }

    fn get_name(&self) -> &str {
        &self.name
    }

    fn save_to_file(&self, path: &Path) -> Result<()> {
        self.save(path)
    }
}

fn parse_image_layout(
    bytes: &[u8],
    base_override: Option<u64>,
    file_name: &str,
) -> (u64, Vec<MappedSlice>) {
    if let Some(layout) = try_parse_pe(bytes, base_override) {
        return layout;
    }
    if let Some(layout) = try_parse_elf(bytes, base_override) {
        return layout;
    }

    let base = base_override.unwrap_or(0);
    let len = bytes.len();
    let slices = if len == 0 {
        Vec::new()
    } else {
        vec![MappedSlice {
            va_start: base,
            va_end: base + len as u64,
            file_offset: 0,
            raw_size: len,
            permissions: Permissions::new(true, true, true),
            name: Some(file_name.to_string()),
        }]
    };
    (base, slices)
}

fn try_parse_pe(bytes: &[u8], base_override: Option<u64>) -> Option<(u64, Vec<MappedSlice>)> {
    if bytes.len() < 0x40 || &bytes[0..2] != b"MZ" {
        return None;
    }

    let lfanew = read_u32_le(bytes, 0x3c)? as usize;
    if bytes.get(lfanew..lfanew + 4)? != b"PE\0\0" {
        return None;
    }

    let coff_offset = lfanew + 4;
    let num_sections = read_u16_le(bytes, coff_offset + 2)? as usize;
    let opt_size = read_u16_le(bytes, coff_offset + 16)? as usize;
    let opt_offset = coff_offset + 20;
    if opt_size < 24 || opt_offset + opt_size > bytes.len() {
        return None;
    }

    let magic = read_u16_le(bytes, opt_offset)?;
    let (image_base, size_of_headers) = match magic {
        0x10b => {
            if opt_size < 64 {
                return None;
            }
            (
                read_u32_le(bytes, opt_offset + 28)? as u64,
                read_u32_le(bytes, opt_offset + 60)? as usize,
            )
        }
        0x20b => {
            if opt_size < 64 {
                return None;
            }
            (
                read_u64_le(bytes, opt_offset + 24)?,
                read_u32_le(bytes, opt_offset + 60)? as usize,
            )
        }
        _ => return None,
    };

    let base = base_override.unwrap_or(image_base);
    let mut slices = Vec::new();

    if size_of_headers > 0 {
        let raw = size_of_headers.min(bytes.len());
        slices.push(MappedSlice {
            va_start: base,
            va_end: base + size_of_headers as u64,
            file_offset: 0,
            raw_size: raw,
            permissions: Permissions::new(true, false, false),
            name: Some("headers".to_string()),
        });
    }

    let sec_table = opt_offset + opt_size;
    for i in 0..num_sections {
        let sec = sec_table + i * 40;
        if sec + 40 > bytes.len() {
            break;
        }

        let raw_name = &bytes[sec..sec + 8];
        let name_end = raw_name.iter().position(|&b| b == 0).unwrap_or(8);
        let name = String::from_utf8_lossy(&raw_name[..name_end]).to_string();

        let virtual_size = read_u32_le(bytes, sec + 8)? as usize;
        let virtual_addr = read_u32_le(bytes, sec + 12)? as u64;
        let size_of_raw_data = read_u32_le(bytes, sec + 16)? as usize;
        let ptr_to_raw_data = read_u32_le(bytes, sec + 20)? as usize;
        let characteristics = read_u32_le(bytes, sec + 36)?;

        let mapped_size = virtual_size.max(size_of_raw_data);
        if mapped_size == 0 {
            continue;
        }

        let file_offset = ptr_to_raw_data.min(bytes.len());
        let raw_size = size_of_raw_data.min(bytes.len().saturating_sub(file_offset));

        // IMAGE_SCN_MEM_EXECUTE = 0x20000000, READ = 0x40000000, WRITE = 0x80000000
        let r = (characteristics & 0x4000_0000) != 0 || (characteristics & 0x2000_0000) != 0;
        let w = (characteristics & 0x8000_0000) != 0;
        let x = (characteristics & 0x2000_0000) != 0;

        slices.push(MappedSlice {
            va_start: base + virtual_addr,
            va_end: base + virtual_addr + mapped_size as u64,
            file_offset,
            raw_size,
            permissions: Permissions::new(r, w, x),
            name: Some(name),
        });
    }

    slices.sort_by_key(|s| s.va_start);
    Some((base, slices))
}

fn try_parse_elf(bytes: &[u8], base_override: Option<u64>) -> Option<(u64, Vec<MappedSlice>)> {
    if bytes.len() < 52 || &bytes[0..4] != b"\x7fELF" {
        return None;
    }

    let class = bytes[4];
    let endian = bytes[5];
    if endian != 1 && endian != 2 {
        return None;
    }
    let le = endian == 1;

    struct Segment {
        p_offset: usize,
        p_vaddr: u64,
        p_filesz: usize,
        p_memsz: usize,
        p_flags: u32,
    }

    let mut segments = Vec::new();
    let mut section_names: Vec<(u64, u64, String)> = Vec::new();

    match class {
        1 => {
            if bytes.len() < 52 {
                return None;
            }
            let e_phoff = read_u32(bytes, 28, le)? as usize;
            let e_shoff = read_u32(bytes, 32, le)? as usize;
            let e_phentsize = read_u16(bytes, 42, le)? as usize;
            let e_phnum = read_u16(bytes, 44, le)? as usize;
            let e_shentsize = read_u16(bytes, 46, le)? as usize;
            let e_shnum = read_u16(bytes, 48, le)? as usize;
            let e_shstrndx = read_u16(bytes, 50, le)? as usize;

            for i in 0..e_phnum {
                let off = e_phoff.checked_add(i * e_phentsize)?;
                if e_phentsize < 32 || off + 32 > bytes.len() {
                    break;
                }
                if read_u32(bytes, off, le)? == 1 {
                    segments.push(Segment {
                        p_offset: read_u32(bytes, off + 4, le)? as usize,
                        p_vaddr: read_u32(bytes, off + 8, le)? as u64,
                        p_filesz: read_u32(bytes, off + 16, le)? as usize,
                        p_memsz: read_u32(bytes, off + 20, le)? as usize,
                        p_flags: read_u32(bytes, off + 24, le)?,
                    });
                }
            }

            if e_shoff > 0 && e_shentsize >= 40 && e_shstrndx < e_shnum {
                let str_hdr = e_shoff + e_shstrndx * e_shentsize;
                if let (Some(str_off), Some(str_sz)) = (
                    read_u32(bytes, str_hdr + 16, le),
                    read_u32(bytes, str_hdr + 20, le),
                ) {
                    let str_table = bytes.get(str_off as usize..(str_off + str_sz) as usize);
                    if let Some(str_table) = str_table {
                        for i in 0..e_shnum {
                            let off = e_shoff + i * e_shentsize;
                            if off + 40 > bytes.len() {
                                break;
                            }
                            let sh_name = read_u32(bytes, off, le)? as usize;
                            let sh_addr = read_u32(bytes, off + 12, le)? as u64;
                            let sh_size = read_u32(bytes, off + 20, le)? as u64;
                            if sh_addr != 0 && sh_size != 0 {
                                if let Some(name) = read_cstr(str_table, sh_name) {
                                    section_names.push((sh_addr, sh_addr + sh_size, name));
                                }
                            }
                        }
                    }
                }
            }
        }
        2 => {
            if bytes.len() < 64 {
                return None;
            }
            let e_phoff = read_u64(bytes, 32, le)? as usize;
            let e_shoff = read_u64(bytes, 40, le)? as usize;
            let e_phentsize = read_u16(bytes, 54, le)? as usize;
            let e_phnum = read_u16(bytes, 56, le)? as usize;
            let e_shentsize = read_u16(bytes, 58, le)? as usize;
            let e_shnum = read_u16(bytes, 60, le)? as usize;
            let e_shstrndx = read_u16(bytes, 62, le)? as usize;

            for i in 0..e_phnum {
                let off = e_phoff.checked_add(i * e_phentsize)?;
                if e_phentsize < 56 || off + 56 > bytes.len() {
                    break;
                }
                if read_u32(bytes, off, le)? == 1 {
                    segments.push(Segment {
                        p_flags: read_u32(bytes, off + 4, le)?,
                        p_offset: read_u64(bytes, off + 8, le)? as usize,
                        p_vaddr: read_u64(bytes, off + 16, le)?,
                        p_filesz: read_u64(bytes, off + 32, le)? as usize,
                        p_memsz: read_u64(bytes, off + 40, le)? as usize,
                    });
                }
            }

            if e_shoff > 0 && e_shentsize >= 64 && e_shstrndx < e_shnum {
                let str_hdr = e_shoff + e_shstrndx * e_shentsize;
                if let (Some(str_off), Some(str_sz)) = (
                    read_u64(bytes, str_hdr + 24, le),
                    read_u64(bytes, str_hdr + 32, le),
                ) {
                    let str_table = bytes.get(str_off as usize..(str_off + str_sz) as usize);
                    if let Some(str_table) = str_table {
                        for i in 0..e_shnum {
                            let off = e_shoff + i * e_shentsize;
                            if off + 64 > bytes.len() {
                                break;
                            }
                            let sh_name = read_u32(bytes, off, le)? as usize;
                            let sh_addr = read_u64(bytes, off + 16, le)?;
                            let sh_size = read_u64(bytes, off + 32, le)?;
                            if sh_addr != 0 && sh_size != 0 {
                                if let Some(name) = read_cstr(str_table, sh_name) {
                                    section_names.push((sh_addr, sh_addr + sh_size, name));
                                }
                            }
                        }
                    }
                }
            }
        }
        _ => return None,
    }

    if segments.is_empty() {
        return None;
    }

    let natural_base = segments.iter().map(|s| s.p_vaddr).min().unwrap_or(0);
    let base = base_override.unwrap_or(natural_base);
    let delta = base.wrapping_sub(natural_base);

    let mut slices = Vec::with_capacity(segments.len());
    for seg in segments {
        if seg.p_memsz == 0 {
            continue;
        }
        let va_start = seg.p_vaddr.wrapping_add(delta);
        let va_end = va_start.saturating_add(seg.p_memsz as u64);
        let file_offset = seg.p_offset.min(bytes.len());
        let raw_size = seg.p_filesz.min(bytes.len().saturating_sub(file_offset));

        let r = (seg.p_flags & 4) != 0;
        let w = (seg.p_flags & 2) != 0;
        let x = (seg.p_flags & 1) != 0;

        let contained: Vec<&str> = section_names
            .iter()
            .filter(|(s, e, _)| *s >= seg.p_vaddr && *e <= seg.p_vaddr + seg.p_memsz as u64)
            .map(|(_, _, n)| n.as_str())
            .collect();
        let name = if contained.is_empty() {
            Some("LOAD".to_string())
        } else {
            Some(format!("LOAD ({})", contained.join(", ")))
        };

        slices.push(MappedSlice {
            va_start,
            va_end,
            file_offset,
            raw_size,
            permissions: Permissions::new(r, w, x),
            name,
        });
    }

    slices.sort_by_key(|s| s.va_start);
    Some((base, slices))
}

fn read_cstr(table: &[u8], offset: usize) -> Option<String> {
    let slice = table.get(offset..)?;
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    let s = String::from_utf8_lossy(&slice[..end]).to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Option<u16> {
    read_u16(bytes, offset, true)
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    read_u32(bytes, offset, true)
}

fn read_u64_le(bytes: &[u8], offset: usize) -> Option<u64> {
    read_u64(bytes, offset, true)
}

fn read_u16(bytes: &[u8], offset: usize, le: bool) -> Option<u16> {
    let arr: [u8; 2] = bytes.get(offset..offset + 2)?.try_into().ok()?;
    Some(if le {
        u16::from_le_bytes(arr)
    } else {
        u16::from_be_bytes(arr)
    })
}

fn read_u32(bytes: &[u8], offset: usize, le: bool) -> Option<u32> {
    let arr: [u8; 4] = bytes.get(offset..offset + 4)?.try_into().ok()?;
    Some(if le {
        u32::from_le_bytes(arr)
    } else {
        u32::from_be_bytes(arr)
    })
}

fn read_u64(bytes: &[u8], offset: usize, le: bool) -> Option<u64> {
    let arr: [u8; 8] = bytes.get(offset..offset + 8)?.try_into().ok()?;
    Some(if le {
        u64::from_le_bytes(arr)
    } else {
        u64::from_be_bytes(arr)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_raw_file_and_supports_patch_save() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file_path = dir.path().join("raw.bin");
        std::fs::write(&file_path, b"\x00\x01\x02SECRET\xff").expect("write");

        let mem = FileMemory::open(file_path.to_str().unwrap(), Some(0x1000)).expect("open");
        assert_eq!(mem.base_address().unwrap(), 0x1000);
        assert_eq!(mem.read_bytes(0x1003, 6).unwrap(), b"SECRET");

        mem.write_bytes(0x1003, b"PATCHD").expect("patch");
        let patched_path = dir.path().join("patched.bin");
        mem.save(&patched_path).expect("save");
        assert_eq!(
            std::fs::read(&patched_path).unwrap(),
            b"\x00\x01\x02PATCHD\xff"
        );
    }

    #[test]
    fn parses_minimal_pe32_plus_sections() {
        let mut buf = vec![0u8; 0x600];
        buf[0..2].copy_from_slice(b"MZ");
        buf[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        buf[0x80..0x84].copy_from_slice(b"PE\0\0");
        // COFF: NumberOfSections = 1, SizeOfOptionalHeader = 0xf0
        buf[0x84 + 2..0x84 + 4].copy_from_slice(&1u16.to_le_bytes());
        buf[0x84 + 16..0x84 + 18].copy_from_slice(&0xf0u16.to_le_bytes());
        // OptionalHeader: PE32+ magic 0x20b
        let opt = 0x84 + 20;
        buf[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        buf[opt + 24..opt + 32].copy_from_slice(&0x14000_0000u64.to_le_bytes());
        buf[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes());
        // Section header at opt + 0xf0
        let sec = opt + 0xf0;
        buf[sec..sec + 6].copy_from_slice(b".rdata");
        buf[sec + 8..sec + 12].copy_from_slice(&0x100u32.to_le_bytes()); // VirtualSize
        buf[sec + 12..sec + 16].copy_from_slice(&0x2000u32.to_le_bytes()); // VirtualAddress
        buf[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfRawData
        buf[sec + 20..sec + 24].copy_from_slice(&0x400u32.to_le_bytes()); // PointerToRawData
        buf[sec + 36..sec + 40].copy_from_slice(&0x4000_0040u32.to_le_bytes()); // RDATA
        buf[0x400..0x405].copy_from_slice(b"HELLO");

        let mem = FileMemory::from_bytes("test.exe", buf, None).expect("parse PE");
        assert_eq!(mem.base_address().unwrap(), 0x14000_0000);
        assert_eq!(mem.read_bytes(0x14000_2000, 5).unwrap(), b"HELLO");
        assert_eq!(mem.va_to_file_offset(0x14000_2002), Some(0x402));
        assert_eq!(mem.file_offset_to_va(0x402), Some(0x14000_2002));
        let regions = mem.regions().unwrap();
        assert_eq!(regions.len(), 2);
        assert_eq!(regions[1].name.as_deref(), Some(".rdata"));
    }

    #[test]
    fn parses_minimal_elf64_load_segment() {
        let mut buf = vec![0u8; 0x300];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // ELF64
        buf[5] = 1; // LE
        buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        buf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum

        let ph = 64;
        buf[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        buf[ph + 4..ph + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
        buf[ph + 8..ph + 16].copy_from_slice(&0x100u64.to_le_bytes()); // p_offset
        buf[ph + 16..ph + 24].copy_from_slice(&0x401000u64.to_le_bytes()); // p_vaddr
        buf[ph + 32..ph + 40].copy_from_slice(&0x100u64.to_le_bytes()); // p_filesz
        buf[ph + 40..ph + 48].copy_from_slice(&0x200u64.to_le_bytes()); // p_memsz
        buf[0x100..0x108].copy_from_slice(b"ELF_CODE");

        let mem = FileMemory::from_bytes("test.elf", buf, None).expect("parse ELF");
        assert_eq!(mem.base_address().unwrap(), 0x401000);
        assert_eq!(mem.read_bytes(0x401000, 8).unwrap(), b"ELF_CODE");
        // BSS-подобный хвост между p_filesz и p_memsz заполняется нулями
        assert_eq!(mem.read_bytes(0x401100, 4).unwrap(), [0, 0, 0, 0]);
    }
}
