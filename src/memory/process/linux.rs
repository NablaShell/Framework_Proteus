// Copyright (C) 2026 NablaShell. All rights reserved.
// Licensed under the Functional Source License, Version 1.1, ALv2 Future License.
// See LICENSE file for details.

//! Linux-реализация доступа к памяти живого процесса через `/proc/<pid>/mem`
//! и разбор карты адресного пространства из `/proc/<pid>/maps`.

use crate::error::{FrameworkError, Result};
use crate::memory::{MemoryBackend, MemoryRegion, Permissions};
use std::fs::File;

/// Реализация доступа к памяти живого процесса через /proc/pid/mem (Linux)
pub struct ProcessMemory {
    pid: u32,
    name: String,
    mem_file: Option<File>,
    regions: Vec<MemoryRegion>,
    base_address: u64,
}

impl ProcessMemory {
    pub fn new(pid: u32) -> Result<Self> {
        let name = Self::get_process_name(pid)?;
        let regions = Self::parse_maps(pid)?;
        let base_address = Self::detect_main_module_base(pid, &regions);

        Ok(Self {
            pid,
            name,
            mem_file: None,
            regions,
            base_address,
        })
    }

    pub fn open(&mut self) -> Result<()> {
        if self.mem_file.is_none() {
            self.mem_file = Some(Self::open_mem_file(self.pid)?);
        }
        Ok(())
    }

    pub fn close(&mut self) {
        self.mem_file = None;
    }

    pub fn get_pid(&self) -> u32 {
        self.pid
    }

    /// Базовый адрес главного модуля процесса.
    pub fn main_module_base(&self) -> Option<u64> {
        (self.base_address != 0).then_some(self.base_address)
    }

    fn open_mem_file(pid: u32) -> Result<File> {
        let mem_path = format!("/proc/{}/mem", pid);
        File::open(&mem_path).map_err(|e| {
            FrameworkError::ProcessError(format!("Failed to open {}: {}", mem_path, e))
        })
    }

    fn get_process_name(pid: u32) -> Result<String> {
        let comm_path = format!("/proc/{}/comm", pid);
        let name = std::fs::read_to_string(&comm_path)
            .map_err(|e| {
                FrameworkError::ProcessError(format!("Failed to read {}: {}", comm_path, e))
            })?
            .trim()
            .to_string();
        Ok(name)
    }

    fn parse_maps(pid: u32) -> Result<Vec<MemoryRegion>> {
        let maps_path = format!("/proc/{}/maps", pid);
        let content = std::fs::read_to_string(&maps_path).map_err(|e| {
            FrameworkError::ProcessError(format!("Failed to read {}: {}", maps_path, e))
        })?;

        let mut regions = Vec::new();
        for line in content.lines() {
            if let Some(region) = parse_maps_line(line) {
                regions.push(region);
            }
        }

        Ok(regions)
    }

    /// Определяет базу главного модуля по ссылке `/proc/<pid>/exe` и карте
    /// памяти. Берётся минимальный адрес среди регионов исполняемого файла.
    fn detect_main_module_base(pid: u32, regions: &[MemoryRegion]) -> u64 {
        if let Ok(exe) = std::fs::read_link(format!("/proc/{}/exe", pid)) {
            let exe_path = exe.to_string_lossy();
            let exe_name = exe
                .file_name()
                .map(|name| name.to_string_lossy().into_owned());

            let mut base: Option<u64> = None;
            for region in regions {
                let Some(name) = region.name.as_deref() else {
                    continue;
                };
                let clean_name = name.strip_suffix(" (deleted)").unwrap_or(name);
                let matches = clean_name == exe_path.as_ref()
                    || exe_name
                        .as_deref()
                        .is_some_and(|file_name| clean_name.ends_with(file_name));

                if matches {
                    base = Some(base.map_or(region.start, |current| current.min(region.start)));
                }
            }

            if let Some(base) = base {
                return base;
            }
        }

        regions
            .iter()
            .find(|region| region.name.is_some())
            .map(|region| region.start)
            .unwrap_or(0)
    }

    pub fn find_region(&self, address: u64) -> Option<&MemoryRegion> {
        self.regions.iter().find(|r| r.contains(address))
    }

    pub fn get_regions_with_permission(&self, perm: &Permissions) -> Vec<&MemoryRegion> {
        self.regions
            .iter()
            .filter(|r| {
                (perm.read && r.permissions.read)
                    || (perm.write && r.permissions.write)
                    || (perm.execute && r.permissions.execute)
            })
            .collect()
    }
}

impl MemoryBackend for ProcessMemory {
    fn read_bytes(&self, address: u64, size: usize) -> Result<Vec<u8>> {
        use std::os::unix::fs::FileExt;

        if size == 0 {
            return Ok(Vec::new());
        }

        let mut buffer = vec![0u8; size];

        // Если файл уже открыт — переиспользуем его (pread потокобезопасен).
        // Иначе открываем на время чтения, как в прежней реализации.
        let bytes_read = if let Some(file) = &self.mem_file {
            file.read_at(&mut buffer, address).map_err(|e| {
                FrameworkError::MemoryError(format!(
                    "Failed to read memory at 0x{:x}: {}",
                    address, e
                ))
            })?
        } else {
            let file = Self::open_mem_file(self.pid)?;
            file.read_at(&mut buffer, address).map_err(|e| {
                FrameworkError::MemoryError(format!(
                    "Failed to read memory at 0x{:x}: {}",
                    address, e
                ))
            })?
        };

        buffer.truncate(bytes_read);

        if bytes_read == 0 {
            return Err(FrameworkError::MemoryError(format!(
                "No data read at address 0x{:x}",
                address
            )));
        }

        Ok(buffer)
    }

    fn write_bytes(&self, address: u64, data: &[u8]) -> Result<()> {
        use std::os::unix::fs::FileExt;

        let mem_path = format!("/proc/{}/mem", self.pid);
        let file = File::options()
            .write(true)
            .open(&mem_path)
            .map_err(|e| {
                FrameworkError::ProcessError(format!(
                    "Failed to open {} for writing: {}",
                    mem_path, e
                ))
            })?;

        let bytes_written = file.write_at(data, address).map_err(|e| {
            FrameworkError::MemoryError(format!(
                "Failed to write memory at 0x{:x}: {}",
                address, e
            ))
        })?;

        if bytes_written != data.len() {
            return Err(FrameworkError::MemoryError(format!(
                "Partial write at 0x{:x}: {} of {} bytes",
                address,
                bytes_written,
                data.len()
            )));
        }

        Ok(())
    }

    fn regions(&self) -> Result<Vec<MemoryRegion>> {
        Ok(self.regions.clone())
    }

    fn base_address(&self) -> Result<u64> {
        if self.base_address == 0 {
            return Err(FrameworkError::MemoryError(format!(
                "Failed to determine main module base for process {}",
                self.pid
            )));
        }
        Ok(self.base_address)
    }

    fn is_readable(&self, address: u64) -> bool {
        self.find_region(address)
            .map(|region| region.permissions.read)
            .unwrap_or(false)
    }

    fn get_name(&self) -> &str {
        &self.name
    }
}

fn parse_maps_line(line: &str) -> Option<MemoryRegion> {
    // Пример: 00400000-00452000 r-xp 00000000 08:02 173521      /usr/bin/cat
    let parts: Vec<&str> = line.split_whitespace().collect();

    if parts.len() < 2 {
        return None;
    }

    let range: Vec<&str> = parts[0].split('-').collect();
    if range.len() != 2 {
        return None;
    }

    let start = u64::from_str_radix(range[0], 16).ok()?;
    let end = u64::from_str_radix(range[1], 16).ok()?;

    let perms = parts[1];
    let permissions = Permissions::new(
        perms.contains('r'),
        perms.contains('w'),
        perms.contains('x'),
    );

    let name = if parts.len() > 5 {
        Some(parts[5..].join(" "))
    } else {
        None
    };

    Some(MemoryRegion {
        start,
        end,
        size: (end - start) as usize,
        permissions,
        name,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_maps_line() {
        let line = "00400000-00452000 r-xp 00000000 08:02 173521 /usr/bin/cat";
        let region = parse_maps_line(line).unwrap();

        assert_eq!(region.start, 0x00400000);
        assert_eq!(region.end, 0x00452000);
        assert!(region.permissions.read);
        assert!(!region.permissions.write);
        assert!(region.permissions.execute);
        assert_eq!(region.name.as_deref(), Some("/usr/bin/cat"));
    }

    #[test]
    fn test_process_memory_new() {
        // Тест на текущем процессе
        let pid = std::process::id();
        let process = ProcessMemory::new(pid);
        assert!(process.is_ok());
    }
}
