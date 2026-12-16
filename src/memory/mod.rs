// Copyright (C) 2026 NablaShell. All rights reserved.
// Licensed under the Functional Source License, Version 1.1, ALv2 Future License.
// See LICENSE file for details.

pub mod process;
pub mod aead;
pub mod blockcipher;
pub mod dump;
pub mod file;
pub mod bruteforce;
pub mod scanner;
pub mod strings;

use crate::error::Result;
use std::ops::Range;

/// Единый интерфейс доступа к памяти (живой процесс или файл дампа).
///
/// Реализации обязаны быть потокобезопасными, так как AOB-сканер обходит
/// регионы параллельно через `rayon`.
pub trait MemoryBackend: Send + Sync {
    /// Читает байты из памяти по указанному адресу
    fn read_bytes(&self, address: u64, size: usize) -> Result<Vec<u8>>;

    /// Записывает байты в память по указанному адресу
    fn write_bytes(&self, address: u64, data: &[u8]) -> Result<()>;

    /// Возвращает регионы памяти с адресами, размером, правами и именем модуля
    fn regions(&self) -> Result<Vec<MemoryRegion>>;

    /// Возвращает базовый адрес главного (исполняемого) модуля
    fn base_address(&self) -> Result<u64>;

    /// Проверяет, доступен ли адрес для чтения
    fn is_readable(&self, address: u64) -> bool;

    /// Возвращает имя процесса или файла
    fn get_name(&self) -> &str;

    /// Сохраняет изменённый образ в файл (поддерживается файловыми бэкендами).
    fn save_to_file(&self, _path: &std::path::Path) -> Result<()> {
        Err(crate::error::FrameworkError::MemoryError(format!(
            "Saving to file is not supported by backend '{}'",
            self.get_name()
        )))
    }

    /// Устаревшее имя для [`MemoryBackend::regions`], сохранено для
    /// совместимости с существующими шагами пайплайна.
    fn get_memory_regions(&self) -> Result<Vec<MemoryRegion>> {
        self.regions()
    }
}

/// Имя трейта, использовавшееся до введения `MemoryBackend`.
/// Сохранено как псевдоним, чтобы не ломать публичный API и шаги пайплайна.
pub use MemoryBackend as MemoryAccessor;

/// Информация о регионе памяти
#[derive(Debug, Clone)]
pub struct MemoryRegion {
    pub start: u64,
    pub end: u64,
    pub size: usize,
    pub permissions: Permissions,
    pub name: Option<String>,
}

impl MemoryRegion {
    pub fn range(&self) -> Range<u64> {
        self.start..self.end
    }
    
    pub fn contains(&self, address: u64) -> bool {
        address >= self.start && address < self.end
    }
}

/// Права доступа к региону памяти
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Permissions {
    pub read: bool,
    pub write: bool,
    pub execute: bool,
}

impl Permissions {
    pub fn new(read: bool, write: bool, execute: bool) -> Self {
        Self { read, write, execute }
    }
    
    pub fn is_readable(&self) -> bool {
        self.read
    }
    
    pub fn is_writable(&self) -> bool {
        self.write
    }
    
    pub fn is_executable(&self) -> bool {
        self.execute
    }
}

/// Результат поиска паттерна
#[derive(Debug, Clone)]
pub struct ScanResult {
    pub address: u64,
    pub pattern: Vec<u8>,
    pub region: Option<MemoryRegion>,
}
