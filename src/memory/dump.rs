// Copyright (C) 2026 NablaShell. All rights reserved.
// Licensed under the Functional Source License, Version 1.1, ALv2 Future License.
// See LICENSE file for details.

use crate::error::{FrameworkError, Result};
use crate::memory::{MemoryBackend, MemoryRegion, Permissions};
use memmap2::Mmap;
use serde::Serialize;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

/// Размер блока чтения памяти при дампе. Крупные блоки уменьшают число
/// системных вызовов, но не позволяют выделять гигабайтные буферы.
const DEFAULT_DUMP_CHUNK_SIZE: usize = 4 * 1024 * 1024;

/// Фильтр регионов для [`dump_process_memory`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegionFilter {
    /// Читаемые и записываемые анонимные регионы без файловых библиотек.
    Rw,
    Readable,
    Writable,
    Executable,
    /// Файловые отображения модулей (EXE/DLL), без системных библиотек.
    Image,
    /// `[heap]` на Linux и анонимная rw-память на остальных платформах.
    Heap,
    /// `[stack]` / `[stack:<tid>]` на Linux.
    Stack,
    /// Стеки всех потоков, включая Wine/Proton.
    ///
    /// Под Wine стеки Windows-потоков — это анонимные rw-отображения без
    /// имени, поэтому [`Self::Stack`] их не видит. Фильтр дополнительно
    /// берёт анонимные rw-регионы размером от 64 КиБ до 32 МиБ — так
    /// выглядят стеки потоков Wine, и туда попадают round keys в момент
    /// расшифровки.
    ThreadStacks,
    /// Все анонимные читаемые регионы (без файловых отображений).
    Anonymous,
    /// Все читаемые регионы.
    All,
}

impl RegionFilter {
    pub fn parse(value: &str) -> Result<Self> {
        let normalized = value.trim().to_ascii_lowercase();
        match normalized.as_str() {
            "" | "rw" | "readwrite" | "read-write" | "default" => Ok(Self::Rw),
            "readable" | "read" | "r" => Ok(Self::Readable),
            "writable" | "write" | "w" => Ok(Self::Writable),
            "executable" | "exec" | "x" | "rx" => Ok(Self::Executable),
            "image" | "module" | "modules" | "exe" => Ok(Self::Image),
            "heap" => Ok(Self::Heap),
            "stack" => Ok(Self::Stack),
            "thread_stacks" | "thread-stacks" | "stacks" | "wine_stacks" | "stack+anon" => {
                Ok(Self::ThreadStacks)
            }
            "anonymous" | "anon" => Ok(Self::Anonymous),
            "all" => Ok(Self::All),
            other => Err(FrameworkError::StepError(format!(
                "Unsupported region_filter '{}'. Use rw, readable, writable, executable, image, heap, stack, thread_stacks, anonymous or all",
                other
            ))),
        }
    }

    pub fn matches(&self, region: &MemoryRegion) -> bool {
        if !region.permissions.read || region.size == 0 {
            return false;
        }

        let name = region.name.as_deref();
        if is_special_skipped_region(name) {
            return false;
        }

        match self {
            Self::All => true,
            Self::Readable => true,
            Self::Writable => region.permissions.write,
            Self::Executable => region.permissions.execute,
            Self::Image => {
                is_file_backed_region(name) && !is_library_region(name)
            }
            Self::Anonymous => !is_file_backed_region(name),
            Self::Heap => {
                is_heap_region(name)
                    || (!is_file_backed_region(name) && region.permissions.write)
            }
            Self::Stack => name.is_some_and(|n| n.starts_with("[stack")),
            Self::ThreadStacks => {
                name.is_some_and(|n| n.starts_with("[stack"))
                    || (name.is_none()
                        && region.permissions.write
                        && !region.permissions.execute
                        && (64 * 1024..=32 * 1024 * 1024).contains(&region.size))
            }
            Self::Rw => {
                region.permissions.write
                    && !is_library_region(name)
                    && !is_file_backed_region(name)
            }
        }
    }
}

/// Параметры создания дампа.
#[derive(Debug, Clone)]
pub struct DumpOptions {
    pub region_filter: RegionFilter,
    /// 0 — без ограничения; иначе суммарный лимит, обрезаемый по регионам.
    pub max_size: usize,
    pub include_maps: bool,
    pub chunk_size: usize,
}

impl Default for DumpOptions {
    fn default() -> Self {
        Self {
            region_filter: RegionFilter::Rw,
            max_size: 0,
            include_maps: true,
            chunk_size: DEFAULT_DUMP_CHUNK_SIZE,
        }
    }
}

impl DumpOptions {
    pub fn with_region_filter(region_filter: RegionFilter) -> Self {
        Self {
            region_filter,
            ..Self::default()
        }
    }
}

/// Запись манифеста `<output>.maps`.
#[derive(Debug, Clone, Serialize)]
pub struct DumpManifestEntry {
    pub start: u64,
    pub end: u64,
    pub perms: String,
    /// Смещение начала отображённого файла (для карт памяти без него — 0).
    pub offset: u64,
    pub size: usize,
    /// Смещение региона внутри файла дампа.
    pub file_offset: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// Результат создания дампа.
#[derive(Debug, Clone)]
pub struct DumpReport {
    pub path: PathBuf,
    pub manifest_path: Option<PathBuf>,
    pub dumped_bytes: u64,
    pub regions_count: usize,
    pub selected_regions: usize,
    pub truncated: bool,
}

impl DumpReport {
    pub fn manifest_path_string(&self) -> Option<String> {
        self.manifest_path
            .as_ref()
            .map(|path| path.to_string_lossy().into_owned())
    }
}

/// Выгружает выбранные регионы процесса в один бинарный файл.
///
/// Нечитаемые страницы не приводят к ошибке: успешно прочитанные данные
/// записываются, а пропуски внутри региона заполняются нулями, чтобы
/// `file_offset` в манифесте оставался корректным. Регион, из которого не
/// удалось прочитать ни одного байта, в манифест не попадает.
pub fn dump_process_memory<B: MemoryBackend + ?Sized>(
    backend: &B,
    output: &Path,
    options: &DumpOptions,
) -> Result<DumpReport> {
    if let Some(parent) = output.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            return Err(FrameworkError::IoError(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("Output directory '{}' does not exist", parent.display()),
            )));
        }
    }

    let all_regions = backend.regions()?;
    let (selected, truncated) = select_regions(&all_regions, options);

    if truncated {
        log::warn!(
            "dump_memory: max_size limit ({} bytes) reached, dump truncated by regions",
            options.max_size
        );
        println!(
            "[DUMP] WARNING: max_size limit ({} bytes) reached, dump truncated by regions",
            options.max_size
        );
    }

    let file = File::create(output)?;
    let mut writer = BufWriter::new(file);
    let chunk_size = options.chunk_size.max(1);

    let mut manifest = Vec::new();
    let mut file_offset = 0u64;
    let mut actual_bytes = 0u64;

    for region in &selected {
        let Some((region_offset, read)) =
            dump_region(backend, region, &mut writer, &mut file_offset, chunk_size)?
        else {
            continue;
        };

        actual_bytes += read;
        manifest.push(DumpManifestEntry {
            start: region.start,
            end: region.end,
            perms: permissions_string(region),
            offset: 0,
            size: region.size,
            file_offset: region_offset,
            name: region.name.clone(),
        });
    }

    writer.flush()?;

    let manifest_path = if options.include_maps {
        let manifest_path = map_path_for(output);
        let manifest_file = File::create(&manifest_path)?;
        serde_json::to_writer_pretty(BufWriter::new(manifest_file), &manifest).map_err(|e| {
            FrameworkError::MemoryError(format!("Failed to write dump manifest: {}", e))
        })?;
        Some(manifest_path)
    } else {
        None
    };

    Ok(DumpReport {
        path: output.to_path_buf(),
        manifest_path,
        dumped_bytes: actual_bytes,
        regions_count: manifest.len(),
        selected_regions: selected.len(),
        truncated,
    })
}

/// Создаёт `<output>.maps`, сохраняя расширение исходного имени.
pub fn map_path_for(output: &Path) -> PathBuf {
    let mut path = output.as_os_str().to_os_string();
    path.push(".maps");
    PathBuf::from(path)
}

fn select_regions(regions: &[MemoryRegion], options: &DumpOptions) -> (Vec<MemoryRegion>, bool) {
    let mut selected = Vec::new();
    let mut total = 0usize;
    let mut truncated = false;

    for region in regions {
        if !options.region_filter.matches(region) {
            continue;
        }

        if options.max_size > 0 {
            let next = total.saturating_add(region.size);
            if next > options.max_size {
                truncated = true;
                break;
            }
            total = next;
        }

        selected.push(region.clone());
    }

    (selected, truncated)
}

fn dump_region<B: MemoryBackend + ?Sized, W: Write>(
    backend: &B,
    region: &MemoryRegion,
    writer: &mut W,
    file_offset: &mut u64,
    chunk_size: usize,
) -> Result<Option<(u64, u64)>> {
    let mut address = region.start;
    let mut region_offset = 0u64;
    let mut wrote_any = false;
    let mut pending_gap = 0u64;
    let mut read_bytes = 0u64;

    while address < region.end {
        let remaining = (region.end - address) as usize;
        let to_read = remaining.min(chunk_size);

        let data = backend.read_bytes(address, to_read).ok().filter(|d| !d.is_empty());

        match data {
            Some(bytes) => {
                let bytes = if bytes.len() > to_read {
                    &bytes[..to_read]
                } else {
                    &bytes[..]
                };

                if !wrote_any {
                    wrote_any = true;
                    region_offset = *file_offset;
                }

                if pending_gap > 0 {
                    write_zeroes(writer, pending_gap)?;
                    *file_offset += pending_gap;
                    pending_gap = 0;
                }

                writer.write_all(bytes)?;
                *file_offset += bytes.len() as u64;
                read_bytes += bytes.len() as u64;

                // Частичное чтение (например, граница доступной страницы):
                // сохраняем размер региона, заполняя остаток нулями.
                let missing = to_read - bytes.len();
                if missing > 0 {
                    write_zeroes(writer, missing as u64)?;
                    *file_offset += missing as u64;
                }
            }
            None => {
                if wrote_any {
                    write_zeroes(writer, to_read as u64)?;
                    *file_offset += to_read as u64;
                } else {
                    // Первые страницы региона не читаются — попробуем следующие,
                    // но пока ничего не пишем, чтобы не оставлять пустых дыр.
                    pending_gap += to_read as u64;
                }
            }
        }

        address += to_read as u64;
    }

    if !wrote_any {
        log::warn!(
            "dump_memory: region 0x{:x}-0x{:x} is unreadable, skipped",
            region.start,
            region.end
        );
        return Ok(None);
    }

    Ok(Some((region_offset, read_bytes)))
}

fn permissions_string(region: &MemoryRegion) -> String {
    format!(
        "{}{}{}",
        if region.permissions.read { 'r' } else { '-' },
        if region.permissions.write { 'w' } else { '-' },
        if region.permissions.execute { 'x' } else { '-' },
    )
}

fn write_zeroes<W: Write>(writer: &mut W, mut count: u64) -> Result<()> {
    static ZEROES: [u8; 64 * 1024] = [0u8; 64 * 1024];
    while count > 0 {
        let chunk = count.min(ZEROES.len() as u64) as usize;
        writer.write_all(&ZEROES[..chunk])?;
        count -= chunk as u64;
    }
    Ok(())
}

fn is_special_skipped_region(name: Option<&str>) -> bool {
    matches!(name, Some("[vvar]") | Some("[vsyscall]") | Some("[vdso]"))
        || name.is_some_and(|n| n.contains("[vdso]"))
}

fn is_heap_region(name: Option<&str>) -> bool {
    name.is_some_and(|n| n == "[heap]" || n.starts_with("[heap"))
}

fn is_library_region(name: Option<&str>) -> bool {
    let Some(name) = name else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".so")
        || lower.contains(".so.")
        || lower.ends_with(".dll")
        || lower.ends_with(".dylib")
        || lower.ends_with(".ocx")
}

fn is_file_backed_region(name: Option<&str>) -> bool {
    let Some(name) = name else {
        return false;
    };
    if name.starts_with('[') {
        return false;
    }
    name.starts_with('/')
        || name.contains('\\')
        || is_library_region(Some(name))
        || name.ends_with(".bin")
        || name.ends_with(".dat")
}

/// Реализация доступа к дампу памяти (файл)
pub struct DumpMemory {
    name: String,
    mmap: Mmap,
    base_address: u64,
    regions: Vec<MemoryRegion>,
}

impl DumpMemory {
    pub fn new(path: &str, base_address: u64) -> Result<Self> {
        let file = File::open(path)
            .map_err(|e| FrameworkError::MemoryError(
                format!("Failed to open dump file {}: {}", path, e)
            ))?;
        
        let mmap = unsafe {
            Mmap::map(&file)
                .map_err(|e| FrameworkError::MemoryError(
                    format!("Failed to mmap dump file: {}", e)
                ))?
        };
        
        let name = format!("dump:{}", path);
        
        // Создаем один регион для всего дампа
        let region = MemoryRegion {
            start: base_address,
            end: base_address + mmap.len() as u64,
            size: mmap.len(),
            permissions: Permissions::new(true, true, false),
            name: Some(path.to_string()),
        };
        
        Ok(Self {
            name,
            mmap,
            base_address,
            regions: vec![region],
        })
    }
    
    pub fn get_base_address(&self) -> u64 {
        self.base_address
    }
    
    pub fn get_size(&self) -> usize {
        self.mmap.len()
    }
}

impl MemoryBackend for DumpMemory {
    fn read_bytes(&self, address: u64, size: usize) -> Result<Vec<u8>> {
        if address < self.base_address {
            return Err(FrameworkError::MemoryError(
                format!("Address 0x{:x} is below base address 0x{:x}", 
                        address, self.base_address)
            ));
        }
        
        let offset = (address - self.base_address) as usize;
        
        if offset + size > self.mmap.len() {
            return Err(FrameworkError::MemoryError(
                format!("Read at 0x{:x} exceeds dump size", address)
            ));
        }
        
        Ok(self.mmap[offset..offset + size].to_vec())
    }
    
    fn write_bytes(&self, _address: u64, _data: &[u8]) -> Result<()> {
        Err(FrameworkError::MemoryError(
            "Writing to dump files is not supported".to_string()
        ))
    }
    
    fn regions(&self) -> Result<Vec<MemoryRegion>> {
        Ok(self.regions.clone())
    }

    fn base_address(&self) -> Result<u64> {
        Ok(self.base_address)
    }
    
    fn is_readable(&self, address: u64) -> bool {
        address >= self.base_address && 
        address < self.base_address + self.mmap.len() as u64
    }
    
    fn get_name(&self) -> &str {
        &self.name
    }
}
