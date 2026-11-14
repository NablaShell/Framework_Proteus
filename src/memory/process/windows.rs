// Copyright (C) 2026 NablaShell. All rights reserved.
// Licensed under the Functional Source License, Version 1.1, ALv2 Future License.
// See LICENSE file for details.

//! Нативный Windows-бэкенд памяти.
//!
//! Регионы перечисляются через `VirtualQueryEx`, чтение выполняется через
//! `ReadProcessMemory`, а базовые адреса модулей и список процессов берутся
//! из снимков ToolHelp32.

use crate::error::{FrameworkError, Result};
use crate::memory::{MemoryBackend, MemoryRegion, Permissions};
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::Debug::{ReadProcessMemory, WriteProcessMemory};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, Process32FirstW, Process32NextW,
    MODULEENTRY32W, PROCESSENTRY32W, TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Memory::{
    VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, PAGE_EXECUTE_READ,
    PAGE_EXECUTE_READWRITE, PAGE_GUARD, PAGE_NOACCESS, PAGE_READONLY, PAGE_READWRITE,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_OPERATION, PROCESS_VM_READ, PROCESS_VM_WRITE,
};

/// Владеющий wrapper над Win32 `HANDLE`, закрывающий его ровно один раз.
struct OwnedHandle(HANDLE);

impl OwnedHandle {
    fn new(handle: HANDLE) -> Result<Self> {
        if handle == INVALID_HANDLE_VALUE || handle == 0 {
            // SAFETY: GetLastError не требует предусловий.
            let code = unsafe { GetLastError() };
            return Err(FrameworkError::ProcessError(format!(
                "Win32 returned an invalid handle (error {})",
                code
            )));
        }
        Ok(Self(handle))
    }

    fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: handle принадлежит этому wrapper'у и закрывается только здесь.
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

// SAFETY: Win32-хендлы — объекты ядра, с ними можно работать из любого потока.
// Владение уникально и синхронизируется самим wrapper'ом.
unsafe impl Send for OwnedHandle {}
unsafe impl Sync for OwnedHandle {}

struct ModuleInfo {
    name: String,
    path: String,
    base: u64,
    size: usize,
}

struct ProcessEntry {
    pid: u32,
    exe_name: String,
}

/// Реализация доступа к памяти живого процесса на Windows.
pub struct ProcessMemory {
    pid: u32,
    name: String,
    handle: Option<OwnedHandle>,
    regions: Vec<MemoryRegion>,
    modules: Vec<ModuleInfo>,
}

impl ProcessMemory {
    pub fn new(pid: u32) -> Result<Self> {
        let handle = OwnedHandle::new(Self::open_process(
            pid,
            PROCESS_VM_READ | PROCESS_QUERY_INFORMATION,
        )?)?;

        let name = snapshot_processes()
            .ok()
            .and_then(|entries| {
                entries
                    .into_iter()
                    .find(|entry| entry.pid == pid)
                    .map(|entry| entry.exe_name)
                    .filter(|name| !name.is_empty())
            })
            .unwrap_or_else(|| format!("process_{}", pid));

        // Снимок модулей может быть недоступен для защищённых процессов —
        // это не повод отказываться от работы с регионами памяти.
        let modules = snapshot_modules(pid).unwrap_or_default();
        let regions = query_regions(handle.raw(), &modules)?;

        Ok(Self {
            pid,
            name,
            handle: Some(handle),
            regions,
            modules,
        })
    }

    pub fn open(&mut self) -> Result<()> {
        if self.handle.is_none() {
            self.handle = Some(OwnedHandle::new(Self::open_process(
                self.pid,
                PROCESS_VM_READ | PROCESS_QUERY_INFORMATION,
            )?)?);
        }
        Ok(())
    }

    pub fn close(&mut self) {
        // OwnedHandle::drop закроет хендл.
        self.handle = None;
    }

    pub fn get_pid(&self) -> u32 {
        self.pid
    }

    /// Базовый адрес главного (исполняемого) модуля процесса.
    pub fn main_module_base(&self) -> Option<u64> {
        self.modules
            .iter()
            .find(|module| module.name.eq_ignore_ascii_case(&self.name))
            .or_else(|| self.modules.first())
            .map(|module| module.base)
            .filter(|base| *base != 0)
    }

    /// Базовый адрес произвольного загруженного модуля по имени или пути.
    pub fn module_base(&self, module: &str) -> Option<u64> {
        self.modules
            .iter()
            .find(|entry| {
                entry.name.eq_ignore_ascii_case(module)
                    || entry.path.eq_ignore_ascii_case(module)
                    || entry.path.ends_with(module)
            })
            .map(|entry| entry.base)
    }

    pub fn find_region(&self, address: u64) -> Option<&MemoryRegion> {
        self.regions.iter().find(|region| region.contains(address))
    }

    pub fn get_regions_with_permission(&self, perm: &Permissions) -> Vec<&MemoryRegion> {
        self.regions
            .iter()
            .filter(|region| {
                (perm.read && region.permissions.read)
                    || (perm.write && region.permissions.write)
                    || (perm.execute && region.permissions.execute)
            })
            .collect()
    }

    fn open_process(pid: u32, access: u32) -> Result<HANDLE> {
        // SAFETY: OpenProcess не имеет небезопасных предусловий; pid валиден
        // настолько, насколько его передал вызывающий код.
        let handle = unsafe { OpenProcess(access, 0, pid) };
        if handle == 0 || handle == INVALID_HANDLE_VALUE {
            // SAFETY: GetLastError не требует предусловий.
            let code = unsafe { GetLastError() };
            return Err(FrameworkError::ProcessError(format!(
                "OpenProcess failed for pid {} (error {})",
                pid, code
            )));
        }
        Ok(handle)
    }
}

impl MemoryBackend for ProcessMemory {
    fn read_bytes(&self, address: u64, size: usize) -> Result<Vec<u8>> {
        if size == 0 {
            return Ok(Vec::new());
        }

        let handle = self.handle.as_ref().ok_or_else(|| {
            FrameworkError::ProcessError("Process handle is closed".to_string())
        })?;

        let mut buffer = vec![0u8; size];
        let mut bytes_read = 0usize;

        // SAFETY: buffer валиден для записи size байт; ReadProcessMemory либо
        // заполнит его, либо вернёт ошибку и заполнит bytes_read.
        let success = unsafe {
            ReadProcessMemory(
                handle.raw(),
                address as *const c_void,
                buffer.as_mut_ptr() as *mut c_void,
                size,
                &mut bytes_read,
            )
        };

        let error_code = if success == 0 {
            // SAFETY: GetLastError не требует предусловий.
            Some(unsafe { GetLastError() })
        } else {
            None
        };

        buffer.truncate(bytes_read);

        if bytes_read == 0 {
            return Err(FrameworkError::MemoryError(format!(
                "Failed to read memory at 0x{:x} (error {})",
                address,
                error_code.unwrap_or(0)
            )));
        }

        // Частичное чтение (ERROR_PARTIAL_COPY) допустимо: сканер получит
        // столько данных, сколько удалось прочитать до границы региона.
        Ok(buffer)
    }

    fn write_bytes(&self, address: u64, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }

        // Основной хендл открыт только на чтение, поэтому для записи
        // запрашиваем отдельный хендл с нужными правами.
        let handle = OwnedHandle::new(Self::open_process(
            self.pid,
            PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION,
        )?)?;

        let mut bytes_written = 0usize;

        // SAFETY: data валиден для чтения data.len() байт; дескриптор получен
        // с PROCESS_VM_WRITE | PROCESS_VM_OPERATION.
        let success = unsafe {
            WriteProcessMemory(
                handle.raw(),
                address as *const c_void,
                data.as_ptr() as *const c_void,
                data.len(),
                &mut bytes_written,
            )
        };

        if success == 0 {
            // SAFETY: GetLastError не требует предусловий.
            let code = unsafe { GetLastError() };
            return Err(FrameworkError::MemoryError(format!(
                "WriteProcessMemory failed at 0x{:x} (error {})",
                address, code
            )));
        }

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
        self.main_module_base().ok_or_else(|| {
            FrameworkError::MemoryError(format!(
                "Failed to determine main module base for process {}",
                self.pid
            ))
        })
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

/// Перечисляет регионы через VirtualQueryEx, оставляя только `MEM_COMMIT`
/// регионы с правами на чтение и без `PAGE_GUARD` / `PAGE_NOACCESS`.
fn query_regions(handle: HANDLE, modules: &[ModuleInfo]) -> Result<Vec<MemoryRegion>> {
    let mut regions = Vec::new();
    let mut address: usize = 0;
    let mbi_size = size_of::<MEMORY_BASIC_INFORMATION>();

    loop {
        // SAFETY: MEMORY_BASIC_INFORMATION — POD-структура, zeroed допустим;
        // VirtualQueryEx пишет не более mbi_size байт.
        let mut info: MEMORY_BASIC_INFORMATION = unsafe { zeroed() };
        let written = unsafe {
            VirtualQueryEx(
                handle,
                address as *const c_void,
                &mut info,
                mbi_size,
            )
        };

        if written == 0 {
            break;
        }

        let base = info.BaseAddress as usize;
        let region_size = info.RegionSize;
        if region_size == 0 {
            break;
        }

        if info.State == MEM_COMMIT {
            if let Some(permissions) = permissions_from_protect(info.Protect) {
                let start = base as u64;
                let end = (base as u64).saturating_add(region_size as u64);
                let name = module_name_for(start, modules);

                regions.push(MemoryRegion {
                    start,
                    end,
                    size: region_size,
                    permissions,
                    name,
                });
            }
        }

        let next = base.saturating_add(region_size);
        if next <= address {
            // Защита от зацикливания при неожиданном ответе ядра.
            break;
        }
        address = next;
    }

    Ok(regions)
}

/// Преобразует Win32-флаги защиты в права доступа фреймворка.
///
/// Возвращает `None` для нечитаемых страниц: `PAGE_NOACCESS`, `PAGE_GUARD`
/// и всех прав, не входящих в явный белый список.
fn permissions_from_protect(protect: u32) -> Option<Permissions> {
    if protect & PAGE_GUARD != 0 || protect & PAGE_NOACCESS != 0 {
        return None;
    }

    match protect & 0xFF {
        PAGE_READONLY => Some(Permissions::new(true, false, false)),
        PAGE_READWRITE => Some(Permissions::new(true, true, false)),
        PAGE_EXECUTE_READ => Some(Permissions::new(true, false, true)),
        PAGE_EXECUTE_READWRITE => Some(Permissions::new(true, true, true)),
        _ => None,
    }
}

fn module_name_for(address: u64, modules: &[ModuleInfo]) -> Option<String> {
    modules
        .iter()
        .find(|module| {
            address >= module.base
                && address < module.base.saturating_add(module.size as u64)
        })
        .map(|module| module.name.clone())
}

fn create_snapshot(flags: u32, pid: u32) -> Result<OwnedHandle> {
    let mut last_error = 0;

    // Снимок ToolHelp может кратковременно вернуть ERROR_BAD_LENGTH из-за
    // гонки при загрузке модулей — повторяем несколько раз.
    for _ in 0..5 {
        // SAFETY: CreateToolhelp32Snapshot не имеет небезопасных предусловий.
        let handle = unsafe { CreateToolhelp32Snapshot(flags, pid) };
        if handle != INVALID_HANDLE_VALUE && handle != 0 {
            return OwnedHandle::new(handle);
        }
        // SAFETY: GetLastError не требует предусловий.
        last_error = unsafe { GetLastError() };
    }

    Err(FrameworkError::ProcessError(format!(
        "CreateToolhelp32Snapshot(flags=0x{:x}, pid={}) failed (error {})",
        flags, pid, last_error
    )))
}

fn snapshot_processes() -> Result<Vec<ProcessEntry>> {
    let snapshot = create_snapshot(TH32CS_SNAPPROCESS, 0)?;

    // SAFETY: PROCESSENTRY32W — POD-структура; dwSize обязателен перед вызовом.
    let mut entry: PROCESSENTRY32W = unsafe { zeroed() };
    entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;

    let mut processes = Vec::new();
    // SAFETY: snapshot валиден, entry корректно инициализирован.
    let mut has_entry = unsafe { Process32FirstW(snapshot.raw(), &mut entry) } != 0;

    while has_entry {
        processes.push(ProcessEntry {
            pid: entry.th32ProcessID,
            exe_name: wide_to_string(&entry.szExeFile),
        });

        // SAFETY: те же инварианты, что и для Process32FirstW.
        has_entry = unsafe { Process32NextW(snapshot.raw(), &mut entry) } != 0;
    }

    Ok(processes)
}

fn snapshot_modules(pid: u32) -> Result<Vec<ModuleInfo>> {
    let snapshot = create_snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid)?;

    // SAFETY: MODULEENTRY32W — POD-структура; dwSize обязателен перед вызовом.
    let mut entry: MODULEENTRY32W = unsafe { zeroed() };
    entry.dwSize = size_of::<MODULEENTRY32W>() as u32;

    let mut modules = Vec::new();
    // SAFETY: snapshot валиден, entry корректно инициализирован.
    let mut has_entry = unsafe { Module32FirstW(snapshot.raw(), &mut entry) } != 0;

    while has_entry {
        modules.push(ModuleInfo {
            name: wide_to_string(&entry.szModule),
            path: wide_to_string(&entry.szExePath),
            base: entry.modBaseAddr as u64,
            size: entry.modBaseSize as usize,
        });

        // SAFETY: те же инварианты, что и для Module32FirstW.
        has_entry = unsafe { Module32NextW(snapshot.raw(), &mut entry) } != 0;
    }

    Ok(modules)
}

fn wide_to_string(buffer: &[u16]) -> String {
    let len = buffer
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(buffer.len());
    String::from_utf16_lossy(&buffer[..len])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_permissions_from_protect() {
        assert!(permissions_from_protect(PAGE_READONLY).is_some());
        assert!(permissions_from_protect(PAGE_READWRITE).is_some());
        assert!(permissions_from_protect(PAGE_EXECUTE_READ).is_some());
        assert!(permissions_from_protect(PAGE_EXECUTE_READWRITE).is_some());
        assert!(permissions_from_protect(PAGE_NOACCESS).is_none());
        assert!(permissions_from_protect(PAGE_READWRITE | PAGE_GUARD).is_none());
    }

    #[test]
    fn test_process_memory_current_process() {
        let process = ProcessMemory::new(std::process::id());
        assert!(process.is_ok());
    }
}
