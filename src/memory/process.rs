// Copyright (C) 2026 NablaShell. All rights reserved.
// Licensed under the Functional Source License, Version 1.1, ALv2 Future License.
// See LICENSE file for details.

//! Доступ к памяти живого процесса.
//!
//! Публичный API (`ProcessMemory`) одинаков на всех платформах, а реализация
//! выбирается на этапе компиляции:
//! * Linux — `/proc/<pid>/mem` и `/proc/<pid>/maps`;
//! * Windows — `OpenProcess` / `ReadProcessMemory` / `VirtualQueryEx` и ToolHelp32.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(not(any(target_os = "linux", target_os = "windows")))]
mod unsupported;
#[cfg(target_os = "windows")]
mod windows;

#[cfg(target_os = "linux")]
pub use linux::ProcessMemory;
#[cfg(not(any(target_os = "linux", target_os = "windows")))]
pub use unsupported::ProcessMemory;
#[cfg(target_os = "windows")]
pub use windows::ProcessMemory;
