// Copyright (C) 2026 NablaShell. All rights reserved.
// Licensed under the Functional Source License, Version 1.1, ALv2 Future License.
// See LICENSE file for details.

//! Заглушка для платформ без нативного бэкенда памяти.

use crate::error::{FrameworkError, Result};
use crate::memory::{MemoryBackend, MemoryRegion, Permissions};

pub struct ProcessMemory {
    pid: u32,
}

impl ProcessMemory {
    pub fn new(_pid: u32) -> Result<Self> {
        Err(FrameworkError::ProcessError(
            "Live process memory access is not supported on this platform".to_string(),
        ))
    }

    pub fn open(&mut self) -> Result<()> {
        Err(FrameworkError::ProcessError(
            "Live process memory access is not supported on this platform".to_string(),
        ))
    }

    pub fn close(&mut self) {}

    pub fn get_pid(&self) -> u32 {
        self.pid
    }

    pub fn main_module_base(&self) -> Option<u64> {
        None
    }

    pub fn find_region(&self, _address: u64) -> Option<&MemoryRegion> {
        None
    }

    pub fn get_regions_with_permission(&self, _perm: &Permissions) -> Vec<&MemoryRegion> {
        Vec::new()
    }
}

impl MemoryBackend for ProcessMemory {
    fn read_bytes(&self, _address: u64, _size: usize) -> Result<Vec<u8>> {
        Err(FrameworkError::MemoryError(
            "Live process memory access is not supported on this platform".to_string(),
        ))
    }

    fn write_bytes(&self, _address: u64, _data: &[u8]) -> Result<()> {
        Err(FrameworkError::MemoryError(
            "Live process memory access is not supported on this platform".to_string(),
        ))
    }

    fn regions(&self) -> Result<Vec<MemoryRegion>> {
        Ok(Vec::new())
    }

    fn base_address(&self) -> Result<u64> {
        Err(FrameworkError::MemoryError(
            "Live process memory access is not supported on this platform".to_string(),
        ))
    }

    fn is_readable(&self, _address: u64) -> bool {
        false
    }

    fn get_name(&self) -> &str {
        "unsupported"
    }
}
