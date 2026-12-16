// Copyright (C) 2026 NablaShell. All rights reserved.
// Licensed under the Functional Source License, Version 1.1, ALv2 Future License.
// See LICENSE file for details.

use crate::config::{StepConfig, Value};
use crate::context::ExecutionContext;
use crate::error::{FrameworkError, Result};
use crate::steps::common::{resolve_address_param, resolve_backend};
use crate::steps::StepExecutor;

/// Шаг для чтения памяти
pub struct ReadMemoryStep;

impl Default for ReadMemoryStep {
    fn default() -> Self {
        Self
    }
}

impl ReadMemoryStep {
    pub fn new() -> Self {
        Self
    }
}

impl StepExecutor for ReadMemoryStep {
    fn execute(&self, step: &StepConfig, context: &mut ExecutionContext) -> Result<()> {
        let address = resolve_address_param(step, context, "read_memory")?;

        let size = step
            .parameters
            .get("size")
            .and_then(|v| v.as_i64())
            .ok_or_else(|| {
                FrameworkError::StepError("ReadMemory step requires 'size' parameter".to_string())
            })?;

        let backend = resolve_backend(step, context, "read_memory")?;

        // Читаем память
        let data = backend.read_bytes(address, size as usize)?;

        println!("[MEMORY] Read {} bytes from 0x{:x}", data.len(), address);

        // Сохраняем результат
        let hex_data = hex::encode(&data);
        let ascii_data = String::from_utf8_lossy(&data).to_string();

        println!("[MEMORY] ASCII: {}", ascii_data);

        if let Some(store_as) = &step.store_as {
            context.set_variable(store_as, Value::String(hex_data));
        }

        // Также сохраняем ASCII версию
        context.set_variable("last_read_ascii", Value::String(ascii_data));

        Ok(())
    }

    fn validate(&self, step: &StepConfig) -> Result<()> {
        if !step.parameters.contains_key("address") {
            return Err(FrameworkError::StepError(
                "ReadMemory step requires 'address' parameter".to_string(),
            ));
        }
        if !step.parameters.contains_key("size") {
            return Err(FrameworkError::StepError(
                "ReadMemory step requires 'size' parameter".to_string(),
            ));
        }
        Ok(())
    }
}

/// Шаг для записи в память
pub struct WriteMemoryStep;

impl Default for WriteMemoryStep {
    fn default() -> Self {
        Self
    }
}

impl WriteMemoryStep {
    pub fn new() -> Self {
        Self
    }
}

impl StepExecutor for WriteMemoryStep {
    fn execute(&self, step: &StepConfig, context: &mut ExecutionContext) -> Result<()> {
        let address = resolve_address_param(step, context, "write_memory")?;

        let data_hex = step
            .parameters
            .get("data")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                FrameworkError::StepError("WriteMemory step requires 'data' parameter".to_string())
            })?;
        let data_hex = context.interpolate_string(data_hex);
        let compact_hex: String = data_hex.chars().filter(|c| !c.is_whitespace()).collect();

        // Декодируем hex
        let data = hex::decode(&compact_hex)
            .map_err(|e| FrameworkError::StepError(format!("Invalid hex data: {}", e)))?;

        let backend = resolve_backend(step, context, "write_memory")?;

        // Записываем в память
        backend.write_bytes(address, &data)?;

        println!("[MEMORY] Wrote {} bytes to 0x{:x}", data.len(), address);

        if let Some(save_to) = step.parameters.get("save_to").and_then(|v| v.as_str()) {
            let out_path = context.interpolate_string(save_to);
            backend.save_to_file(std::path::Path::new(&out_path))?;
            println!("[MEMORY] Saved patched binary to {}", out_path);
        }

        Ok(())
    }

    fn validate(&self, step: &StepConfig) -> Result<()> {
        if !step.parameters.contains_key("address") {
            return Err(FrameworkError::StepError(
                "WriteMemory step requires 'address' parameter".to_string(),
            ));
        }
        if !step.parameters.contains_key("data") {
            return Err(FrameworkError::StepError(
                "WriteMemory step requires 'data' parameter".to_string(),
            ));
        }
        Ok(())
    }
}

/// Шаг для получения информации о регионах памяти
pub struct MemoryInfoStep;

impl Default for MemoryInfoStep {
    fn default() -> Self {
        Self
    }
}

impl MemoryInfoStep {
    pub fn new() -> Self {
        Self
    }
}

impl StepExecutor for MemoryInfoStep {
    fn execute(&self, step: &StepConfig, context: &mut ExecutionContext) -> Result<()> {
        let backend = resolve_backend(step, context, "memory_info")?;
        let regions = backend.get_memory_regions()?;

        println!("[MEMORY] Memory regions for {}:", backend.get_name());
        println!("[MEMORY] Total regions: {}", regions.len());

        let total_size: usize = regions.iter().map(|r| r.size).sum();
        println!(
            "[MEMORY] Total size: {:.2} MB",
            total_size as f64 / 1024.0 / 1024.0
        );

        // Выводим первые несколько регионов
        let max_display = step
            .parameters
            .get("max_display")
            .and_then(|v| v.as_i64())
            .unwrap_or(20) as usize;

        for (i, region) in regions.iter().take(max_display).enumerate() {
            println!(
                "[MEMORY]   Region {}: 0x{:x}-0x{:x} ({}) {}{}{} {}",
                i + 1,
                region.start,
                region.end,
                region.size,
                if region.permissions.read { "r" } else { "-" },
                if region.permissions.write { "w" } else { "-" },
                if region.permissions.execute { "x" } else { "-" },
                region.name.as_deref().unwrap_or("")
            );
        }

        if regions.len() > max_display {
            println!("[MEMORY]   ... and {} more", regions.len() - max_display);
        }

        // Сохраняем количество регионов
        context.set_variable(
            &format!("{}_region_count", step.id),
            Value::Integer(regions.len() as i64),
        );

        Ok(())
    }

    fn validate(&self, _step: &StepConfig) -> Result<()> {
        Ok(())
    }
}
