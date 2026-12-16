// Copyright (C) 2026 NablaShell. All rights reserved.
// Licensed under the Functional Source License, Version 1.1, ALv2 Future License.
// See LICENSE file for details.

//! Общие помощники DAG-шагов.

use crate::config::{StepConfig, Value};
use crate::context::{parse_u64_radix, ExecutionContext};
use crate::error::{FrameworkError, Result};
use crate::memory::dump::DumpMemory;
use crate::memory::file::FileMemory;
use crate::memory::process::ProcessMemory;
use crate::memory::MemoryBackend;
use std::sync::Arc;

/// Возвращает PID из параметра `pid` либо из `target_pid`/`last_pid`.
pub(crate) fn resolve_pid(
    step: &StepConfig,
    context: &ExecutionContext,
    step_name: &str,
) -> Result<u32> {
    let value = match step.parameters.get("pid") {
        Some(value) => Some(value),
        None => {
            let mut fallback = None;
            for name in ["target_pid", "last_pid"] {
                if let Ok(value) = context.get_variable(name) {
                    fallback = Some(value);
                    break;
                }
            }
            fallback
        }
    };

    let value = value.ok_or_else(|| {
        FrameworkError::StepError(format!(
            "{} requires 'pid' parameter or 'target_pid'/'last_pid' context variable",
            step_name
        ))
    })?;

    let pid = match value {
        Value::Integer(pid) => *pid,
        Value::String(text) => context
            .interpolate_string(text)
            .trim()
            .parse::<i64>()
            .map_err(|error| {
                FrameworkError::StepError(format!("Invalid pid '{}': {}", text, error))
            })?,
        Value::Float(number) => *number as i64,
        _ => {
            return Err(FrameworkError::StepError(
                "pid must be an integer or numeric string".to_string(),
            ))
        }
    };

    if pid <= 0 || pid > u32::MAX as i64 {
        return Err(FrameworkError::StepError(format!(
            "Invalid pid {}: must be in range 1..={}",
            pid,
            u32::MAX
        )));
    }

    Ok(pid as u32)
}

/// Возвращает бэкенд памяти для шага: явный `file`/`path`, `dump`, `pid`,
/// активный target-бэкенд из контекста или `target_pid`/`last_pid`.
pub(crate) fn resolve_backend(
    step: &StepConfig,
    context: &ExecutionContext,
    step_name: &str,
) -> Result<Arc<dyn MemoryBackend>> {
    if let Some(raw_file) = step
        .parameters
        .get("file")
        .or_else(|| step.parameters.get("path"))
        .and_then(Value::as_str)
    {
        let path = context.interpolate_string(raw_file);
        let base_override = step
            .parameters
            .get("base_address")
            .and_then(|v| match v {
                Value::Integer(i) => Some(Ok(*i as u64)),
                Value::String(s) => Some(parse_u64_radix(&context.interpolate_string(s))),
                _ => None,
            })
            .transpose()?;
        return Ok(Arc::new(FileMemory::open(&path, base_override)?));
    }

    if let Some(raw_dump) = step.parameters.get("dump").and_then(Value::as_str) {
        let path = context.interpolate_string(raw_dump);
        let base = step
            .parameters
            .get("base_address")
            .and_then(|v| match v {
                Value::Integer(i) => Some(Ok(*i as u64)),
                Value::String(s) => Some(parse_u64_radix(&context.interpolate_string(s))),
                _ => None,
            })
            .transpose()?
            .unwrap_or(0);
        return Ok(Arc::new(DumpMemory::new(&path, base)?));
    }

    if step.parameters.contains_key("pid") {
        let pid = resolve_pid(step, context, step_name)?;
        let mut proc = ProcessMemory::new(pid)?;
        proc.open()?;
        return Ok(Arc::new(proc));
    }

    if let Some(backend) = context.get_backend() {
        return Ok(backend);
    }

    let pid = resolve_pid(step, context, step_name)?;
    let mut proc = ProcessMemory::new(pid)?;
    proc.open()?;
    Ok(Arc::new(proc))
}

/// Разбирает адрес из параметра шага (число, массив, `${var[i]}` или hex/dec строка).
pub(crate) fn resolve_address_param(
    step: &StepConfig,
    context: &ExecutionContext,
    step_name: &str,
) -> Result<u64> {
    let addr_value = step.parameters.get("address").ok_or_else(|| {
        FrameworkError::StepError(format!("{} step requires 'address' parameter", step_name))
    })?;

    match addr_value {
        Value::Integer(i) => Ok(*i as u64),
        Value::Array(arr) => arr
            .first()
            .and_then(|v| v.as_i64())
            .map(|v| v as u64)
            .ok_or_else(|| FrameworkError::StepError("Address array is empty".to_string())),
        Value::String(s) => {
            if s.contains("${") {
                let content = s.trim_start_matches("${").trim_end_matches('}');
                if let Some(bracket_pos) = content.find('[') {
                    let var_name = &content[..bracket_pos];
                    let index_str = &content[bracket_pos + 1..content.len() - 1];
                    if let Ok(index) = index_str.parse::<usize>() {
                        let value = context.get_variable(var_name)?;
                        let Value::Array(arr) = value else {
                            return Err(FrameworkError::StepError(format!(
                                "Variable '{}' is not an array",
                                var_name
                            )));
                        };
                        let item = arr.get(index).ok_or_else(|| {
                            FrameworkError::StepError(format!("Array index {} out of bounds", index))
                        })?;
                        return item.as_i64().map(|v| v as u64).ok_or_else(|| {
                            FrameworkError::StepError(format!(
                                "Array element {} is not an integer",
                                index
                            ))
                        });
                    }
                }
            }

            let interpolated = context.interpolate_string(s);
            parse_u64_radix(&interpolated)
        }
        _ => Err(FrameworkError::StepError("Invalid address type".to_string())),
    }
}
