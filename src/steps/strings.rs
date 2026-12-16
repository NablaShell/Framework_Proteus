// Copyright (C) 2026 NablaShell. All rights reserved.
// Licensed under the Functional Source License, Version 1.1, ALv2 Future License.
// See LICENSE file for details.

//! DAG-шаг `extract_strings`: извлекает печатные ASCII и UTF-16LE строки
//! из активного бэкенда памяти (файла, дампа или процесса).

use crate::config::{StepConfig, Value};
use crate::context::ExecutionContext;
use crate::error::Result;
use crate::memory::strings::{extract_strings_from_backend, StringScanMode};
use crate::steps::common::resolve_backend;
use crate::steps::StepExecutor;
use std::collections::HashMap;

pub struct ExtractStringsStep;

impl Default for ExtractStringsStep {
    fn default() -> Self {
        Self
    }
}

impl ExtractStringsStep {
    pub fn new() -> Self {
        Self
    }
}

impl StepExecutor for ExtractStringsStep {
    fn execute(&self, step: &StepConfig, context: &mut ExecutionContext) -> Result<()> {
        let backend = resolve_backend(step, context, "extract_strings")?;

        let min_len = step
            .parameters
            .get("min_len")
            .and_then(|v| v.as_i64())
            .unwrap_or(4)
            .max(1) as usize;

        let encoding_name = step
            .parameters
            .get("encoding")
            .and_then(|v| v.as_str())
            .unwrap_or("both");
        let mode = StringScanMode::parse(encoding_name)?;

        let max_results = step
            .parameters
            .get("max_results")
            .and_then(|v| v.as_i64())
            .unwrap_or(0)
            .max(0) as usize;

        let filter_substr = step
            .parameters
            .get("filter")
            .and_then(|v| v.as_str())
            .map(|s| context.interpolate_string(s));

        let mut strings = extract_strings_from_backend(backend.as_ref(), min_len, mode, 0)?;
        if let Some(substr) = &filter_substr {
            let needle = substr.to_ascii_lowercase();
            strings.retain(|item| item.value.to_ascii_lowercase().contains(&needle));
        }
        if max_results > 0 && strings.len() > max_results {
            strings.truncate(max_results);
        }

        println!(
            "[STRINGS] Extracted {} strings from {} (min_len={}, encoding={})",
            strings.len(),
            backend.get_name(),
            min_len,
            encoding_name
        );

        let entries: Vec<Value> = strings
            .iter()
            .map(|item| {
                let mut obj = HashMap::new();
                obj.insert("address".to_string(), Value::Integer(item.address as i64));
                obj.insert(
                    "address_hex".to_string(),
                    Value::String(format!("0x{:x}", item.address)),
                );
                obj.insert(
                    "encoding".to_string(),
                    Value::String(item.encoding.as_str().to_string()),
                );
                obj.insert("value".to_string(), Value::String(item.value.clone()));
                Value::Object(obj)
            })
            .collect();

        let store_name = step
            .store_as
            .clone()
            .unwrap_or_else(|| "extracted_strings".to_string());
        context.set_variable(
            &format!("{}_count", store_name),
            Value::Integer(entries.len() as i64),
        );
        context.set_variable(&store_name, Value::Array(entries));

        Ok(())
    }

    fn validate(&self, step: &StepConfig) -> Result<()> {
        if let Some(encoding) = step.parameters.get("encoding").and_then(|v| v.as_str()) {
            StringScanMode::parse(encoding)?;
        }
        Ok(())
    }
}
