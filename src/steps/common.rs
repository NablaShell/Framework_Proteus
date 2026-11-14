// Copyright (C) 2026 NablaShell. All rights reserved.
// Licensed under the Functional Source License, Version 1.1, ALv2 Future License.
// See LICENSE file for details.

//! Общие помощники DAG-шагов.

use crate::config::{StepConfig, Value};
use crate::context::ExecutionContext;
use crate::error::{FrameworkError, Result};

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
