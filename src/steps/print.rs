// Copyright (C) 2026 NablaShell. All rights reserved.
// Licensed under the Functional Source License, Version 1.1, ALv2 Future License.
// See LICENSE file for details.

use crate::config::{StepConfig, Value};
use crate::context::ExecutionContext;
use crate::error::{FrameworkError, Result};
use crate::steps::StepExecutor;

pub struct PrintStep;

impl StepExecutor for PrintStep {
    fn execute(&self, step: &StepConfig, context: &mut ExecutionContext) -> Result<()> {
        let message = step
            .parameters
            .get("message")
            .ok_or_else(|| FrameworkError::StepError("Missing 'message' parameter".to_string()))?;

        let interpolated = context.interpolate_string(&message.to_string_value());
        println!("[PRINT] {}", interpolated);

        if let Some(store_as) = &step.store_as {
            context.set_variable(store_as, Value::String(interpolated));
        }

        Ok(())
    }

    fn validate(&self, step: &StepConfig) -> Result<()> {
        if !step.parameters.contains_key("message") {
            return Err(FrameworkError::StepError(
                "Print step requires 'message' parameter".to_string(),
            ));
        }
        Ok(())
    }
}
