// Copyright (C) 2026 NablaShell. All rights reserved.
// Licensed under the Functional Source License, Version 1.1, ALv2 Future License.
// See LICENSE file for details.

//! Бинарные и целевые хелперы LuaJIT API:
//! чтение/запись/сканирование активного `MemoryBackend`, извлечение строк и
//! распаковка целых чисел с 0-based смещениями.

use crate::context::{parse_u64_radix, ExecutionContext};
use crate::error::Result;
use crate::memory::scanner::AobScanner;
use crate::memory::strings::{
    extract_strings_from_backend, extract_strings_from_bytes, StringScanMode,
};
use crate::memory::MemoryBackend;
use mlua::{Lua, Table, Value as LuaValue};
use parking_lot::RwLock;
use std::path::Path;
use std::sync::Arc;

pub fn register(
    lua: &Lua,
    framework: &Table,
    context: &Arc<RwLock<ExecutionContext>>,
) -> Result<()> {
    register_target_api(lua, framework, context)?;
    register_binary_helpers(lua, framework)?;
    Ok(())
}

fn parse_lua_address(val: LuaValue, ctx: &ExecutionContext) -> std::result::Result<u64, String> {
    match val {
        LuaValue::Integer(i) => Ok(i as u64),
        LuaValue::Number(n) if n >= 0.0 => Ok(n as u64),
        LuaValue::String(s) => {
            let text = s
                .to_str()
                .map_err(|e| format!("Invalid address string: {}", e))?;
            let resolved = ctx.interpolate_string(text);
            parse_u64_radix(&resolved).map_err(|e| e.to_string())
        }
        _ => Err("Address must be an integer or hex/decimal string".to_string()),
    }
}

fn active_backend(context: &Arc<RwLock<ExecutionContext>>) -> Option<Arc<dyn MemoryBackend>> {
    context.read().get_backend()
}

fn register_target_api(
    lua: &Lua,
    framework: &Table,
    context: &Arc<RwLock<ExecutionContext>>,
) -> Result<()> {
    // framework.target_base() -> integer | nil, err
    let base_ctx = Arc::clone(context);
    framework.set(
        "target_base",
        lua.create_function(move |_, ()| match active_backend(&base_ctx) {
            Some(backend) => match backend.base_address() {
                Ok(addr) => Ok((Some(addr as i64), None)),
                Err(e) => Ok((None, Some(e.to_string()))),
            },
            None => Ok((None, Some("No active target backend".to_string()))),
        })?,
    )?;

    // framework.target_base_hex() -> string | nil, err
    let base_hex_ctx = Arc::clone(context);
    framework.set(
        "target_base_hex",
        lua.create_function(move |_, ()| match active_backend(&base_hex_ctx) {
            Some(backend) => match backend.base_address() {
                Ok(addr) => Ok((Some(format!("0x{:x}", addr)), None)),
                Err(e) => Ok((None, Some(e.to_string()))),
            },
            None => Ok((None, Some("No active target backend".to_string()))),
        })?,
    )?;

    // framework.target_regions() -> table | nil, err
    let regions_ctx = Arc::clone(context);
    framework.set(
        "target_regions",
        lua.create_function(move |lua, ()| match active_backend(&regions_ctx) {
            Some(backend) => match backend.regions() {
                Ok(regions) => {
                    let list = lua.create_table()?;
                    for (i, r) in regions.iter().enumerate() {
                        let entry = lua.create_table()?;
                        entry.set("start", r.start as i64)?;
                        entry.set("end_addr", r.end as i64)?;
                        entry.set("start_hex", format!("0x{:x}", r.start))?;
                        entry.set("end_hex", format!("0x{:x}", r.end))?;
                        entry.set("size", r.size as i64)?;
                        entry.set(
                            "perms",
                            format!(
                                "{}{}{}",
                                if r.permissions.read { 'r' } else { '-' },
                                if r.permissions.write { 'w' } else { '-' },
                                if r.permissions.execute { 'x' } else { '-' },
                            ),
                        )?;
                        if let Some(name) = &r.name {
                            entry.set("name", name.as_str())?;
                        }
                        list.set(i + 1, entry)?;
                    }
                    Ok((Some(list), None))
                }
                Err(e) => Ok((None, Some(e.to_string()))),
            },
            None => Ok((None, Some("No active target backend".to_string()))),
        })?,
    )?;

    // framework.target_read(address, size) -> bytes, nil | nil, err
    let read_ctx = Arc::clone(context);
    framework.set(
        "target_read",
        lua.create_function(move |lua, (addr_val, size): (LuaValue, usize)| {
            let Some(backend) = active_backend(&read_ctx) else {
                return Ok((None, Some("No active target backend".to_string())));
            };
            let addr = {
                let guard = read_ctx.read();
                match parse_lua_address(addr_val, &guard) {
                    Ok(a) => a,
                    Err(e) => return Ok((None, Some(e))),
                }
            };
            match backend.read_bytes(addr, size) {
                Ok(bytes) => Ok((Some(lua.create_string(&bytes)?), None)),
                Err(e) => Ok((None, Some(e.to_string()))),
            }
        })?,
    )?;

    // framework.target_write(address, bytes) -> true, nil | nil, err
    let write_ctx = Arc::clone(context);
    framework.set(
        "target_write",
        lua.create_function(move |_, (addr_val, data): (LuaValue, mlua::String)| {
            let Some(backend) = active_backend(&write_ctx) else {
                return Ok((None, Some("No active target backend".to_string())));
            };
            let addr = {
                let guard = write_ctx.read();
                match parse_lua_address(addr_val, &guard) {
                    Ok(a) => a,
                    Err(e) => return Ok((None, Some(e))),
                }
            };
            match backend.write_bytes(addr, data.as_bytes()) {
                Ok(()) => Ok((Some(true), None)),
                Err(e) => Ok((None, Some(e.to_string()))),
            }
        })?,
    )?;

    // framework.target_save(path) -> true, nil | nil, err
    let save_ctx = Arc::clone(context);
    framework.set(
        "target_save",
        lua.create_function(move |_, path: String| {
            let Some(backend) = active_backend(&save_ctx) else {
                return Ok((None, Some("No active target backend".to_string())));
            };
            let path = save_ctx.read().interpolate_string(&path);
            match backend.save_to_file(Path::new(&path)) {
                Ok(()) => Ok((Some(true), None)),
                Err(e) => Ok((None, Some(e.to_string()))),
            }
        })?,
    )?;

    // framework.target_scan(pattern) -> { addr1, ... } | nil, err
    let scan_ctx = Arc::clone(context);
    framework.set(
        "target_scan",
        lua.create_function(move |lua, pattern: String| {
            let Some(backend) = active_backend(&scan_ctx) else {
                return Ok((None, Some("No active target backend".to_string())));
            };
            let scanner = match AobScanner::new(&pattern) {
                Ok(s) => s,
                Err(e) => return Ok((None, Some(e.to_string()))),
            };
            match scanner.scan(backend.as_ref()) {
                Ok(hits) => {
                    let table = lua.create_table()?;
                    for (i, hit) in hits.iter().enumerate() {
                        table.set(i + 1, hit.address as i64)?;
                    }
                    Ok((Some(table), None))
                }
                Err(e) => Ok((None, Some(e.to_string()))),
            }
        })?,
    )?;

    // framework.extract_strings(opts?) -> { { address, address_hex, encoding, value }, ... }
    let str_ctx = Arc::clone(context);
    framework.set(
        "extract_strings",
        lua.create_function(move |lua, opts: Option<Table>| {
            let mut min_len = 4usize;
            let mut encoding = "both".to_string();
            let mut max_results = 0usize;
            let mut raw_data: Option<Vec<u8>> = None;
            let mut base_addr = 0u64;

            if let Some(opts) = opts {
                if let Ok(Some(v)) = opts.get::<_, Option<usize>>("min_len") {
                    min_len = v.max(1);
                }
                if let Ok(Some(v)) = opts.get::<_, Option<String>>("encoding") {
                    encoding = v;
                }
                if let Ok(Some(v)) = opts.get::<_, Option<usize>>("max_results") {
                    max_results = v;
                }
                if let Ok(Some(v)) = opts.get::<_, Option<mlua::String>>("data") {
                    raw_data = Some(v.as_bytes().to_vec());
                }
                if let Ok(Some(v)) = opts.get::<_, Option<u64>>("base_address") {
                    base_addr = v;
                }
            }

            let mode = match StringScanMode::parse(&encoding) {
                Ok(m) => m,
                Err(e) => return Ok((None, Some(e.to_string()))),
            };

            let items = if let Some(data) = raw_data {
                let mut found = extract_strings_from_bytes(&data, base_addr, min_len, mode);
                if max_results > 0 && found.len() > max_results {
                    found.truncate(max_results);
                }
                found
            } else {
                let Some(backend) = active_backend(&str_ctx) else {
                    return Ok((None, Some("No active target backend".to_string())));
                };
                match extract_strings_from_backend(backend.as_ref(), min_len, mode, max_results) {
                    Ok(found) => found,
                    Err(e) => return Ok((None, Some(e.to_string()))),
                }
            };

            let table = lua.create_table()?;
            for (i, item) in items.iter().enumerate() {
                let entry = lua.create_table()?;
                entry.set("address", item.address as i64)?;
                entry.set("address_hex", format!("0x{:x}", item.address))?;
                entry.set("encoding", item.encoding.as_str())?;
                entry.set("value", item.value.as_str())?;
                table.set(i + 1, entry)?;
            }
            Ok((Some(table), None))
        })?,
    )?;

    Ok(())
}

fn register_binary_helpers(lua: &Lua, framework: &Table) -> Result<()> {
    framework.set(
        "hex_encode",
        lua.create_function(|_, data: mlua::String| Ok(hex::encode(data.as_bytes())))?,
    )?;

    framework.set(
        "hex_decode",
        lua.create_function(|lua, hex_str: String| {
            let compact: String = hex_str.chars().filter(|c| !c.is_whitespace()).collect();
            let compact = compact
                .strip_prefix("0x")
                .or_else(|| compact.strip_prefix("0X"))
                .unwrap_or(&compact);
            match hex::decode(compact) {
                Ok(bytes) => Ok((Some(lua.create_string(&bytes)?), None)),
                Err(e) => Ok((None, Some(format!("Invalid hex: {}", e)))),
            }
        })?,
    )?;

    framework.set(
        "xor_bytes",
        lua.create_function(|lua, (data, key): (mlua::String, mlua::String)| {
            let d = data.as_bytes();
            let k = key.as_bytes();
            if k.is_empty() {
                return Err(mlua::Error::RuntimeError(
                    "xor_bytes key must not be empty".to_string(),
                ));
            }
            let out: Vec<u8> = d
                .iter()
                .enumerate()
                .map(|(i, b)| b ^ k[i % k.len()])
                .collect();
            lua.create_string(&out)
        })?,
    )?;

    framework.set(
        "u8",
        lua.create_function(|_, (data, offset): (mlua::String, Option<usize>)| {
            let off = offset.unwrap_or(0);
            let b = data.as_bytes().get(off).copied().ok_or_else(|| {
                mlua::Error::RuntimeError(format!("u8 offset {} out of bounds", off))
            })?;
            Ok(b as i64)
        })?,
    )?;

    framework.set(
        "u16_le",
        lua.create_function(|_, (data, offset): (mlua::String, Option<usize>)| {
            let off = offset.unwrap_or(0);
            let slice: [u8; 2] = data
                .as_bytes()
                .get(off..off + 2)
                .and_then(|s| s.try_into().ok())
                .ok_or_else(|| {
                    mlua::Error::RuntimeError(format!("u16_le offset {} out of bounds", off))
                })?;
            Ok(u16::from_le_bytes(slice) as i64)
        })?,
    )?;

    framework.set(
        "u32_le",
        lua.create_function(|_, (data, offset): (mlua::String, Option<usize>)| {
            let off = offset.unwrap_or(0);
            let slice: [u8; 4] = data
                .as_bytes()
                .get(off..off + 4)
                .and_then(|s| s.try_into().ok())
                .ok_or_else(|| {
                    mlua::Error::RuntimeError(format!("u32_le offset {} out of bounds", off))
                })?;
            Ok(u32::from_le_bytes(slice) as i64)
        })?,
    )?;

    framework.set(
        "i32_le",
        lua.create_function(|_, (data, offset): (mlua::String, Option<usize>)| {
            let off = offset.unwrap_or(0);
            let slice: [u8; 4] = data
                .as_bytes()
                .get(off..off + 4)
                .and_then(|s| s.try_into().ok())
                .ok_or_else(|| {
                    mlua::Error::RuntimeError(format!("i32_le offset {} out of bounds", off))
                })?;
            Ok(i32::from_le_bytes(slice) as i64)
        })?,
    )?;

    // Возвращает (lo32, hi32) для безопасной работы с 64-битными значениями в LuaJIT
    framework.set(
        "u64_le_parts",
        lua.create_function(|_, (data, offset): (mlua::String, Option<usize>)| {
            let off = offset.unwrap_or(0);
            let slice: [u8; 8] = data
                .as_bytes()
                .get(off..off + 8)
                .and_then(|s| s.try_into().ok())
                .ok_or_else(|| {
                    mlua::Error::RuntimeError(format!("u64_le_parts offset {} out of bounds", off))
                })?;
            let val = u64::from_le_bytes(slice);
            let lo = (val & 0xffff_ffff) as u32 as i64;
            let hi = (val >> 32) as u32 as i64;
            Ok((lo, hi))
        })?,
    )?;

    framework.set(
        "u64_le_hex",
        lua.create_function(|_, (data, offset): (mlua::String, Option<usize>)| {
            let off = offset.unwrap_or(0);
            let slice: [u8; 8] = data
                .as_bytes()
                .get(off..off + 8)
                .and_then(|s| s.try_into().ok())
                .ok_or_else(|| {
                    mlua::Error::RuntimeError(format!("u64_le_hex offset {} out of bounds", off))
                })?;
            Ok(format!("0x{:016x}", u64::from_le_bytes(slice)))
        })?,
    )?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::luajit_engine::LuaJitEngine;
    use crate::memory::file::FileMemory;

    #[test]
    fn lua_target_read_write_scan_and_helpers_work() {
        let mut ctx = ExecutionContext::new();
        let mem = FileMemory::from_bytes(
            "sample.bin",
            b"HDR\x00\xef\xbe\xad\xdeSECRET_STRING\x00".to_vec(),
            Some(0x4000),
        )
        .unwrap();
        ctx.set_backend(Arc::new(mem));

        let ctx_arc = Arc::new(RwLock::new(ctx));
        let engine = LuaJitEngine::new(Arc::clone(&ctx_arc)).unwrap();
        engine.initialize().unwrap();

        let res = engine
            .execute_script(
                r#"
                local base = framework.target_base()
                assert(base == 0x4000)
                local hits = framework.target_scan("EF BE AD DE")
                assert(#hits == 1 and hits[1] == 0x4004)
                local raw = framework.target_read("0x4004", 4)
                assert(framework.u32_le(raw, 0) == 0xdeadbeef)
                local strs = framework.extract_strings({ min_len = 6 })
                assert(#strs == 1 and strs[1].value == "SECRET_STRING")
                local x = framework.xor_bytes("ABCD", "\x01\x02")
                assert(framework.xor_bytes(x, "\x01\x02") == "ABCD")
                local lo, hi = framework.u64_le_parts("\x01\x02\x03\x04\x05\x06\x07\x08", 0)
                assert(lo == 0x04030201 and hi == 0x08070605)
                -- Also verify LuaJIT bit and ffi work
                local bit = require("bit")
                assert(bit.bxor(0xaa, 0x55) == 0xff)
                return framework.target_base_hex()
            "#,
            )
            .unwrap();
        assert_eq!(res.as_str(), Some("0x4000"));
    }
}
