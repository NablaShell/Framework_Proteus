// Copyright (C) 2026 NablaShell. All rights reserved.
// Licensed under the Functional Source License, Version 1.1, ALv2 Future License.
// See LICENSE file for details.

//! Файловые и криптографические функции LuaJIT API.
//!
//! Все функции возвращают `значение, nil` при успехе и `nil, error` при
//! ошибке. Строки Lua бинарно-безопасны, поэтому `read_file`/`write_file` не
//! повреждают невалидный UTF-8, а AEAD-функции принимают как сырые байты,
//! так и hex/base64 через параметр `encoding`.

use crate::context::ExecutionContext;
use crate::error::Result;
use crate::memory::aead;
use crate::memory::blockcipher::{self, BlockCipherMode};
use crate::memory::bruteforce::AeadAlgorithm;
use base64::engine::general_purpose::{
    STANDARD as BASE64_STANDARD, STANDARD_NO_PAD as BASE64_STANDARD_NO_PAD,
    URL_SAFE as BASE64_URL_SAFE, URL_SAFE_NO_PAD as BASE64_URL_SAFE_NO_PAD,
};
use base64::Engine;
use mlua::{Lua, Table, Value as LuaValue};
use parking_lot::RwLock;
use std::sync::Arc;

type ParamResult<T> = std::result::Result<T, String>;

pub fn register(
    lua: &Lua,
    framework: &Table,
    context: &Arc<RwLock<ExecutionContext>>,
) -> Result<()> {
    register_file_api(lua, framework, context)?;
    register_crypto_api(lua, framework)?;
    Ok(())
}

fn register_file_api(
    lua: &Lua,
    framework: &Table,
    context: &Arc<RwLock<ExecutionContext>>,
) -> Result<()> {
    // framework.read_file(path) -> data, nil | nil, err
    let read_context = Arc::clone(context);
    let read_file = lua.create_function(move |lua, path: String| {
        let path = read_context.read().interpolate_string(&path);
        match std::fs::read(&path) {
            Ok(bytes) => Ok((Some(lua.create_string(&bytes)?), None)),
            Err(error) => Ok((
                None,
                Some(format!("Failed to read '{}': {}", path, error)),
            )),
        }
    })?;
    framework.set("read_file", read_file)?;

    // framework.write_file(path, data) -> true, nil | nil, err
    let write_context = Arc::clone(context);
    let write_file = lua.create_function(move |_, (path, data): (String, LuaValue)| {
        let path = write_context.read().interpolate_string(&path);
        let bytes = match data {
            LuaValue::String(string) => string.as_bytes().to_vec(),
            LuaValue::Integer(number) => number.to_string().into_bytes(),
            LuaValue::Number(number) => number.to_string().into_bytes(),
            LuaValue::Boolean(value) => value.to_string().into_bytes(),
            _ => {
                return Ok((
                    None,
                    Some("write_file data must be a string or scalar".to_string()),
                ))
            }
        };

        match std::fs::write(&path, &bytes) {
            Ok(()) => Ok((Some(true), None)),
            Err(error) => Ok((
                None,
                Some(format!("Failed to write '{}': {}", path, error)),
            )),
        }
    })?;
    framework.set("write_file", write_file)?;

    Ok(())
}

fn register_crypto_api(lua: &Lua, framework: &Table) -> Result<()> {
    // framework.aead_encrypt(params) -> ciphertext, nil | nil, err
    let encrypt = lua.create_function(|lua, params: Table| {
        match encrypt_params(&params) {
            Ok(ciphertext) => Ok((Some(lua.create_string(&ciphertext)?), None)),
            Err(error) => Ok((None, Some(error))),
        }
    })?;
    framework.set("aead_encrypt", encrypt)?;

    // framework.aead_decrypt(params) -> plaintext, nil | nil, err
    let decrypt = lua.create_function(|lua, params: Table| {
        match decrypt_params(&params) {
            Ok(plaintext) => Ok((Some(lua.create_string(&plaintext)?), None)),
            Err(error) => Ok((None, Some(error))),
        }
    })?;
    framework.set("aead_decrypt", decrypt)?;

    // framework.block_encrypt(params) -> ciphertext, nil | nil, err
    let block_encrypt = lua.create_function(|lua, params: Table| {
        match block_encrypt_params(&params) {
            Ok(ciphertext) => Ok((Some(lua.create_string(&ciphertext)?), None)),
            Err(error) => Ok((None, Some(error))),
        }
    })?;
    framework.set("block_encrypt", block_encrypt)?;

    // framework.block_decrypt(params) -> plaintext, nil | nil, err
    let block_decrypt = lua.create_function(|lua, params: Table| {
        match block_decrypt_params(&params) {
            Ok(plaintext) => Ok((Some(lua.create_string(&plaintext)?), None)),
            Err(error) => Ok((None, Some(error))),
        }
    })?;
    framework.set("block_decrypt", block_decrypt)?;

    Ok(())
}

fn block_encrypt_params(params: &Table) -> ParamResult<Vec<u8>> {
    let mode = parse_block_mode(params)?;
    let key = required_bytes(params, &["key"], "key")?;
    let iv = optional_bytes(params, &["iv", "nonce"])?;
    let plaintext = required_bytes(params, &["plaintext", "input", "data"], "plaintext")?;

    blockcipher::encrypt(mode, &key, &iv, &plaintext).map_err(|error| error.to_string())
}

fn block_decrypt_params(params: &Table) -> ParamResult<Vec<u8>> {
    let mode = parse_block_mode(params)?;
    let key = required_bytes(params, &["key"], "key")?;
    let iv = optional_bytes(params, &["iv", "nonce"])?;
    let ciphertext = required_bytes(
        params,
        &["ciphertext", "input", "data"],
        "ciphertext",
    )?;

    blockcipher::decrypt(mode, &key, &iv, &ciphertext).map_err(|error| error.to_string())
}

fn parse_block_mode(params: &Table) -> ParamResult<BlockCipherMode> {
    let name = field_string(params, "algorithm")
        .or_else(|| field_string(params, "cipher"))
        .unwrap_or_else(|| "aes-256-ecb".to_string());

    BlockCipherMode::parse(&name).map_err(|error| error.to_string())
}

fn encrypt_params(params: &Table) -> ParamResult<Vec<u8>> {
    let algorithm = parse_algorithm(params)?;
    let key = required_bytes(params, &["key"], "key")?;
    let nonce = required_bytes(params, &["nonce", "iv"], "nonce")?;
    let aad = optional_bytes(params, &["aad", "associated_data"])?;
    let plaintext = required_bytes(params, &["plaintext", "input", "data"], "plaintext")?;

    aead::encrypt(algorithm, &key, &nonce, &aad, &plaintext)
        .map_err(|error| error.to_string())
}

fn decrypt_params(params: &Table) -> ParamResult<Vec<u8>> {
    let algorithm = parse_algorithm(params)?;
    let key = required_bytes(params, &["key"], "key")?;
    let nonce = required_bytes(params, &["nonce", "iv"], "nonce")?;
    let aad = optional_bytes(params, &["aad", "associated_data"])?;
    let ciphertext = required_bytes(
        params,
        &["ciphertext", "input", "data"],
        "ciphertext",
    )?;

    aead::decrypt(algorithm, &key, &nonce, &aad, &ciphertext)
        .map_err(|error| error.to_string())
}

fn parse_algorithm(params: &Table) -> ParamResult<AeadAlgorithm> {
    let name = field_string(params, "algorithm")
        .or_else(|| field_string(params, "cipher"))
        .unwrap_or_else(|| "chacha20-poly1305".to_string());

    AeadAlgorithm::parse(&name).map_err(|error| error.to_string())
}

fn required_bytes(
    params: &Table,
    names: &[&str],
    what: &str,
) -> ParamResult<Vec<u8>> {
    let (name, value) = find_field(params, names)
        .ok_or_else(|| format!("{} is required", what))?;
    decode_field(params, &name, &value, what)
}

fn optional_bytes(params: &Table, names: &[&str]) -> ParamResult<Vec<u8>> {
    match find_field(params, names) {
        Some((name, value)) => decode_field(params, &name, &value, name.as_str()),
        None => Ok(Vec::new()),
    }
}

fn find_field<'lua>(params: &Table<'lua>, names: &[&str]) -> Option<(String, LuaValue<'lua>)> {
    for name in names {
        if let Some(value) = field(params, name) {
            return Some(((*name).to_string(), value));
        }
    }
    None
}

fn decode_field(
    params: &Table,
    name: &str,
    value: &LuaValue,
    what: &str,
) -> ParamResult<Vec<u8>> {
    let encoding = field_string(params, &format!("{}_encoding", name))
        .or_else(|| field_string(params, "encoding"))
        .unwrap_or_else(|| "raw".to_string());

    decode_value(value, &encoding, what)
}

fn decode_value(value: &LuaValue, encoding: &str, what: &str) -> ParamResult<Vec<u8>> {
    let LuaValue::String(string) = value else {
        return Err(format!("{} must be a string", what));
    };

    match encoding.trim().to_ascii_lowercase().as_str() {
        "" | "raw" | "binary" | "bytes" => Ok(string.as_bytes().to_vec()),
        "hex" => {
            let text = string
                .to_str()
                .map_err(|_| format!("{} hex value is not valid UTF-8", what))?;
            decode_hex(text, what)
        }
        "base64" | "b64" => {
            let text = string
                .to_str()
                .map_err(|_| format!("{} base64 value is not valid UTF-8", what))?;
            decode_base64(text, what)
        }
        other => Err(format!(
            "Unsupported encoding '{}' for {}; use raw, hex or base64",
            other, what
        )),
    }
}

fn field<'lua>(params: &Table<'lua>, name: &str) -> Option<LuaValue<'lua>> {
    params.get::<_, Option<LuaValue>>(name).ok().flatten()
}

fn field_string(params: &Table, name: &str) -> Option<String> {
    match field(params, name) {
        Some(LuaValue::String(value)) => value.to_str().ok().map(|text| text.to_string()),
        _ => None,
    }
}

fn decode_hex(value: &str, what: &str) -> ParamResult<Vec<u8>> {
    let compact: String = value.chars().filter(|c| !c.is_whitespace()).collect();
    let compact = compact
        .strip_prefix("0x")
        .or_else(|| compact.strip_prefix("0X"))
        .unwrap_or(&compact);

    if !compact.len().is_multiple_of(2) {
        return Err(format!("{} has an odd number of hex digits", what));
    }

    hex::decode(compact).map_err(|error| format!("Invalid hex {}: {}", what, error))
}

fn decode_base64(value: &str, what: &str) -> ParamResult<Vec<u8>> {
    let compact: String = value.chars().filter(|c| !c.is_whitespace()).collect();

    for engine in [
        &BASE64_STANDARD,
        &BASE64_STANDARD_NO_PAD,
        &BASE64_URL_SAFE,
        &BASE64_URL_SAFE_NO_PAD,
    ] {
        if let Ok(bytes) = engine.decode(&compact) {
            return Ok(bytes);
        }
    }

    Err(format!("Invalid base64 {}", what))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Value;
    use crate::luajit_engine::LuaJitEngine;

    fn engine() -> LuaJitEngine {
        let context = Arc::new(RwLock::new(ExecutionContext::new()));
        let engine = LuaJitEngine::new(context).expect("engine");
        engine.initialize().expect("initialize");
        engine
    }

    #[test]
    fn lua_roundtrip_through_file_preserves_binary_data() {
        let temp = tempfile::tempdir().expect("tempdir");
        let path = temp.path().join("payload.bin");
        let path_literal = format!("{:?}", path.to_string_lossy());

        let script = format!(
            r#"
local key = string.rep("K", 32)
local nonce = string.rep("N", 12)
local aad = "proteus-aad"
local plaintext = "PROTEUS" .. string.char(0, 1, 2, 255, 254, 128) .. "END"

local ciphertext, encrypt_err = framework.aead_encrypt({{
    algorithm = "chacha20-poly1305",
    key = key,
    nonce = nonce,
    aad = aad,
    plaintext = plaintext,
}})
assert(ciphertext, encrypt_err)

local written, write_err = framework.write_file({path}, ciphertext)
assert(written, write_err)

local data, read_err = framework.read_file({path})
assert(data, read_err)
assert(data == ciphertext, "file contents changed")

local decrypted, decrypt_err = framework.aead_decrypt({{
    algorithm = "chacha20-poly1305",
    key = key,
    nonce = nonce,
    aad = aad,
    ciphertext = data,
}})
assert(decrypted, decrypt_err)
assert(decrypted == plaintext, "plaintext mismatch")

return true
"#,
            path = path_literal
        );

        let result = engine().execute_script(&script).expect("lua script");
        assert!(matches!(result, Value::Boolean(true)));
        assert!(path.is_file());
    }

    #[test]
    fn lua_aead_supports_hex_and_reports_bad_tag() {
        let script = r#"
local key_hex = string.rep("4b", 32)
local nonce_hex = string.rep("4e", 24)
local plaintext_hex = "000102fffefd"

local ciphertext, encrypt_err = framework.aead_encrypt({
    algorithm = "xchacha20-poly1305",
    encoding = "hex",
    key = key_hex,
    nonce = nonce_hex,
    plaintext = plaintext_hex,
})
assert(ciphertext, encrypt_err)
assert(#ciphertext == #plaintext_hex / 2 + 16)

local decrypted, decrypt_err = framework.aead_decrypt({
    algorithm = "xchacha20-poly1305",
    encoding = "hex",
    ciphertext_encoding = "raw",
    key = key_hex,
    nonce = nonce_hex,
    ciphertext = ciphertext,
})
assert(decrypted, decrypt_err)
assert(decrypted == string.char(0, 1, 2, 255, 254, 253), "hex roundtrip mismatch")

local tampered = string.sub(ciphertext, 1, #ciphertext - 1)
    .. string.char((string.byte(ciphertext, #ciphertext) + 1) % 256)
local bad, bad_err = framework.aead_decrypt({
    algorithm = "xchacha20-poly1305",
    encoding = "hex",
    ciphertext_encoding = "raw",
    key = key_hex,
    nonce = nonce_hex,
    ciphertext = tampered,
})
assert(bad == nil, "tampered ciphertext must not decrypt")
assert(type(bad_err) == "string", "error message is required")

return true
"#;

        let result = engine().execute_script(script).expect("lua script");
        assert!(matches!(result, Value::Boolean(true)));
    }

    #[test]
    fn lua_block_cipher_roundtrip() {
        let script = r#"
local key = string.rep("K", 32)
local iv = string.rep("I", 16)
local plaintext = string.rep("0123456789abcdef", 4)

local ecb, ecb_err = framework.block_encrypt({
    algorithm = "aes-256-ecb",
    key = key,
    plaintext = plaintext,
})
assert(ecb, ecb_err)
assert(ecb ~= plaintext, "ECB must change the input")

local ecb_plain, ecb_dec_err = framework.block_decrypt({
    algorithm = "aes-256-ecb",
    key = key,
    ciphertext = ecb,
})
assert(ecb_plain, ecb_dec_err)
assert(ecb_plain == plaintext, "ECB roundtrip mismatch")

local cbc, cbc_err = framework.block_encrypt({
    algorithm = "aes-256-cbc",
    key = key,
    iv = iv,
    plaintext = plaintext,
})
assert(cbc, cbc_err)

local cbc_plain, cbc_dec_err = framework.block_decrypt({
    algorithm = "aes-256-cbc",
    key = key,
    iv = iv,
    ciphertext = cbc,
})
assert(cbc_plain, cbc_dec_err)
assert(cbc_plain == plaintext, "CBC roundtrip mismatch")

local ctr, ctr_err = framework.block_encrypt({
    algorithm = "aes-256-ctr",
    key = key,
    iv = iv,
    plaintext = plaintext .. "tail",
})
assert(ctr, ctr_err)

local ctr_plain, ctr_dec_err = framework.block_decrypt({
    algorithm = "aes-256-ctr",
    key = key,
    iv = iv,
    ciphertext = ctr,
})
assert(ctr_plain, ctr_dec_err)
assert(ctr_plain == plaintext .. "tail", "CTR roundtrip mismatch")

local missing_iv, missing_err = framework.block_encrypt({
    algorithm = "aes-256-cbc",
    key = key,
    plaintext = plaintext,
})
assert(missing_iv == nil, "CBC without IV must fail")
assert(type(missing_err) == "string", "error message is required")

return true
"#;

        let result = engine().execute_script(script).expect("lua script");
        assert!(matches!(result, Value::Boolean(true)));
    }
}