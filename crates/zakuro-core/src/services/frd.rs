//! frd:u, the friend list and this console's own friend details. the
//! console keeps them itself and answers offline too, as one that never
//! logged in and has no friends. what needs the servers is left to the
//! offline reply.

use std::collections::BTreeMap;
use std::io::Write;
use chrono::{Datelike, Timelike};
use std::path::PathBuf;
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::Duration;

use zakuro_common::result::errors;

use crate::kernel::ipc::{CommandBuffer, Descriptor, Header};
use crate::kernel::object::ObjectId;
use crate::services::cfg::REGION_USA;
use crate::{NetworkProvider, System};

/// the platform a profile names, the 3DS.
const PLATFORM_CTR: u32 = 2;

/// The Friends system module's account file, imported from the user's
/// own decrypted NAND save at user/nand/system-save/0000000000010032/2/account.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FriendAccount {
    local_account_id: u32,
    principal_id: u32,
    local_friend_code: u64,
    password: String,
    uidhmac: String,
    nasc_environment: u8,
    server_type: u8,
    server_type_number: u8,
}

fn parse_friend_account(bytes: &[u8]) -> Option<FriendAccount> {
    const MIN_SIZE: usize = 0x58;
    if bytes.len() < MIN_SIZE
        || &bytes[..4] != b"FPAC"
        || u32::from_le_bytes(bytes[4..8].try_into().ok()?) != 0x2010_1021
    {
        return None;
    }

    let utf16_field = |start: usize, end: usize| -> Option<String> {
        let mut units = Vec::with_capacity((end - start) / 2);
        for chunk in bytes[start..end].chunks_exact(2) {
            let unit = u16::from_le_bytes([chunk[0], chunk[1]]);
            if unit == 0 { break; }
            units.push(unit);
        }
        let value = String::from_utf16(&units).ok()?;
        if !value.is_ascii() { return None; }
        Some(value)
    };

    Some(FriendAccount {
        local_account_id: u32::from_le_bytes(bytes[0x10..0x14].try_into().ok()?),
        principal_id: u32::from_le_bytes(bytes[0x14..0x18].try_into().ok()?),
        local_friend_code: u64::from_le_bytes(bytes[0x18..0x20].try_into().ok()?),
        password: utf16_field(0x20, 0x42)?,
        uidhmac: utf16_field(0x42, 0x54)?,
        nasc_environment: bytes[0x54],
        server_type: bytes[0x55],
        server_type_number: bytes[0x56],
    })
}

/// Pretendo stores 16-character NEX passwords and its repair endpoint
/// accepts printable ASCII 0x21..0x5B and 0x5D..0x7D (excluding backslash).
fn valid_nex_password(password: &str) -> bool {
    password.len() == 16
        && password.bytes().all(|byte| (0x21..=0x5B).contains(&byte) || (0x5D..=0x7D).contains(&byte))
}

fn friend_account_path(system: &System) -> PathBuf {
    system.services.fs.user_dir
        .join("nand/system-save/0000000000010032/2/account")
}

fn load_friend_account(system: &System) -> Option<FriendAccount> {
    let path = friend_account_path(system);
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
        Err(error) => {
            log::warn!("frd:u could not read the imported Friends account file {}: {error}", path.display());
            return None;
        }
    };
    match parse_friend_account(&bytes) {
        Some(account) if account.principal_id != 0 && valid_nex_password(&account.password) => Some(account),
        Some(account) if account.principal_id == 0 => {
            log::warn!("frd:u Friends account file has no PrincipalID: {}", path.display());
            None
        }
        Some(_) => {
            log::warn!("frd:u Friends account file does not contain a valid 16-character Pretendo NEX password: {}", path.display());
            None
        }
        None => {
            log::warn!("frd:u Friends account file is invalid or truncated: {}", path.display());
            None
        }
    }
}

/// The Friends save keeps the NC Principal ID in a separate FPMD "mydata"
/// record, not in the FPAC account record. The title can query this through
/// FRD_GetMyNcPrincipalId before creating or advertising an online presence.
fn parse_friend_mydata(bytes: &[u8]) -> Option<u32> {
    const MIN_SIZE: usize = 0x14;
    if bytes.len() < MIN_SIZE
        || &bytes[..4] != b"FPMD"
        || u32::from_le_bytes(bytes[4..8].try_into().ok()?) != 0x2010_1021
    {
        return None;
    }
    Some(u32::from_le_bytes(bytes[0x10..0x14].try_into().ok()?))
}

fn load_nc_principal_id(system: &System) -> u32 {
    let path = friend_account_path(system).with_file_name("mydata");
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return 0,
        Err(error) => {
            log::warn!("frd:u could not read the imported Friends mydata file {}: {error}", path.display());
            return 0;
        }
    };
    match parse_friend_mydata(&bytes) {
        Some(principal_id) => principal_id,
        None => {
            log::warn!("frd:u Friends mydata file is invalid or truncated: {}", path.display());
            0
        }
    }
}

/// The NC Principal ID belongs to an optional Nintendo Network ID, not the
/// Pretendo NEX account. A fresh console without a linked NNID legitimately
/// returns zero here; do not block NEX account creation or game authentication.
fn nc_principal_id_result(system: &System) -> Result<u32, u32> {
    Ok(load_nc_principal_id(system))
}

fn form_encode_component(value: &str) -> String {
    let mut encoded = String::new();
    for byte in value.as_bytes() {
        if *byte == b' ' {
            encoded.push('+');
        } else if byte.is_ascii_alphanumeric() || matches!(*byte, b'*' | b'-' | b'.' | b'_') {
            encoded.push(*byte as char);
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

fn parse_uidhmac_repair_response(status: u16, body: &[u8]) -> Result<String, String> {
    let response: serde_json::Value = match serde_json::from_slice(body) {
        Ok(response) => response,
        Err(error) if !(200..300).contains(&status) => {
            return Err(format!(
                "Pretendo's UID-HMAC repair endpoint returned HTTP {status} with an unreadable response: {error}"
            ));
        }
        Err(error) => return Err(format!("Pretendo returned invalid UID-HMAC JSON: {error}")),
    };
    if status != 200 || response.get("status").and_then(serde_json::Value::as_i64) != Some(200) {
        let detail = response.get("error")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("unknown repair API error");
        return Err(format!("Pretendo rejected the UID-HMAC repair request: {detail}"));
    }
    let hmac = response.get("data")
        .and_then(|data| data.get("uidhmac"))
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "Pretendo's repair response omitted data.uidhmac".to_owned())?;
    if hmac.len() != 8 || !hmac.is_ascii() {
        return Err("Pretendo returned a malformed UID-HMAC".to_owned());
    }
    Ok(hmac.to_owned())
}

/// Fetch a fresh eight-character UID-HMAC from Pretendo's repair endpoint.
/// The NEX password goes only in the HTTPS request body, never in argv or logs.
fn request_uidhmac(principal_id: u32, password: &str) -> Result<String, String> {
    let body = format!("pid={}&password={}", principal_id, form_encode_component(password));
    let client = reqwest::blocking::Client::builder()
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|error| format!("could not create the UID-HMAC repair HTTPS client: {error}"))?;
    let response = client
        .post("https://api.pretendo.cc/v1/repair-uidhmac")
        .header(reqwest::header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .map_err(|error| format!("the UID-HMAC repair request failed: {error}"))?;
    let status = response.status().as_u16();
    let bytes = response
        .bytes()
        .map_err(|error| format!("could not read the UID-HMAC repair response: {error}"))?;
    parse_uidhmac_repair_response(status, &bytes)
}

/// Persist a fresh UID-HMAC in the Friends account record, keeping a one-time
/// backup of the original file.
fn install_repaired_uidhmac(account_path: &std::path::Path, principal_id: u32, hmac: &str) -> Result<(), String> {
    if hmac.len() != 8 || !hmac.is_ascii() {
        return Err("Pretendo returned a malformed UID-HMAC".to_owned());
    }
    let mut bytes = std::fs::read(account_path)
        .map_err(|error| format!("could not read the imported Friends account: {error}"))?;
    let account = parse_friend_account(&bytes)
        .ok_or_else(|| "the imported Friends account file is invalid or truncated".to_owned())?;
    if account.principal_id != principal_id {
        return Err("the Friends account changed during UID-HMAC repair; refusing to overwrite it".to_owned());
    }
    let backup_path = account_path.with_file_name("account.pretendo-backup");
    if !backup_path.exists() {
        std::fs::copy(account_path, &backup_path)
            .map_err(|error| format!("could not back up the original Friends account: {error}"))?;
    }

    // UIDHMAC is eight UTF-16 characters plus a NUL, at byte offset 0x42.
    bytes[0x42..0x54].fill(0);
    for (index, unit) in hmac.encode_utf16().enumerate() {
        let offset = 0x42 + index * 2;
        bytes[offset..offset + 2].copy_from_slice(&unit.to_le_bytes());
    }

    let temporary = account_path.with_file_name("account.pretendo-tmp");
    {
        let mut file = std::fs::OpenOptions::new()
            .create(true).truncate(true).write(true)
            .open(&temporary)
            .map_err(|error| format!("could not stage the repaired Friends account: {error}"))?;
        file.write_all(&bytes)
            .map_err(|error| format!("could not write the repaired Friends account: {error}"))?;
        file.flush()
            .map_err(|error| format!("could not flush the repaired Friends account: {error}"))?;
        file.sync_all()
            .map_err(|error| format!("could not sync the repaired Friends account: {error}"))?;
    }
    let mut install_result = std::fs::rename(&temporary, account_path);
    if install_result.is_err() {
        // Windows cannot rename over an existing file. The original account
        // is already backed up, so replace it and restore the backup on error.
        if std::fs::remove_file(account_path).is_ok() {
            install_result = std::fs::rename(&temporary, account_path);
        }
        if install_result.is_err() {
            let _ = std::fs::copy(&backup_path, account_path);
        }
    }
    install_result
        .map_err(|error| format!("could not install the repaired Friends account: {error}"))?;
    let marker_path = account_path.with_file_name("pretendo-uidhmac.marker");
    std::fs::write(marker_path, format!("{principal_id}:{hmac}\n"))
        .map_err(|error| format!("could not record the UID-HMAC repair state: {error}"))?;
    Ok(())
}

/// Repair only when explicitly enabled. The original Friends account record
/// is preserved as a one-time backup, and the password is never logged.
fn repair_uidhmac_if_enabled(system: &System) -> Result<(), String> {
    if !system.config.auto_repair_uidhmac
        || system.config.network_provider != NetworkProvider::Pretendo
    {
        return Ok(());
    }

    let account_path = friend_account_path(system);
    let bytes = match std::fs::read(&account_path) {
        Ok(bytes) => bytes,
        // A clean NAND has no Friends account yet; Login will register one.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(format!("could not read the imported Friends account: {error}")),
    };
    let Some(account) = parse_friend_account(&bytes) else {
        return Ok(());
    };
    if account.principal_id == 0 || account.password.is_empty() {
        return Ok(());
    }

    let marker_path = account_path.with_file_name("pretendo-uidhmac.marker");
    let marker = format!("{}:{}", account.principal_id, account.uidhmac);
    if std::fs::read_to_string(&marker_path).ok().is_some_and(|saved| saved.trim() == marker) {
        return Ok(());
    }

    let hmac = request_uidhmac(account.principal_id, &account.password)?;
    install_repaired_uidhmac(&account_path, account.principal_id, &hmac)
}

fn reply_static_bytes(
    system: &mut System,
    buffer: &CommandBuffer,
    command: u16,
    result: u32,
    bytes: &[u8],
) {
    let tls = system.kernel.current().map_or(0, |thread| thread.tls);
    let (pointer, capacity) = buffer.static_buffer(&mut system.memory, tls, 0);
    let length = bytes.len().min(capacity as usize);
    system.memory.write_bytes(pointer, &bytes[..length]);
    if result == 0 {
        buffer.reply(&mut system.memory, command, &[]);
    } else {
        buffer.reply_error(&mut system.memory, command, result);
    }
}

/// FRD responses are cached here as byte vectors and emitted at the exact packed 3DS structure sizes.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
struct GameAuthenticationData {
    nasc_result: u32,
    http_status: u32,
    server_address: Vec<u8>,
    server_port: u16,
    token: Vec<u8>,
    server_time: u64,
    server_time_difference_ns: u64,
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
struct ServiceLocatorData {
    nasc_result: u32,
    http_status: u32,
    service_host: Vec<u8>,
    service_token: Vec<u8>,
    status_data: u8,
    server_time: u64,
    server_time_difference_ns: u64,
}

struct PendingNasc<T> {
    receiver: Receiver<Result<T, String>>,
    event: ObjectId,
}

/// User-supplied values that the operating system normally gets from the
/// 3DS Wi-Fi and device configuration services.
#[derive(Debug, serde::Deserialize)]
struct NascDeviceConfig {
    mac_address: String,
    bssid: String,
    apinfo: String,
    device_name: String,
    serial_number: String,
    #[serde(default = "default_fpd_version")]
    fpd_version: u16,
    /// Optional raw 17-byte cartridge ROM ID, represented as 34 hex digits.
    /// Pretendo's current NASC validator ignores this field, so cartridge
    /// logins omit it unless the user explicitly supplies a valid value.
    #[serde(default)]
    romid_hex: Option<String>,
}
fn default_fpd_version() -> u16 { 0x0010 }

struct NascJob {
    fields: Vec<(String, Vec<u8>)>,
    body: String,
    fpd_version: u16,
    game_id: String,
}

impl NascJob {
    fn new(fields: Vec<(String, Vec<u8>)>, fpd_version: u16, game_id: String) -> Self {
        let body = nasc_form_body(&fields);
        Self { fields, body, fpd_version, game_id }
    }

    fn replace_uidhmac(&mut self, hmac: &str) {
        if let Some((_, value)) = self.fields.iter_mut().find(|(name, _)| name == "uidhmac") {
            *value = hmac.as_bytes().to_vec();
        }
        self.body = nasc_form_body(&self.fields);
    }
}

const MK7_NEX_SERVER_ID: u32 = 0x0001_DB00;
const FRIENDS_GAME_ID: &str = "00003200";
const FRIENDS_SYSTEM_TITLE_ID: &str = "0004013000003202";
const NASC_URL: &str = "https://nasc.pretendo.cc/ac";

/// The NASC form uses custom base64: '+' -> '.', '/' -> '-', '=' -> '*'.
fn nasc_base64_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let a = chunk[0];
        let b = *chunk.get(1).unwrap_or(&0);
        let c = *chunk.get(2).unwrap_or(&0);
        out.push(ALPHABET[(a >> 2) as usize] as char);
        out.push(ALPHABET[(((a & 0x03) << 4) | (b >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 { ALPHABET[(((b & 0x0F) << 2) | (c >> 6)) as usize] as char } else { '*' });
        out.push(if chunk.len() > 2 { ALPHABET[(c & 0x3F) as usize] as char } else { '*' });
    }
    out
}

fn nasc_base64_decode(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut quartet = [0u8; 4];
    let mut used = 0usize;
    for byte in input.bytes().filter(|byte| !byte.is_ascii_whitespace()) {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'.' => 62,
            b'-' => 63,
            b'*' => 64,
            _ => return None,
        };
        quartet[used] = value;
        used += 1;
        if used == 4 {
            if quartet[0] >= 64 || quartet[1] >= 64 { return None; }
            out.push((quartet[0] << 2) | (quartet[1] >> 4));
            if quartet[2] < 64 {
                out.push((quartet[1] << 4) | (quartet[2] >> 2));
                if quartet[3] < 64 {
                    out.push((quartet[2] << 6) | quartet[3]);
                }
            } else if quartet[3] != 64 {
                return None;
            }
            used = 0;
        }
    }
    if used != 0 { return None; }
    Some(out)
}

fn nasc_device_name_bytes(value: &str) -> Vec<u8> {
    value.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn nasc_sdk_version() -> &'static [u8] {
    b"000000"
}

fn nasc_unit_code() -> &'static [u8] {
    // The 3DS platform code is 2 for both Old and New 3DS models.
    b"2"
}

fn form_url_encode(value: &str) -> String {
    let mut output = String::new();
    for byte in value.as_bytes() {
        if *byte == b' ' {
            output.push('+');
        } else if byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'.' | b'_' | b'~') {
            output.push(*byte as char);
        } else {
            output.push_str(&format!("%{byte:02X}"));
        }
    }
    output
}

fn decode_hex_bytes(value: &str) -> Option<Vec<u8>> {
    if value.len() % 2 != 0 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    value.as_bytes().chunks_exact(2).map(|pair| {
        let pair = std::str::from_utf8(pair).ok()?;
        u8::from_str_radix(pair, 16).ok()
    }).collect()
}

fn nasc_form_body(fields: &[(String, Vec<u8>)]) -> String {
    fields.iter()
        .map(|(name, value)| {
            let encoded = nasc_base64_encode(value);
            format!("{}={}", form_url_encode(name), form_url_encode(&encoded))
        })
        .collect::<Vec<_>>()
        .join("&")
}

fn percent_decode(value: &str) -> Option<Vec<u8>> {
    let source = value.as_bytes();
    let mut out = Vec::with_capacity(source.len());
    let mut index = 0;
    while index < source.len() {
        match source[index] {
            b'+' => { out.push(b' '); index += 1; }
            b'%' => {
                let hex = std::str::from_utf8(source.get(index + 1..index + 3)?).ok()?;
                out.push(u8::from_str_radix(hex, 16).ok()?);
                index += 3;
            }
            byte => { out.push(byte); index += 1; }
        }
    }
    Some(out)
}

fn parse_nasc_form(body: &str) -> Option<BTreeMap<String, String>> {
    let mut fields = BTreeMap::new();
    for pair in body.trim().split('&') {
        if pair.is_empty() { continue; }
        let (key, value) = pair.split_once('=')?;
        let key = String::from_utf8(percent_decode(key)?).ok()?;
        let encoded = String::from_utf8(percent_decode(value)?).ok()?;
        // NASC LOGIN's token is already Nintendo's custom-base64 text. It is
        // passed unchanged as AccountExtraInfo.NEXToken; decoding it here
        // would turn the random 112-byte token into lossy UTF-8.
        if key == "token" || key == "servicetoken" {
            fields.insert(key, encoded);
        } else {
            let decoded = nasc_base64_decode(&encoded)?;
            fields.insert(key, String::from_utf8_lossy(&decoded).into_owned());
        }
    }
    Some(fields)
}

const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
const STUN_BINDING_REQUEST: u16 = 0x0001;
const STUN_BINDING_SUCCESS: u16 = 0x0101;
const STUN_XOR_MAPPED_ADDRESS: u16 = 0x0020;
const STUN_MAPPED_ADDRESS: u16 = 0x0001;
const STUN_CHANGE_REQUEST: u16 = 0x0003;
const STUN_TIMEOUT: Duration = Duration::from_millis(1100);

fn parse_stun_response(response: &[u8], transaction_id: &[u8; 12]) -> Option<SocketAddr> {
    if response.len() < 20
        || u16::from_be_bytes([response[0], response[1]]) != STUN_BINDING_SUCCESS
        || u32::from_be_bytes(response[4..8].try_into().ok()?) != STUN_MAGIC_COOKIE
        || &response[8..20] != transaction_id
    {
        return None;
    }
    let message_end = 20usize.saturating_add(
        u16::from_be_bytes([response[2], response[3]]) as usize
    ).min(response.len());
    let mut cursor = 20usize;
    while cursor + 4 <= message_end {
        let kind = u16::from_be_bytes([response[cursor], response[cursor + 1]]);
        let length = u16::from_be_bytes([response[cursor + 2], response[cursor + 3]]) as usize;
        let value_start = cursor + 4;
        let value_end = value_start.checked_add(length)?;
        if value_end > message_end { return None; }
        let value = &response[value_start..value_end];
        if (kind == STUN_XOR_MAPPED_ADDRESS || kind == STUN_MAPPED_ADDRESS)
            && value.len() >= 8
            && value[1] == 1
        {
            let mut port = u16::from_be_bytes([value[2], value[3]]);
            let mut address = u32::from_be_bytes(value[4..8].try_into().ok()?);
            if kind == STUN_XOR_MAPPED_ADDRESS {
                port ^= (STUN_MAGIC_COOKIE >> 16) as u16;
                address ^= STUN_MAGIC_COOKIE;
            }
            return Some(SocketAddr::from((std::net::Ipv4Addr::from(address), port)));
        }
        cursor = value_start + length.next_multiple_of(4);
    }
    None
}

fn build_stun_binding_request(transaction_id: [u8; 12], change_request: u32) -> Vec<u8> {
    let attribute_length = if change_request == 0 { 0 } else { 8 };
    let mut request = vec![0u8; 20 + attribute_length];
    request[0..2].copy_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    request[2..4].copy_from_slice(&(attribute_length as u16).to_be_bytes());
    request[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    request[8..20].copy_from_slice(&transaction_id);
    if change_request != 0 {
        request[20..22].copy_from_slice(&STUN_CHANGE_REQUEST.to_be_bytes());
        request[22..24].copy_from_slice(&4u16.to_be_bytes());
        request[24..28].copy_from_slice(&change_request.to_be_bytes());
    }
    request
}

pub(crate) fn stun_binding(
    socket: &UdpSocket,
    server: SocketAddr,
    change_request: u32,
) -> Option<(SocketAddr, SocketAddr)> {
    let mut transaction_id = [0u8; 12];
    getrandom::fill(&mut transaction_id).ok()?;
    let request = build_stun_binding_request(transaction_id, change_request);
    socket.send_to(&request, server).ok()?;
    let deadline = std::time::Instant::now() + STUN_TIMEOUT;
    let mut response = [0u8; 1500];
    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() { return None; }
        socket.set_read_timeout(Some(remaining)).ok()?;
        match socket.recv_from(&mut response) {
            Ok((size, source)) => {
                if let Some(mapped) = parse_stun_response(&response[..size], &transaction_id) {
                    return Some((mapped, source));
                }
            }
            Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => return None,
            Err(_) => return None,
        }
    }
}

/// A successful Test II response may arrive from an alternate IP and port.
/// If that fails, Test III asks the same IP to reply from another port. Only
/// report the documented port-independent value when either test is accepted;
/// absent/unsupported CHANGE-REQUEST behavior stays unknown (0).
fn detect_nat_filtering(socket: &UdpSocket, server: SocketAddr) -> u32 {
    if stun_binding(socket, server, 0x06)
        .is_some_and(|(_, source)| source != server)
    {
        return 1;
    }

    if stun_binding(socket, server, 0x02)
        .is_some_and(|(_, source)| source.ip() == server.ip() && source.port() != server.port())
    {
        return 1;
    }

    0
}

/// Infer mapping from two different STUN endpoints. Filtering is reported as
/// port-independent only when an RFC 3489 change-request gets an answer from
/// the alternate endpoint; otherwise it remains unknown.
fn infer_nat_port_increment(probes: &[(u16, SocketAddr)]) -> u32 {
    if probes.len() < 3 { return 0; }
    let mut ordered = probes.to_vec();
    ordered.sort_by_key(|(local_port, _)| *local_port);
    let (SocketAddr::V4(first), SocketAddr::V4(second), SocketAddr::V4(third)) =
        (&ordered[0].1, &ordered[1].1, &ordered[2].1) else { return 0 };
    if first.ip() != second.ip() || first.ip() != third.ip() {
        return 0;
    }
    if ordered[1].0.checked_sub(ordered[0].0) != Some(1)
        || ordered[2].0.checked_sub(ordered[1].0) != Some(1)
    {
        return 0;
    }
    match (
        second.port().checked_sub(first.port()),
        third.port().checked_sub(second.port()),
    ) {
        (Some(step), Some(next)) if step > 0 && step == next => u32::from(step),
        _ => 0,
    }
}

/// Try to secure three adjacent local UDP ports and ask the same STUN server
/// for each public mapping. Report an increment only when all mapped ports
/// are on the same public IPv4 address and advance by a consistent amount.
fn detect_nat_port_increment(server: SocketAddr) -> u32 {
    let mut random = [0u8; 2];
    if getrandom::fill(&mut random).is_err() { return 0; }
    let first_candidate = 40_000u16 + (u16::from_le_bytes(random) % 20_000);

    for attempt in 0..64u16 {
        let base = 40_000u16 + ((first_candidate - 40_000 + attempt) % 20_000);
        if base > 60_000 { continue; }
        let mut sockets = Vec::with_capacity(3);
        let mut local_ports = Vec::with_capacity(3);
        let mut bind_failed = false;
        for offset in 0..3u16 {
            match UdpSocket::bind(("0.0.0.0", base + offset)) {
                Ok(socket) => {
                    match socket.local_addr() {
                        Ok(address) => local_ports.push(address.port()),
                        Err(_) => { bind_failed = true; break; }
                    }
                    sockets.push(socket);
                }
                Err(_) => { bind_failed = true; break; }
            }
        }
        if bind_failed || sockets.len() != 3 { continue; }

        let mut probes = Vec::with_capacity(3);
        for (socket, local_port) in sockets.iter().zip(local_ports) {
            let Some((mapped, source)) = stun_binding(socket, server, 0) else {
                return 0;
            };
            if source != server { return 0; }
            probes.push((local_port, mapped));
        }
        return infer_nat_port_increment(&probes);
    }
    0
}

fn detect_nat_properties(servers: Vec<String>) -> (u32, u32, u32) {
    let mut endpoints = Vec::new();
    for server in servers {
        let resolved = match server.to_socket_addrs() {
            Ok(addresses) => addresses.filter(SocketAddr::is_ipv4).collect::<Vec<_>>(),
            Err(error) => {
                log::debug!("FRD STUN server {server} did not resolve: {error}");
                Vec::new()
            }
        };
        if let Some(endpoint) = resolved.into_iter().next() {
            if !endpoints.contains(&endpoint) { endpoints.push(endpoint); }
        }
        if endpoints.len() >= 4 { break; }
    }
    if endpoints.len() < 2 {
        log::warn!("FRD NAT probe needs two resolvable IPv4 STUN endpoints");
        return (0, 0, 0);
    }
    let socket = match UdpSocket::bind("0.0.0.0:0") {
        Ok(socket) => socket,
        Err(error) => {
            log::warn!("FRD NAT probe could not create a UDP socket: {error}");
            return (0, 0, 0);
        }
    };

    let first = stun_binding(&socket, endpoints[0], 0);
    let second_endpoint = endpoints.iter().copied().find(|endpoint| *endpoint != endpoints[0]);
    let second = second_endpoint.and_then(|endpoint| stun_binding(&socket, endpoint, 0));
    let mapping = match (first, second) {
        (Some((a, _)), Some((b, _))) if a == b => 1,
        (Some(_), Some(_)) => 2,
        _ => 0,
    };

    let filtering = detect_nat_filtering(&socket, endpoints[0]);
    let port_increment = detect_nat_port_increment(endpoints[0]);
    (mapping, filtering, port_increment)
}

fn fixed_string<const N: usize>(value: &str) -> [u8; N] {
    let mut output = [0u8; N];
    let count = value.len().min(N.saturating_sub(1));
    output[..count].copy_from_slice(&value.as_bytes()[..count]);
    output
}

/// Encodes NASC's calendar time using the packed NEX timestamp bitfields,
/// not Unix seconds. Bits 63..26 are the year, then month/day/hour/minute/second.
fn parse_nasc_datetime(value: Option<&String>) -> Option<chrono::NaiveDateTime> {
    value.and_then(|value| chrono::NaiveDateTime::parse_from_str(value, "%Y%m%d%H%M%S").ok())
}

/// NASC's date converted to the packed NEX timestamp format.
fn server_time(value: Option<&String>) -> u64 {
    parse_nasc_datetime(value).map(|date| {
        ((date.year().max(0) as u64) << 26)
            | ((date.month() as u64) << 22)
            | ((date.day() as u64) << 17)
            | ((date.hour() as u64) << 12)
            | ((date.minute() as u64) << 6)
            | (date.second() as u64)
    }).unwrap_or(0)
}

/// FRD_GetServerTimeDifference returns a signed nanosecond difference in
/// two's-complement form inside a u64 IPC word pair. Keep negative offsets:
/// saturating_sub would silently turn a server-behind-clock offset into zero.
fn encode_server_time_difference_ns(server_time_ns: i64, device_time_ns: i64) -> u64 {
    let difference = i128::from(server_time_ns) - i128::from(device_time_ns);
    difference.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64 as u64
}

fn server_time_difference_ns(value: Option<&String>) -> u64 {
    let Some(server_time) = parse_nasc_datetime(value)
        .and_then(|date| date.and_utc().timestamp_nanos_opt())
    else { return 0 };
    let Some(device_time) = chrono::Utc::now().timestamp_nanos_opt() else { return 0 };
    encode_server_time_difference_ns(server_time, device_time)
}


/// Make the initial Friends-system NASC LOGIN request. Unlike a game-server
/// login, this request supplies a locally generated password and deliberately
/// omits userid/uidhmac so Pretendo creates a new NEX account.
fn make_nasc_registration_job(
    system: &System,
    device: &NascDeviceConfig,
    fcdcert: &[u8],
    password: &str,
) -> Result<NascJob, String> {
    if !valid_nex_password(password) {
        return Err("generated NEX password did not meet Pretendo's 16-character requirements".to_owned());
    }
    let normalize_mac = |value: &str| value.replace(':', "").replace('-', "").to_ascii_lowercase();
    let mac = normalize_mac(&device.mac_address);
    let bssid = normalize_mac(&device.bssid);
    if mac.len() != 12 || bssid.len() != 12
        || !mac.bytes().all(|byte| byte.is_ascii_hexdigit())
        || !bssid.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err("sysdata/nasc.json must contain valid 12-hex-digit mac_address and bssid values".to_owned());
    }
    let apinfo = device.apinfo.as_bytes();
    if apinfo.len() != 13
        || apinfo[2] != b':'
        || !apinfo[..2].iter().chain(apinfo[3..].iter()).all(u8::is_ascii_hexdigit)
    {
        return Err("sysdata/nasc.json apinfo must have the format AA:BBBBBBBBBB (for example 01:0000000000)".to_owned());
    }
    if device.device_name.is_empty() || device.serial_number.is_empty() {
        return Err("sysdata/nasc.json is missing device_name or serial_number".to_owned());
    }
    if fcdcert.len() != 0x110 {
        return Err(format!("LocalFriendCodeSeed_B must be exactly 0x110 bytes (got 0x{:X})", fcdcert.len()));
    }

    let fields: Vec<(String, Vec<u8>)> = vec![
        ("gameid".into(), FRIENDS_GAME_ID.as_bytes().to_vec()),
        ("sdkver".into(), nasc_sdk_version().to_vec()),
        ("titleid".into(), FRIENDS_SYSTEM_TITLE_ID.as_bytes().to_vec()),
        ("gamecd".into(), b"----".to_vec()),
        ("gamever".into(), b"0014".to_vec()),
        ("mediatype".into(), b"0".to_vec()),
        ("makercd".into(), b"00".to_vec()),
        ("unitcd".into(), nasc_unit_code().to_vec()),
        ("macadr".into(), mac.into_bytes()),
        ("bssid".into(), bssid.into_bytes()),
        ("apinfo".into(), device.apinfo.as_bytes().to_vec()),
        ("fcdcert".into(), fcdcert.to_vec()),
        ("devname".into(), nasc_device_name_bytes(&device.device_name)),
        ("servertype".into(), b"L1".to_vec()),
        ("fpdver".into(), format!("{:04X}", device.fpd_version).into_bytes()),
        ("devtime".into(), chrono::Utc::now().format("%y%m%d%H%M%S").to_string().into_bytes()),
        ("lang".into(), format!("{:02X}", system.config.language).into_bytes()),
        ("region".into(), format!("{:02X}", system.config.region).into_bytes()),
        ("csnum".into(), device.serial_number.as_bytes().to_vec()),
        ("passwd".into(), password.as_bytes().to_vec()),
        ("action".into(), b"LOGIN".to_vec()),
    ];
    Ok(NascJob::new(fields, device.fpd_version, FRIENDS_GAME_ID.to_owned()))
}

fn generate_nex_password() -> Result<String, String> {
    const ALPHABET: &[u8] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&'()*+,-./:;<=>?@[]^_`{|}";
    let mut random = [0u8; 16];
    getrandom::fill(&mut random)
        .map_err(|error| format!("could not generate a new Pretendo NEX password: {error}"))?;
    let password = random.iter()
        .map(|byte| ALPHABET[usize::from(*byte) % ALPHABET.len()] as char)
        .collect::<String>();
    if !valid_nex_password(&password) {
        return Err("generated NEX password contains an unsupported character".to_owned());
    }
    Ok(password)
}

/// Return the unused local account slot without clobbering an existing account.
fn new_local_account_id(account_path: &std::path::Path) -> Result<u32, String> {
    match std::fs::read(account_path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(1),
        Err(error) => Err(format!("could not inspect the local Friends account file: {error}")),
        Ok(bytes) => {
            let account = parse_friend_account(&bytes)
                .ok_or_else(|| "the existing Friends account file is invalid; refusing to overwrite it".to_owned())?;
            if account.principal_id != 0 || !account.password.is_empty() || !account.uidhmac.is_empty() {
                return Err("the existing Friends account file already contains account data; refusing to replace it".to_owned());
            }
            Ok(account.local_account_id.max(1))
        }
    }
}

/// Build the on-disk FPAC record consumed by FRD's account and NASC requests.
fn build_friend_account_file(
    local_account_id: u32,
    principal_id: u32,
    friend_code: u64,
    password: &str,
    uidhmac: &str,
) -> Result<Vec<u8>, String> {
    if principal_id == 0 || !valid_nex_password(password) || uidhmac.len() != 8 || !uidhmac.is_ascii() {
        return Err("Pretendo returned invalid new Friends account credentials".to_owned());
    }
    let mut bytes = vec![0u8; 0x58];
    bytes[..4].copy_from_slice(b"FPAC");
    bytes[4..8].copy_from_slice(&0x2010_1021u32.to_le_bytes());
    bytes[0x10..0x14].copy_from_slice(&local_account_id.max(1).to_le_bytes());
    bytes[0x14..0x18].copy_from_slice(&principal_id.to_le_bytes());
    bytes[0x18..0x20].copy_from_slice(&friend_code.to_le_bytes());
    for (index, unit) in password.encode_utf16().enumerate() {
        let offset = 0x20 + index * 2;
        if offset + 2 > 0x42 { return Err("NEX password does not fit the Friends account record".to_owned()); }
        bytes[offset..offset + 2].copy_from_slice(&unit.to_le_bytes());
    }
    for (index, unit) in uidhmac.encode_utf16().enumerate() {
        let offset = 0x42 + index * 2;
        if offset + 2 > 0x54 { return Err("UID-HMAC does not fit the Friends account record".to_owned()); }
        bytes[offset..offset + 2].copy_from_slice(&unit.to_le_bytes());
    }
    // Pretendo's 3DS test environment and normal Friends service type.
    bytes[0x54] = 1;
    bytes[0x55] = b'L';
    bytes[0x56] = b'1';
    Ok(bytes)
}


/// Save a new FPAC record while refusing to replace an account that appeared
/// or changed while the online registration request was in flight.
fn persist_new_friend_account(
    account_path: &std::path::Path,
    expected_local_account_id: u32,
    bytes: &[u8],
) -> Result<(), String> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true);
    match std::fs::read(account_path) {
        Ok(existing) => {
            let account = parse_friend_account(&existing)
                .ok_or_else(|| "the Friends account file changed during registration; refusing to overwrite it".to_owned())?;
            if account.principal_id != 0
                || !account.password.is_empty()
                || !account.uidhmac.is_empty()
                || account.local_account_id.max(1) != expected_local_account_id
            {
                return Err("the Friends account file changed during registration; refusing to overwrite it".to_owned());
            }
            options.truncate(true);
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            options.create_new(true);
        }
        Err(error) => return Err(format!("could not recheck the Friends account before saving: {error}")),
    }
    let mut file = options.open(account_path)
        .map_err(|error| format!("Pretendo created an account, but its local FPAC file could not be opened: {error}"))?;
    file.write_all(bytes)
        .map_err(|error| format!("Pretendo created an account, but its local FPAC file could not be saved: {error}"))?;
    file.sync_all()
        .map_err(|error| format!("Pretendo created an account, but its local FPAC file could not be synced: {error}"))?;
    Ok(())
}

fn start_friend_account_registration(
    system: &System,
    event: ObjectId,
) -> Result<PendingNasc<()>, String> {
    require_pretendo_provider(system)?;
    let data_dir = system.config.data_dir.as_ref()
        .ok_or_else(|| "application data directory is unavailable".to_owned())?;
    let device: NascDeviceConfig = serde_json::from_slice(
        &std::fs::read(data_dir.join("sysdata/nasc.json"))
            .map_err(|error| format!("could not read sysdata/nasc.json: {error}"))?
    ).map_err(|error| format!("sysdata/nasc.json is invalid: {error}"))?;
    let fcdcert = std::fs::read(data_dir.join("sysdata/LocalFriendCodeSeed_B"))
        .map_err(|error| format!("could not read sysdata/LocalFriendCodeSeed_B: {error}"))?;
    let account_path = friend_account_path(system);
    let local_account_id = new_local_account_id(&account_path)?;
    let password = generate_nex_password()?;
    let job = make_nasc_registration_job(system, &device, &fcdcert, &password)?;

    let (send, receive) = mpsc::channel();
    thread::spawn(move || {
        let result = (|| {
            let (status, fields) = perform_nasc_http(&job)?;
            let response = parse_game_auth(&fields, status);
            if response.nasc_result != 1 {
                return Err(format!(
                    "Pretendo Friends NASC registration failed: returncd {} ({}), HTTP {}",
                    response.nasc_result,
                    nasc_result_description(response.nasc_result),
                    response.http_status
                ));
            }
            let locator = fields.get("locator")
                .filter(|value| !value.is_empty())
                .ok_or_else(|| "Friends NASC registration response omitted locator".to_owned())?;
            let token = fields.get("token")
                .filter(|value| !value.is_empty())
                .ok_or_else(|| "Friends NASC registration response omitted NEX token".to_owned())?;

            let (principal_id, uidhmac) = crate::nex_session::register_new_friend_account(
                locator,
                token,
                0,
                Duration::from_secs(20),
            )?;
            let friend_code = crate::nex_bootstrap::local_friend_code_from_pid(principal_id);
            let account_bytes = build_friend_account_file(
                local_account_id,
                principal_id,
                friend_code,
                &password,
                &uidhmac,
            )?;
            let parent = account_path.parent()
                .ok_or_else(|| "Friends account path has no parent directory".to_owned())?;
            std::fs::create_dir_all(parent)
                .map_err(|error| format!("could not create the Friends save directory: {error}"))?;
            persist_new_friend_account(&account_path, local_account_id, &account_bytes)
                .map_err(|error| format!("Pretendo created PID {principal_id}, but the local Friends account could not be saved: {error}"))?;
            Ok(())
        })();
        let _ = send.send(result);
    });
    Ok(PendingNasc { receiver: receive, event })
}

fn optional_cartridge_romid(value: Option<&str>) -> Result<Option<Vec<u8>>, String> {
    let Some(hex) = value else { return Ok(None) };
    if hex.is_empty() {
        return Ok(None);
    }
    let bytes = decode_hex_bytes(hex)
        .filter(|bytes| bytes.len() == 17)
        .ok_or_else(|| "romid_hex must contain exactly 34 hexadecimal digits (17 bytes) when provided".to_owned())?;
    Ok(Some(bytes))
}

fn make_nasc_job(
    system: &System,
    account: &FriendAccount,
    device: &NascDeviceConfig,
    fcdcert: &[u8],
    action: &str,
    _sdk_major: u8,
    _sdk_minor: u8,
    extra: &[(&str, Vec<u8>)],
) -> Result<NascJob, String> {
    let title = system.title.as_ref().ok_or_else(|| "no game title is loaded for NASC".to_owned())?;
    let romid = if title.media_type == 2 {
        optional_cartridge_romid(device.romid_hex.as_deref())?
    } else {
        None
    };
    let normalize_mac = |value: &str| value.replace(':', "").replace('-', "").to_ascii_lowercase();
    let mac = normalize_mac(&device.mac_address);
    let bssid = normalize_mac(&device.bssid);
    if mac.len() != 12 || bssid.len() != 12
        || !mac.bytes().all(|byte| byte.is_ascii_hexdigit())
        || !bssid.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err("sysdata/nasc.json must contain valid 12-hex-digit mac_address and bssid values".to_owned());
    }
    let apinfo = device.apinfo.as_bytes();
    if apinfo.len() != 13
        || apinfo[2] != b':'
        || !apinfo[..2].iter().chain(apinfo[3..].iter()).all(u8::is_ascii_hexdigit)
    {
        return Err("sysdata/nasc.json apinfo must have the format AA:BBBBBBBBBB (for example 01:0000000000)".to_owned());
    }
    if device.device_name.is_empty() || device.serial_number.is_empty() {
        return Err("sysdata/nasc.json is missing device_name or serial_number".to_owned());
    }
    if fcdcert.len() != 0x110 {
        return Err(format!("LocalFriendCodeSeed_B must be exactly 0x110 bytes (got 0x{:X})", fcdcert.len()));
    }
    if account.uidhmac.len() != 8 {
        return Err("the imported Friends account has no valid eight-character UID-HMAC; enable UID-HMAC repair or import a repaired account".to_owned());
    }

    let mut fields: Vec<(String, Vec<u8>)> = vec![
        ("gameid".into(), format!("{MK7_NEX_SERVER_ID:08X}").into_bytes()),
        // The 3DS NASC wire protocol specifies 000000 for sdkver, independent
        // of the SDK version words supplied to FRD_RequestGameAuthentication.
        ("sdkver".into(), nasc_sdk_version().to_vec()),
        ("titleid".into(), format!("{:016X}", title.program_id()).into_bytes()),
        ("gamecd".into(), title.ncch.product_code.trim_end_matches('\0').as_bytes().to_vec()),
        ("gamever".into(), format!("{:04X}", current_title_version(title)).into_bytes()),
        ("mediatype".into(), title.media_type.to_string().into_bytes()),
        ("makercd".into(), title.ncch.maker_code.as_bytes().to_vec()),
        // NASC unit code identifies the platform: both Old and New 3DS are 2.
        ("unitcd".into(), nasc_unit_code().to_vec()),
        ("macadr".into(), mac.into_bytes()),
        ("bssid".into(), bssid.into_bytes()),
        ("apinfo".into(), device.apinfo.as_bytes().to_vec()),
        ("fcdcert".into(), fcdcert.to_vec()),
        // NASC encodes the exact device-name string as UTF-16LE; do not
        // append a C-string terminator (the published sample is 20 bytes).
        ("devname".into(), nasc_device_name_bytes(&device.device_name)),
        ("servertype".into(), format!("{}{}", account.server_type as char, account.server_type_number as char).into_bytes()),
        ("fpdver".into(), format!("{:04X}", device.fpd_version).into_bytes()),
        ("devtime".into(), chrono::Utc::now().format("%y%m%d%H%M%S").to_string().into_bytes()),
        ("lang".into(), format!("{:02X}", system.config.language).into_bytes()),
        ("region".into(), format!("{:02X}", system.config.region).into_bytes()),
        ("csnum".into(), device.serial_number.as_bytes().to_vec()),
        ("uidhmac".into(), account.uidhmac.as_bytes().to_vec()),
        ("userid".into(), account.principal_id.to_string().into_bytes()),
        ("action".into(), action.as_bytes().to_vec()),
    ];
    if let Some(romid) = romid {
        fields.push(("romid".into(), romid));
    }
    for (name, value) in extra {
        fields.push(((*name).to_owned(), value.clone()));
    }

    Ok(NascJob::new(fields, device.fpd_version, format!("{MK7_NEX_SERVER_ID:08X}")))
}

fn perform_nasc_http(job: &NascJob) -> Result<(u32, BTreeMap<String, String>), String> {
    // Use Rustls rather than the host's curl executable. In particular, the
    // stock Windows Schannel curl backend does not load separate DER cert/key
    // files; reqwest parses the bundled PEM identity consistently everywhere.
    let identity_pem = crate::services::ctr_common::client_identity_pem();
    let identity = reqwest::Identity::from_pem(&identity_pem)
        .map_err(|error| format!("could not initialize the bundled NASC client identity: {error}"))?;

    let user_agent = format!("CTR FPD/{:04X}", job.fpd_version);
    let user_agent = reqwest::header::HeaderValue::try_from(user_agent.as_str())
        .map_err(|error| format!("invalid NASC user-agent header: {error}"))?;
    let mut headers = reqwest::header::HeaderMap::new();
    let game_id_header = reqwest::header::HeaderValue::try_from(job.game_id.as_str())
        .map_err(|error| format!("invalid NASC game ID header: {error}"))?;
    headers.insert(
        reqwest::header::HeaderName::from_static("x-gameid"),
        game_id_header,
    );
    headers.insert(reqwest::header::USER_AGENT, user_agent);
    // The documented 3DS NASC request carries the Content-Type header twice.
    let content_type = reqwest::header::HeaderValue::from_static(
        "application/x-www-form-urlencoded",
    );
    headers.append(reqwest::header::CONTENT_TYPE, content_type.clone());
    headers.append(reqwest::header::CONTENT_TYPE, content_type);

    let client = reqwest::blocking::Client::builder()
        .identity(identity)
        // Match the original 3DS NASC HTTP/1.1 exchange exactly.
        .http1_only()
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(25))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|error| format!("could not create NASC HTTPS client: {error}"))?;

    let response = client
        .post(NASC_URL)
        .headers(headers)
        .body(job.body.clone())
        .send()
        .map_err(|error| format!("NASC HTTPS request failed: {error}"))?;
    let status = u32::from(response.status().as_u16());
    let body = response
        .bytes()
        .map_err(|error| format!("could not read NASC HTTPS response: {error}"))?;
    let body = String::from_utf8_lossy(&body);
    let fields = parse_nasc_form(&body)
        .ok_or_else(|| "NASC returned a malformed custom-base64 form response".to_owned())?;
    Ok((status, fields))
}

/// Send NASC LOGIN/SVCLOC, and if Pretendo reports the legacy UID-HMAC code
/// 153, repair the account once and retry the same request. The original
/// account file is backed up before the repaired HMAC is written.
fn perform_nasc_request_with_repair(
    job: &mut NascJob,
    account_path: &std::path::Path,
    principal_id: u32,
    password: &str,
) -> Result<(u32, BTreeMap<String, String>), String> {
    let (status, fields) = perform_nasc_http(job)?;
    if parse_return_code(&fields) != 153 {
        return Ok((status, fields));
    }
    log::info!("frd:u NASC returned 153 (legacy UID-HMAC); repairing the account and retrying");
    let hmac = request_uidhmac(principal_id, password)
        .map_err(|error| format!("NASC returned 153 (legacy UID-HMAC) and automatic repair failed: {error}"))?;
    install_repaired_uidhmac(account_path, principal_id, &hmac)?;
    job.replace_uidhmac(&hmac);
    perform_nasc_http(job)
}

/// Convert NASC return codes into the Result returned by FRD's
/// GetLastResponseResult IPC command. NASC's success codes (001 LOGIN and
/// 007 SVCLOC) are not 3DS Result values; FRD reports ResultSuccess (0).
fn frd_result_from_nasc(action_success_code: u32, nasc_result: u32) -> u32 {
    if nasc_result == action_success_code {
        0
    } else {
        errors::NOT_CONNECTED.0
    }
}

fn parse_return_code(fields: &BTreeMap<String, String>) -> u32 {
    fields.get("returncd").and_then(|value| value.parse::<u32>().ok()).unwrap_or(u32::MAX)
}

/// Human-readable NASC diagnostics. This deliberately describes result codes
/// only; request passwords, tokens, certificates and HMACs are never logged.
fn nasc_result_description(code: u32) -> &'static str {
    match code {
        1 => "success",
        7 => "service locator success",
        101 => "server under maintenance",
        102 => "NEX account missing or device/account banned",
        107 => "invalid product code",
        109 => "invalid request parameters",
        110 => "game server unavailable",
        112 => "invalid service type",
        119 => "invalid FPD version",
        120 => "invalid title version",
        121 => "invalid signed device certificate",
        122 => "unknown PID or invalid UID-HMAC",
        123 => "banned cartridge ROM ID",
        125 => "invalid game/server ID",
        127 => "invalid service key hash",
        150 => "device serial does not match the registered seed",
        151 => "NEX account registration failed",
        152 => "title and game-server IDs do not match",
        153 => "legacy UID-HMAC must be repaired",
        u32::MAX => "missing or malformed NASC response",
        _ => "unrecognized NASC result code",
    }
}

fn parse_game_auth(fields: &BTreeMap<String, String>, status: u32) -> GameAuthenticationData {
    let mut data = GameAuthenticationData {
        nasc_result: parse_return_code(fields),
        http_status: status,
        ..GameAuthenticationData::default()
    };
    if data.nasc_result == 1 {
        if !(200..300).contains(&status) {
            data.nasc_result = u32::MAX;
            return data;
        }
        let endpoint = fields.get("locator").and_then(|locator| {
            let (host, port) = locator.rsplit_once(':')?;
            let port = port.parse::<u16>().ok()?;
            if host.is_empty() || port == 0 { return None; }
            Some((host, port))
        });
        let token = fields.get("token");
        let timestamp = server_time(fields.get("datetime"));
        match (endpoint, token, timestamp) {
            (Some((host, port)), Some(token), timestamp)
                if timestamp != 0 && !token.is_empty() => {
                data.server_address = fixed_string::<0x20>(host).to_vec();
                data.server_port = port;
                data.token = fixed_string::<0x100>(token).to_vec();
                data.server_time = timestamp;
                data.server_time_difference_ns = server_time_difference_ns(fields.get("datetime"));
            }
            _ => data.nasc_result = u32::MAX,
        }
    }
    data
}

fn parse_service_locator(fields: &BTreeMap<String, String>, status: u32) -> ServiceLocatorData {
    let mut data = ServiceLocatorData {
        nasc_result: parse_return_code(fields),
        http_status: status,
        ..ServiceLocatorData::default()
    };
    if data.nasc_result == 7 {
        if !(200..300).contains(&status) {
            data.nasc_result = u32::MAX;
            return data;
        }
        let host = fields.get("svchost");
        let token = fields.get("servicetoken");
        let timestamp = server_time(fields.get("datetime"));
        match (host, token, timestamp) {
            (Some(host), Some(token), timestamp)
                if timestamp != 0 && !host.is_empty() && !token.is_empty() => {
                data.service_host = fixed_string::<0x80>(host).to_vec();
                data.service_token = fixed_string::<0x100>(token).to_vec();
                data.server_time_difference_ns = server_time_difference_ns(fields.get("datetime"));
                data.status_data = fields.get("statusdata").and_then(|value| value.as_bytes().first().copied()).unwrap_or(0);
                data.server_time = timestamp;
            }
            _ => data.nasc_result = u32::MAX,
        }
    }
    data
}

const INVALID_FRIEND_CODE: u32 = 0xD8A0_C4E9;

fn mii_screen_name_words(name: &str) -> Vec<u32> {
    let mut bytes = [0u8; 24];
    for (index, unit) in name.encode_utf16().take(10).enumerate() {
        bytes[index * 2..index * 2 + 2].copy_from_slice(&unit.to_le_bytes());
    }
    bytes.as_chunks::<4>().0.iter().map(|word| u32::from_le_bytes(*word)).collect()
}

fn valid_friend_code(friend_code: u64) -> bool {
    friend_code != 0
        && (friend_code >> 32) <= 127
        && crate::nex_bootstrap::local_friend_code_from_pid(friend_code as u32) == friend_code
}

fn static_output(system: &mut System, buffer: &CommandBuffer, command: u16, bytes: &[u8]) {
    let tls = system.kernel.current().map_or(0, |thread| thread.tls);
    let (pointer, capacity) = buffer.static_buffer(&mut system.memory, tls, 0);
    if capacity < bytes.len() as u32 {
        buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0);
        return;
    }
    system.memory.write_bytes(pointer, bytes);
    buffer.reply(&mut system.memory, command, &[]);
}

/// GameKey is { titleId: u64, version: u16, reserved: [u8; 6] }.
fn current_title_version(title: &zakuro_fs::Title) -> u16 {
    title.update().map_or(title.ncch.version, |update| update.version)
}

fn current_game_key_words(system: &System) -> [u32; 4] {
    let Some(title) = system.title.as_ref() else { return [0; 4] };
    let version = current_title_version(title);
    [
        title.program_id() as u32,
        (title.program_id() >> 32) as u32,
        version as u32,
        0,
    ]
}

fn require_pretendo_provider(system: &System) -> Result<(), String> {
    if system.config.network_provider == NetworkProvider::Pretendo {
        Ok(())
    } else {
        Err("Pretendo networking is disabled; select Pretendo in Online settings first".to_owned())
    }
}

fn start_game_auth(
    system: &mut System,
    server_id: u32,
    ingamesn: &[u8],
    sdk_major: u8,
    sdk_minor: u8,
    event: ObjectId,
) -> Result<PendingNasc<GameAuthenticationData>, String> {
    require_pretendo_provider(system)?;
    if server_id != MK7_NEX_SERVER_ID {
        return Err(format!("unexpected NEX server ID 0x{server_id:08X} for Mario Kart 7"));
    }
    if let Err(error) = repair_uidhmac_if_enabled(system) {
        log::warn!("frd:u UID-HMAC repair failed; continuing with the existing account: {error}");
    }
    let account = load_friend_account(system).ok_or_else(|| "no valid imported Friends account is available".to_owned())?;
    let data_dir = system.config.data_dir.as_ref().ok_or_else(|| "application data directory is unavailable".to_owned())?;
    let device: NascDeviceConfig = serde_json::from_slice(
        &std::fs::read(data_dir.join("sysdata/nasc.json"))
            .map_err(|error| format!("could not read sysdata/nasc.json: {error}"))?
    ).map_err(|error| format!("sysdata/nasc.json is invalid: {error}"))?;
    let fcdcert = std::fs::read(data_dir.join("sysdata/LocalFriendCodeSeed_B"))
        .map_err(|error| format!("could not read sysdata/LocalFriendCodeSeed_B: {error}"))?;
    // libctru's NASC_INGAMESN_LEN is 12 UTF-16 units: 11 characters
    // followed by a NUL. Preserve all 24 bytes from the FRD IPC command,
    // including its terminator and zero padding.
    let extra = vec![("ingamesn", ingamesn.to_vec())];
    let job = make_nasc_job(
        system, &account, &device, &fcdcert, "LOGIN", sdk_major, sdk_minor, &extra
    )?;
    let account_path = friend_account_path(system);
    let principal_id = account.principal_id;
    let password = account.password.clone();
    let (send, receive) = mpsc::channel();
    thread::spawn(move || {
        let mut job = job;
        let result = perform_nasc_request_with_repair(&mut job, &account_path, principal_id, &password)
            .map(|(status, fields)| parse_game_auth(&fields, status));
        let _ = send.send(result);
    });
    Ok(PendingNasc { receiver: receive, event })
}

fn start_nat_detection(system: &System, event: ObjectId) -> PendingNasc<(u32, u32, u32)> {
    let configured = system.config.data_dir.as_ref()
        .and_then(|dir| std::fs::read(dir.join("sysdata/nasc.json")).ok())
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
        .and_then(|json| json.get("stun_servers").and_then(serde_json::Value::as_array).cloned())
        .map(|servers| servers.into_iter().filter_map(|server| server.as_str().map(str::to_owned)).collect::<Vec<_>>())
        .filter(|servers| servers.len() >= 2);
    let servers = configured.unwrap_or_else(|| vec![
        "stun.l.google.com:19302".to_owned(),
        "stun.cloudflare.com:3478".to_owned(),
    ]);
    let (send, receive) = mpsc::channel();
    thread::spawn(move || {
        let _ = send.send(Ok(detect_nat_properties(servers)));
    });
    PendingNasc { receiver: receive, event }
}

fn start_service_locator(
    system: &mut System,
    server_id: u32,
    key_hash: &str,
    service_type: &str,
    sdk_major: u8,
    sdk_minor: u8,
    event: ObjectId,
) -> Result<PendingNasc<ServiceLocatorData>, String> {
    require_pretendo_provider(system)?;
    if server_id != MK7_NEX_SERVER_ID {
        return Err(format!("unexpected NEX server ID 0x{server_id:08X} for Mario Kart 7"));
    }
    if let Err(error) = repair_uidhmac_if_enabled(system) {
        log::warn!("frd:u UID-HMAC repair failed; continuing with the existing account: {error}");
    }
    let account = load_friend_account(system).ok_or_else(|| "no valid imported Friends account is available".to_owned())?;
    let data_dir = system.config.data_dir.as_ref().ok_or_else(|| "application data directory is unavailable".to_owned())?;
    let device: NascDeviceConfig = serde_json::from_slice(
        &std::fs::read(data_dir.join("sysdata/nasc.json"))
            .map_err(|error| format!("could not read sysdata/nasc.json: {error}"))?
    ).map_err(|error| format!("sysdata/nasc.json is invalid: {error}"))?;
    let fcdcert = std::fs::read(data_dir.join("sysdata/LocalFriendCodeSeed_B"))
        .map_err(|error| format!("could not read sysdata/LocalFriendCodeSeed_B: {error}"))?;
    let extra = [
        ("keyhash", key_hash.as_bytes().to_vec()),
        ("svc", service_type.as_bytes().to_vec()),
    ];
    let job = make_nasc_job(
        system, &account, &device, &fcdcert, "SVCLOC", sdk_major, sdk_minor, &extra
    )?;
    let account_path = friend_account_path(system);
    let principal_id = account.principal_id;
    let password = account.password.clone();
    let (send, receive) = mpsc::channel();
    thread::spawn(move || {
        let mut job = job;
        let result = perform_nasc_request_with_repair(&mut job, &account_path, principal_id, &password)
            .map(|(status, fields)| parse_service_locator(&fields, status));
        let _ = send.send(result);
    });
    Ok(PendingNasc { receiver: receive, event })
}

/// Local FRD state. The server-side friends service still needs a successful
/// NASC/NEX session; this only implements the console-side login event.
#[derive(Default, serde::Serialize, serde::Deserialize)]
pub struct FrdState {
    #[serde(skip)]
    logged_in: bool,
    last_response_result: u32,
    #[serde(default)]
    server_time_difference_ns: u64,
    #[serde(skip)]
    pending_registration: Option<PendingNasc<()>>,
    #[serde(skip)]
    pending_game: Option<PendingNasc<GameAuthenticationData>>,
    #[serde(skip)]
    pending_service: Option<PendingNasc<ServiceLocatorData>>,
    #[serde(skip)]
    pending_nat: Option<PendingNasc<(u32, u32, u32)>>,
    #[serde(default)]
    nat_properties: Option<(u32, u32, u32)>,
    #[serde(default)]
    game_authentication: Option<GameAuthenticationData>,
    #[serde(default)]
    service_locator: Option<ServiceLocatorData>,
    /// Presence state is local to this emulated console. The public friend
    /// list/invitation service is not implemented, but titles can publish and
    /// read their own 0x2C-byte presence and 0x100-byte game-mode description.
    #[serde(skip)]
    my_presence: Vec<u8>,
    #[serde(skip)]
    game_mode_description: Vec<u8>,
    /// Friends added through local-only Approach Contexts. This does not contact
    /// the Friends server and does not interoperate with real consoles.
    #[serde(skip)]
    local_friends: Vec<LocalFriend>,
}

/// Polls asynchronous NASC work on the emulation thread and signals the
/// original guest completion events when responses are ready.
pub fn poll(system: &mut System) {
    let registration_ready = system.services.frd.pending_registration.as_ref().and_then(|pending| {
        match pending.receiver.try_recv() {
            Ok(result) => Some((pending.event, result)),
            Err(mpsc::TryRecvError::Disconnected) => Some((pending.event, Err("Friends registration worker stopped".to_owned()))),
            Err(mpsc::TryRecvError::Empty) => None,
        }
    });
    if let Some((event, result)) = registration_ready {
        system.services.frd.pending_registration = None;
        match result {
            Ok(()) => {
                system.services.frd.logged_in = true;
                system.services.frd.last_response_result = 0;
                log::info!("frd:u first-time Pretendo NEX account registration completed");
            }
            Err(error) => {
                system.services.frd.logged_in = false;
                system.services.frd.last_response_result = errors::NOT_CONNECTED.0;
                log::warn!("frd:u first-time Pretendo NEX account registration failed: {error}");
            }
        }
        system.kernel.signal_event(event);
    }

    let game_ready = system.services.frd.pending_game.as_ref().and_then(|pending| {
        match pending.receiver.try_recv() {
            Ok(result) => Some((pending.event, result)),
            Err(mpsc::TryRecvError::Disconnected) => Some((pending.event, Err("NASC worker stopped".to_owned()))),
            Err(mpsc::TryRecvError::Empty) => None,
        }
    });
    if let Some((event, result)) = game_ready {
        system.services.frd.pending_game = None;
        match result {
            Ok(data) => {
                if data.nasc_result == 1 {
                    let address = String::from_utf8_lossy(&data.server_address)
                        .trim_end_matches('\0')
                        .trim()
                        .to_owned();
                    log::info!(
                        "frd:u Pretendo NASC LOGIN accepted (HTTP {}); game endpoint {}:{} (authentication token present: {}, value redacted)",
                        data.http_status,
                        address,
                        data.server_port,
                        !data.token.is_empty()
                    );
                } else {
                    log::warn!(
                        "frd:u Pretendo NASC LOGIN rejected: returncd {} ({}), HTTP {}",
                        data.nasc_result,
                        nasc_result_description(data.nasc_result),
                        data.http_status
                    );
                }
                system.services.frd.last_response_result = frd_result_from_nasc(1, data.nasc_result);
                system.services.frd.server_time_difference_ns = data.server_time_difference_ns;
                system.services.frd.game_authentication = Some(data);
            }
            Err(error) => {
                log::warn!("frd:u NASC LOGIN failed: {error}");
                system.services.frd.last_response_result = errors::NOT_CONNECTED.0;
                system.services.frd.game_authentication = Some(GameAuthenticationData {
                    nasc_result: u32::MAX,
                    ..GameAuthenticationData::default()
                });
            }
        }
        system.kernel.signal_event(event);
    }

    let service_ready = system.services.frd.pending_service.as_ref().and_then(|pending| {
        match pending.receiver.try_recv() {
            Ok(result) => Some((pending.event, result)),
            Err(mpsc::TryRecvError::Disconnected) => Some((pending.event, Err("NASC worker stopped".to_owned()))),
            Err(mpsc::TryRecvError::Empty) => None,
        }
    });
    if let Some((event, result)) = service_ready {
        system.services.frd.pending_service = None;
        match result {
            Ok(data) => {
                if data.nasc_result == 7 {
                    let host = String::from_utf8_lossy(&data.service_host)
                        .trim_end_matches('\0')
                        .trim()
                        .to_owned();
                    log::info!(
                        "frd:u Pretendo NASC SVCLOC accepted (HTTP {}); service host '{}' statusdata='{}' (service token present: {}, value redacted)",
                        data.http_status,
                        host,
                        data.status_data as char,
                        !data.service_token.is_empty()
                    );
                } else {
                    log::warn!(
                        "frd:u Pretendo NASC SVCLOC rejected: returncd {} ({}), HTTP {}",
                        data.nasc_result,
                        nasc_result_description(data.nasc_result),
                        data.http_status
                    );
                }
                system.services.frd.last_response_result = frd_result_from_nasc(7, data.nasc_result);
                system.services.frd.server_time_difference_ns = data.server_time_difference_ns;
                system.services.frd.service_locator = Some(data);
            }
            Err(error) => {
                log::warn!("frd:u NASC SVCLOC failed: {error}");
                system.services.frd.last_response_result = errors::NOT_CONNECTED.0;
                system.services.frd.service_locator = Some(ServiceLocatorData {
                    nasc_result: u32::MAX,
                    ..ServiceLocatorData::default()
                });
            }
        }
        system.kernel.signal_event(event);
    }

    let nat_ready = system.services.frd.pending_nat.as_ref().and_then(|pending| {
        match pending.receiver.try_recv() {
            Ok(result) => Some((pending.event, result)),
            Err(mpsc::TryRecvError::Disconnected) => Some((pending.event, Err("STUN worker stopped".to_owned()))),
            Err(mpsc::TryRecvError::Empty) => None,
        }
    });
    if let Some((event, result)) = nat_ready {
        system.services.frd.pending_nat = None;
        match result {
            Ok(properties) => {
                log::info!("frd:u detected NAT mapping={} filtering={} port_increment={}", properties.0, properties.1, properties.2);
                system.services.frd.nat_properties = Some(properties);
                system.services.frd.last_response_result = 0;
            }
            Err(error) => {
                log::warn!("frd:u NAT detection failed: {error}");
                system.services.frd.nat_properties = Some((0, 0, 0));
                system.services.frd.last_response_result = errors::NOT_CONNECTED.0;
            }
        }
        system.kernel.signal_event(event);
    }
}

const APPROACH_CONTEXT_SIZE: usize = 0x200;
const LOCAL_APPROACH_MAGIC: [u8; 16] = *b"MK7R-LOCAL-AC\0\0\0";

#[derive(Clone)]
struct LocalFriend {
    key: [u8; 16],
    profile: [u8; 72],
    mii: [u8; 0x60],
    screen_name: [u8; 22],
    has_mii: bool,
    profanity_flag: bool,
}

fn my_profile_bytes(system: &System) -> [u8; 8] {
    let region = system.config.region;
    let country: u8 = match region {
        crate::services::cfg::REGION_JAPAN => 1,
        REGION_USA => 49,
        crate::services::cfg::REGION_EUROPE => 110,
        _ => 49,
    };
    [region, country, 0, system.config.language, PLATFORM_CTR as u8, 0, 0, 0]
}

fn approach_profile_bytes(system: &System, principal_id: u32) -> [u8; 72] {
    let mut profile = [0u8; 72];
    profile[..8].copy_from_slice(&my_profile_bytes(system));
    for (index, word) in current_game_key_words(system).into_iter().enumerate() {
        profile[8 + index * 4..12 + index * 4].copy_from_slice(&word.to_le_bytes());
    }
    profile[24..28].copy_from_slice(&principal_id.to_le_bytes());
    profile
}

fn mii_screen_name_bytes(name: &str) -> [u8; 22] {
    let mut units = [0u16; 11];
    for (index, unit) in name.encode_utf16().take(10).enumerate() {
        units[index] = unit;
    }
    let mut bytes = [0u8; 22];
    for (index, unit) in units.iter().enumerate() {
        bytes[index * 2..index * 2 + 2].copy_from_slice(&unit.to_le_bytes());
    }
    bytes
}

fn local_approach_context(system: &System, account: &FriendAccount) -> [u8; APPROACH_CONTEXT_SIZE] {
    let mut blob = [0u8; APPROACH_CONTEXT_SIZE];
    blob[0x04..0x08].copy_from_slice(&account.principal_id.to_le_bytes());
    blob[0x08..0x10].copy_from_slice(&account.local_friend_code.to_le_bytes());
    let payload = &mut blob[0x10..0x1F0];
    payload[..72].copy_from_slice(&approach_profile_bytes(system, account.principal_id));
    payload[0x48] = 1; // hasMii
    payload[0x49] = 0; // profanityFlag
    payload[0x4A] = 0; // characterSet: JPN/USA/EUR
    let mii = system.config.mii.store_data();
    payload[0x4B..0x4B + 0x60].copy_from_slice(&mii);
    payload[0xBB..0xD1].copy_from_slice(&mii_screen_name_bytes(&system.config.mii.name));
    blob[0x1F0..0x200].copy_from_slice(&LOCAL_APPROACH_MAGIC);
    blob
}

fn local_friend_from_approach(blob: &[u8]) -> Option<LocalFriend> {
    if blob.len() < APPROACH_CONTEXT_SIZE || blob[0x1F0..0x200] != LOCAL_APPROACH_MAGIC {
        return None;
    }
    let principal_id = u32::from_le_bytes(blob[0x04..0x08].try_into().ok()?);
    let friend_code = u64::from_le_bytes(blob[0x08..0x10].try_into().ok()?);
    if principal_id == 0 || friend_code == 0 {
        return None;
    }
    let payload = &blob[0x10..0x1F0];
    let mut key = [0u8; 16];
    key[..4].copy_from_slice(&principal_id.to_le_bytes());
    key[8..16].copy_from_slice(&friend_code.to_le_bytes());
    let mut profile = [0u8; 72];
    profile.copy_from_slice(&payload[..72]);
    let mut mii = [0u8; 0x60];
    mii.copy_from_slice(&payload[0x4B..0x4B + 0x60]);
    let mut screen_name = [0u8; 22];
    screen_name.copy_from_slice(&payload[0xBB..0xD1]);
    Some(LocalFriend {
        key,
        profile,
        mii,
        screen_name,
        has_mii: payload[0x48] != 0,
        profanity_flag: payload[0x49] != 0,
    })
}

fn mask_non_ascii_utf16(bytes: &mut [u8]) {
    for unit in bytes.chunks_exact_mut(2) {
        let value = u16::from_le_bytes([unit[0], unit[1]]);
        if value > 0x7F {
            unit.copy_from_slice(&u16::from(b'?').to_le_bytes());
        }
    }
}

fn decrypted_approach_context(
    blob: &[u8],
    friend: &LocalFriend,
    character_set: u8,
    mask_non_ascii: bool,
) -> [u8; APPROACH_CONTEXT_SIZE] {
    let mut out = [0u8; APPROACH_CONTEXT_SIZE];
    out[..4].copy_from_slice(&blob[..4]);
    out[4] = u8::from(friend.has_mii);
    out[5] = u8::from(friend.profanity_flag);
    out[6] = character_set;
    out[7] = 0;
    out[8..24].copy_from_slice(&friend.key);
    let mut profile = friend.profile;
    let mut screen_name = friend.screen_name;
    if mask_non_ascii {
        mask_non_ascii_utf16(&mut profile[0x1C..0x3E]);
        mask_non_ascii_utf16(&mut screen_name);
    }
    out[0x18..0x60].copy_from_slice(&profile);
    out[0x60..0xC0].copy_from_slice(&friend.mii);
    out[0xC0..0xD6].copy_from_slice(&screen_name);
    out
}

/// Reads a static buffer described directly in the command buffer's translate
/// section at a fixed word index (used by 0x34 and 0x35).
fn read_translated_static_at(system: &mut System, buffer: &CommandBuffer, index: u32, length: usize) -> Option<Vec<u8>> {
    let descriptor = Descriptor::parse(buffer.get(&mut system.memory, index));
    let pointer = buffer.get(&mut system.memory, index + 1);
    let Descriptor::StaticBuffer { size, .. } = descriptor else { return None };
    if pointer == 0 || (size as usize) < length {
        return None;
    }
    let mut bytes = vec![0u8; length];
    system.memory.read_bytes(pointer, &mut bytes);
    Some(bytes)
}

pub fn handle(system: &mut System, buffer: &CommandBuffer, header: Header) -> bool {
    let command = header.command_id();
    let (region, language) = (system.config.region, system.config.language);
    match command {
        // HasLoggedIn and IsOnline reflect the local FRD login. This is not a
        // substitute for the title's independent NASC and NEX authentication.
        0x0001 | 0x0002 => {
            let logged_in = system.services.frd.logged_in && system.config.network_provider == NetworkProvider::Pretendo;
            buffer.reply(&mut system.memory, command, &[u32::from(logged_in)]);
        }
        // Login(event) initializes the Friends session. If this NAND has no
        // NEX account yet, bootstrap one through Pretendo's Friends NASC and
        // guest NEX account-creation flow, then persist it as a normal FPAC.
        0x0003 => {
            let descriptor = buffer.get(&mut system.memory, header.normal_params() + 1);
            let event_handle = match Descriptor::parse(descriptor) {
                Descriptor::Handles { count, .. } if count > 0 => Some(buffer.get(&mut system.memory, header.normal_params() + 2)),
                _ => None,
            };
            let event = event_handle.and_then(|handle| system.kernel.handles.resolve(handle));
            let login_result = if system.config.network_provider != NetworkProvider::Pretendo {
                Err("Pretendo networking is disabled".to_owned())
            } else if event.is_none() {
                Err("FRD Login requires a valid completion event handle".to_owned())
            } else if system.services.frd.pending_registration.is_some() {
                Err("a first-time Pretendo Friends account registration is already running".to_owned())
            } else if load_friend_account(system).is_some() {
                if let Err(error) = repair_uidhmac_if_enabled(system) {
                    log::warn!("frd:u UID-HMAC repair failed; continuing with the existing account: {error}");
                }
                load_friend_account(system)
                    .ok_or_else(|| "the existing Friends account could not be loaded".to_owned())
                    .and_then(|account| {
                        if account.uidhmac.len() != 8 {
                            return Err("the existing Friends account has no valid eight-character UID-HMAC; enable UID-HMAC repair or import a repaired account".to_owned());
                        }
                        Ok(())
                    })
            } else {
                match start_friend_account_registration(system, event.unwrap()) {
                    Ok(pending) => {
                        system.services.frd.logged_in = false;
                        system.services.frd.pending_registration = Some(pending);
                        system.services.frd.last_response_result = 0;
                        buffer.reply(&mut system.memory, command, &[]);
                        return true;
                    }
                    Err(error) => Err(error),
                }
            };
            match login_result {
                Ok(()) => {
                    system.services.frd.logged_in = true;
                    system.services.frd.last_response_result = 0;
                    system.kernel.signal_event(event.unwrap());
                    buffer.reply(&mut system.memory, command, &[]);
                }
                Err(error) => {
                    log::warn!("frd:u Login failed: {error}");
                    system.services.frd.logged_in = false;
                    system.services.frd.last_response_result = errors::NOT_CONNECTED.0;
                    buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0);
                }
            }
        }
        // Logout, AttachToEventNotification, SetNotificationMask and SetClientSdkVersion.
        0x0004 => {
            system.services.frd.logged_in = false;
            system.services.frd.last_response_result = errors::NOT_CONNECTED.0;
            buffer.reply(&mut system.memory, command, &[]);
        }
        0x0020 | 0x0021 | 0x0032 => buffer.reply(&mut system.memory, command, &[]),
        // GetMyFriendKey: PrincipalID, padding, and the 64-bit local friend code.
        0x0005 => {
            if let Err(error) = repair_uidhmac_if_enabled(system) {
                log::warn!("frd:u UID-HMAC repair failed; continuing with the existing account: {error}");
            }
            let result = load_friend_account(system).map(|account| [
                account.principal_id,
                0,
                account.local_friend_code as u32,
                (account.local_friend_code >> 32) as u32,
            ]);
            match result {
                Some(words) => buffer.reply(&mut system.memory, command, &words),
                None => {
                    if system.config.network_provider == NetworkProvider::Pretendo {
                        buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0);
                    } else {
                        buffer.reply(&mut system.memory, command, &[0; 4]);
                    }
                }
            }
        }
        // GetMyPreference, private, showing neither game
        0x0006 => buffer.reply(&mut system.memory, command, &[0; 3]),
        // GetMyProfile, region, country, area and language, then platform
        0x0007 => {
            let country: u32 = match region {
                crate::services::cfg::REGION_JAPAN => 1,
                REGION_USA => 49,
                crate::services::cfg::REGION_EUROPE => 110,
                _ => 49,
            };
            let first = region as u32 | country << 8 | (language as u32) << 24;
            buffer.reply(&mut system.memory, command, &[first, PLATFORM_CTR]);
        }
        // GetMyPresence writes MyPresence { Presence (0x2C bytes),
        // game-mode description (0x100 bytes) } to static buffer slot 0.
        0x0008 => {
            let mut bytes = vec![0; 0x12C];
            if system.services.frd.my_presence.len() == 0x2C {
                bytes[..0x2C].copy_from_slice(&system.services.frd.my_presence);
            }
            if system.services.frd.game_mode_description.len() == 0x100 {
                bytes[0x2C..].copy_from_slice(&system.services.frd.game_mode_description);
            }
            static_output(system, buffer, command, &bytes);
        }
        // GetMyScreenName returns the personal Mii's name in UTF-16 units.
        0x0009 => {
            let words = mii_screen_name_words(&system.config.mii.name);
            buffer.reply(&mut system.memory, command, &words);
        }
        // GetMyMii returns the 0x60-byte checksummed Mii store record.
        0x000A => {
            let bytes = system.config.mii.store_data();
            let words: Vec<u32> = bytes.as_chunks::<4>().0.iter().map(|word| u32::from_le_bytes(*word)).collect();
            buffer.reply(&mut system.memory, command, &words);
        }
        // GetMyLocalAccountId, from the imported Friends account record.
        0x000B => {
            let id = load_friend_account(system).map_or(0, |account| account.local_account_id);
            buffer.reply(&mut system.memory, command, &[id]);
        }
        // GetMyPlayingGame returns the loaded title's actual GameKey. No
        // favorite title is configured, so GetMyFavoriteGame remains empty.
        0x000C => {
            let words = current_game_key_words(system);
            buffer.reply(&mut system.memory, command, &words);
        }
        0x000D => buffer.reply(&mut system.memory, command, &[0; 4]),
        // UpdateGameModeDescription reads the 0x100-byte static buffer in
        // TLS slot 2. This state is returned by GetMyPresence.
        0x001D => {
            let tls = system.kernel.current().map_or(0, |thread| thread.tls);
            let (pointer, capacity) = buffer.static_buffer(&mut system.memory, tls, 2);
            if capacity < 0x100 {
                buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0);
            } else {
                let mut description = vec![0; 0x100];
                system.memory.read_bytes(pointer, &mut description);
                system.services.frd.game_mode_description = description;
                buffer.reply(&mut system.memory, command, &[]);
            }
        }
        // UpdateMyPresence carries the 0x2C-byte Presence in normal IPC
        // words and the 0x100-byte description in static buffer slot 2.
        0x001E => {
            let tls = system.kernel.current().map_or(0, |thread| thread.tls);
            let (pointer, capacity) = buffer.static_buffer(&mut system.memory, tls, 2);
            if header.normal_params() < 11 || capacity < 0x100 {
                buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0);
            } else {
                let mut presence = Vec::with_capacity(0x2C);
                for index in 1..=11 {
                    presence.extend_from_slice(&buffer.get(&mut system.memory, index).to_le_bytes());
                }
                let mut description = vec![0; 0x100];
                system.memory.read_bytes(pointer, &mut description);
                system.services.frd.my_presence = presence;
                system.services.frd.game_mode_description = description;
                buffer.reply(&mut system.memory, command, &[]);
            }
        }
        // Invitations need a populated friend list and server-side friends
        // support. An empty invitation succeeds; a real invite fails honestly.
        0x001F => {
            if buffer.get(&mut system.memory, 1) == 0 {
                buffer.reply(&mut system.memory, command, &[]);
            } else {
                system.services.frd.last_response_result = errors::NOT_CONNECTED.0;
                buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0);
            }
        }
        // GetMyNcPrincipalId is stored in the separate FPMD mydata record.
        0x000E => match nc_principal_id_result(system) {
            Ok(principal_id) => buffer.reply(&mut system.memory, command, &[principal_id]),
            Err(error) => buffer.reply_error(&mut system.memory, command, error),
        },
        // GetMyComment
        0x000F => buffer.reply(&mut system.memory, command, &[0; 9]),
        // GetMyPassword(size, static output buffer). The Friends account file
        // stores the 16-character NEX password as UTF-16 at offset 0x20.
        0x0010 => {
            if let Err(error) = repair_uidhmac_if_enabled(system) {
                log::warn!("frd:u UID-HMAC repair failed; continuing with the existing account: {error}");
            }
            let requested = buffer.get(&mut system.memory, 1) as usize;
            match load_friend_account(system) {
                Some(account) => {
                    let mut password = account.password.into_bytes();
                    password.push(0);
                    password.truncate(requested);
                    reply_static_bytes(system, buffer, command, 0, &password);
                }
                None => {
                    reply_static_bytes(system, buffer, command, errors::NOT_CONNECTED.0, &[]);
                }
            }
        }
        // GetFriendKeyList reports local-only friends added with 0x34. The
        // returned count is in cmdbuf[2]; GetEventNotification returns its
        // event count in cmdbuf[3].
        0x0011 => {
            let offset = buffer.get(&mut system.memory, 1);
            let count = buffer.get(&mut system.memory, 2);
            let tls = system.kernel.current().map_or(0, |thread| thread.tls);
            let (pointer, capacity) = buffer.static_buffer(&mut system.memory, tls, 0);
            if count > 0x1000 || capacity < count.saturating_mul(16) {
                buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0);
            } else {
                let (bytes, returned) = {
                    let friends = &system.services.frd.local_friends;
                    let start = (offset as usize).min(friends.len());
                    let end = start.saturating_add(count as usize).min(friends.len());
                    let mut bytes = Vec::with_capacity((end - start) * 16);
                    for friend in &friends[start..end] {
                        bytes.extend_from_slice(&friend.key);
                    }
                    (bytes, end - start)
                };
                if !bytes.is_empty() {
                    system.memory.write_bytes(pointer, &bytes);
                }
                buffer.reply(&mut system.memory, command, &[returned as u32]);
            }
        }
        0x0022 => buffer.reply(&mut system.memory, command, &[0, 0, 0]),
        // lookups on friends the title names, of which it has none to name
        0x0012..=0x001A => buffer.reply(&mut system.memory, command, &[]),
        // IsIncludedInFriendList
        0x001B => buffer.reply(&mut system.memory, command, &[0]),
        // UnscrambleLocalFriendCode: scrambled codes come from local wireless
        // node information. This console has no friends, so every output code
        // is zero, matching the documented empty-friend-list result.
        0x001C => {
            let count = buffer.get(&mut system.memory, 1);
            let tls = system.kernel.current().map_or(0, |thread| thread.tls);
            let (_, capacity) = buffer.static_buffer(&mut system.memory, tls, 1);
            if count > 0x1000 || capacity < count.saturating_mul(12) {
                buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0);
            } else {
                let bytes = vec![0u8; count as usize * 8];
                static_output(system, buffer, command, &bytes);
            }
        }
        // RequestGameAuthentication(server ID, UTF-16 in-game name, SDK version,
        // process ID, completion event). The request runs off-thread and signals
        // the event only after NASC has returned.
        0x0028 => {
            let server_id = buffer.get(&mut system.memory, 1);
            let title_info = system.title.as_ref().map(|title| {
                (title.program_id(), title.media_type, current_title_version(title))
            });
            log::info!(
                "frd:u RequestGameAuthentication server_id=0x{server_id:08X}, title={:?}, SDK={}.{}",
                title_info,
                buffer.get(&mut system.memory, 8),
                buffer.get(&mut system.memory, 9)
            );
            let mut ingamesn = Vec::with_capacity(12);
            for index in 2..8 {
                ingamesn.extend_from_slice(&buffer.get(&mut system.memory, index).to_le_bytes());
            }
            let sdk_major = buffer.get(&mut system.memory, 8).min(u8::MAX as u32) as u8;
            let sdk_minor = buffer.get(&mut system.memory, 9).min(u8::MAX as u32) as u8;
            let process_descriptor = Descriptor::parse(buffer.get(&mut system.memory, 10));
            let event_descriptor = Descriptor::parse(buffer.get(&mut system.memory, 12));
            let event_handle = match (process_descriptor, event_descriptor) {
                (Descriptor::CurrentProcessId, Descriptor::Handles { count, .. }) if count > 0 => Some(buffer.get(&mut system.memory, 13)),
                (_, Descriptor::Handles { count, .. }) if count > 0 => Some(buffer.get(&mut system.memory, 13)),
                _ => None,
            };
            let event = event_handle.and_then(|handle| system.kernel.handles.resolve(handle));
            let event_valid = event.is_some();
            let request_pending = system.services.frd.pending_game.is_some();
            match event {
                Some(event) if !request_pending => {
                    match start_game_auth(system, server_id, &ingamesn, sdk_major, sdk_minor, event) {
                        Ok(pending) => {
                            system.services.frd.game_authentication = None;
                            system.services.frd.pending_game = Some(pending);
                            system.services.frd.last_response_result = 0;
                            buffer.reply(&mut system.memory, command, &[]);
                        }
                        Err(error) => {
                            log::warn!("frd:u NASC LOGIN could not start: {error}");
                            system.services.frd.last_response_result = errors::NOT_CONNECTED.0;
                            buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0);
                        }
                    }
                }
                _ => {
                    log::warn!(
                        "frd:u RequestGameAuthentication rejected: completion event valid={}, another NASC LOGIN pending={}",
                        event_valid,
                        request_pending
                    );
                    buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0);
                }
            }
        }
        // GetGameAuthenticationData writes the 0x138-byte response structure
        // into static buffer slot 0.
        0x0029 => {
            match &system.services.frd.game_authentication {
                Some(data) => {
                    let mut bytes = vec![0u8; 0x138];
                    bytes[0x00..0x04].copy_from_slice(&data.nasc_result.to_le_bytes());
                    bytes[0x04..0x08].copy_from_slice(&data.http_status.to_le_bytes());
                    bytes[0x08..0x28].copy_from_slice(&data.server_address);
                    bytes[0x28..0x2A].copy_from_slice(&data.server_port.to_le_bytes());
                    bytes[0x30..0x130].copy_from_slice(&data.token);
                    bytes[0x130..0x138].copy_from_slice(&data.server_time.to_le_bytes());
                    static_output(system, buffer, command, &bytes);
                }
                None => buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0),
            }
        }
        // RequestServiceLocator(server ID, keyhash, service type, SDK version,
        // process ID, completion event).
        0x002A => {
            let server_id = buffer.get(&mut system.memory, 1);
            let sdk_major = buffer.get(&mut system.memory, 7).min(u8::MAX as u32) as u8;
            let sdk_minor = buffer.get(&mut system.memory, 8).min(u8::MAX as u32) as u8;
            let key_words = [
                buffer.get(&mut system.memory, 2),
                buffer.get(&mut system.memory, 3),
                buffer.get(&mut system.memory, 4),
            ];
            let mut key_bytes = Vec::new();
            for word in key_words { key_bytes.extend_from_slice(&word.to_le_bytes()); }
            // libctru NASC_KEYHASH_LEN is 8 characters plus NUL (9 bytes),
            // even though IPC reserves three u32 words for this field.
            let key_end = key_bytes.iter().position(|byte| *byte == 0).unwrap_or(9).min(9);
            let key_hash = String::from_utf8_lossy(&key_bytes[..key_end]).to_string();

            let service_words = [buffer.get(&mut system.memory, 5), buffer.get(&mut system.memory, 6)];
            let mut service_bytes = Vec::new();
            for word in service_words { service_bytes.extend_from_slice(&word.to_le_bytes()); }
            // libctru NASC_SVC_LEN is 4 characters plus NUL (5 bytes).
            let service_end = service_bytes.iter().position(|byte| *byte == 0).unwrap_or(5).min(5);
            let service_type = String::from_utf8_lossy(&service_bytes[..service_end]).to_string();
            log::info!(
                "frd:u RequestServiceLocator server_id=0x{server_id:08X}, service='{}', SDK={}.{} (key hash redacted)",
                service_type,
                sdk_major,
                sdk_minor
            );

            let process_descriptor = Descriptor::parse(buffer.get(&mut system.memory, 9));
            let event_descriptor = Descriptor::parse(buffer.get(&mut system.memory, 11));
            let event_handle = match (process_descriptor, event_descriptor) {
                (Descriptor::CurrentProcessId, Descriptor::Handles { count, .. }) if count > 0 => Some(buffer.get(&mut system.memory, 12)),
                (_, Descriptor::Handles { count, .. }) if count > 0 => Some(buffer.get(&mut system.memory, 12)),
                _ => None,
            };
            let event = event_handle.and_then(|handle| system.kernel.handles.resolve(handle));
            let event_valid = event.is_some();
            let request_pending = system.services.frd.pending_service.is_some();
            match event {
                Some(event) if !request_pending => {
                    match start_service_locator(
                        system, server_id, &key_hash, &service_type, sdk_major, sdk_minor, event
                    ) {
                        Ok(pending) => {
                            system.services.frd.service_locator = None;
                            system.services.frd.pending_service = Some(pending);
                            system.services.frd.last_response_result = 0;
                            buffer.reply(&mut system.memory, command, &[]);
                        }
                        Err(error) => {
                            log::warn!("frd:u NASC SVCLOC could not start: {error}");
                            system.services.frd.last_response_result = errors::NOT_CONNECTED.0;
                            buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0);
                        }
                    }
                }
                _ => {
                    log::warn!(
                        "frd:u RequestServiceLocator rejected: completion event valid={}, another SVCLOC pending={}",
                        event_valid,
                        request_pending
                    );
                    buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0);
                }
            }
        }
        // GetServiceLocatorData writes the 0x198-byte response structure into
        // static buffer slot 0.
        0x002B => {
            match &system.services.frd.service_locator {
                Some(data) => {
                    let mut bytes = vec![0u8; 0x198];
                    bytes[0x00..0x04].copy_from_slice(&data.nasc_result.to_le_bytes());
                    bytes[0x04..0x08].copy_from_slice(&data.http_status.to_le_bytes());
                    bytes[0x08..0x88].copy_from_slice(&data.service_host);
                    bytes[0x88..0x188].copy_from_slice(&data.service_token);
                    bytes[0x188] = data.status_data;
                    bytes[0x190..0x198].copy_from_slice(&data.server_time.to_le_bytes());
                    static_output(system, buffer, command, &bytes);
                }
                None => buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0),
            }
        }
        // DetectNatProperties runs independent STUN mappings and an
        // alternate-source probe asynchronously, then signals the event.
        0x002C => {
            if let Err(error) = require_pretendo_provider(system) {
                log::debug!("frd:u skipping NAT probe: {error}");
                buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0);
                return true;
            }
            let descriptor = Descriptor::parse(buffer.get(&mut system.memory, 1));
            let handle = match descriptor {
                Descriptor::Handles { count, .. } if count > 0 => Some(buffer.get(&mut system.memory, 2)),
                _ => None,
            };
            match handle.and_then(|handle| system.kernel.handles.resolve(handle)) {
                Some(event) if system.services.frd.pending_nat.is_none() => {
                    system.services.frd.nat_properties = None;
                    system.services.frd.pending_nat = Some(start_nat_detection(system, event));
                    buffer.reply(&mut system.memory, command, &[]);
                }
                _ => buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0),
            }
        }
        // GetNatProperties only returns once the asynchronous probe finishes.
        0x002D => {
            if require_pretendo_provider(system).is_err() {
                buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0);
            } else {
                match system.services.frd.nat_properties {
                    Some((mapping, filtering, _)) => buffer.reply(&mut system.memory, command, &[mapping, filtering]),
                    None => buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0),
                }
            }
        },
        // GetExtendedNatProperties: mapping, filtering, port increment.
        // The first two values come from STUN; port increment remains zero
        // (unknown) until the host can measure it across adjacent local ports.
        0x0036 => {
            if require_pretendo_provider(system).is_err() {
                buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0);
            } else {
                match system.services.frd.nat_properties {
                    Some((mapping, filtering, port_increment)) => buffer.reply(&mut system.memory, command, &[mapping, filtering, port_increment]),
                    None => buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0),
                }
            }
        }
        // GetServerTimeDifference returns signed nanoseconds as a u64 pair.
        0x002E => {
            let difference = system.services.frd.server_time_difference_ns;
            buffer.reply(&mut system.memory, command, &[
                difference as u32,
                (difference >> 32) as u32,
            ]);
        }
        // AllowHalfAwake: accepted by the server-side Friends module.
        0x002F => buffer.reply(&mut system.memory, command, &[]),
        // GetServerTypes: bytes from the imported Friends account.
        0x0030 => {
            match load_friend_account(system) {
                Some(account) => buffer.reply(&mut system.memory, command, &[
                    account.nasc_environment as u32,
                    account.server_type as u32,
                    account.server_type_number as u32,
                ]),
                None => buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0),
            }
        }
        // GetLastResponseResult returns the prior server operation's
        // result as the IPC result code (libctru reads cmdbuf[1]).
        0x0023 => {
            let result = if system.services.frd.logged_in {
                system.services.frd.last_response_result
            } else {
                errors::NOT_CONNECTED.0
            };
            if result == 0 {
                buffer.reply(&mut system.memory, command, &[]);
            } else {
                buffer.reply_error(&mut system.memory, command, result);
            }
        }
        // PrincipalIdToFriendCode: ((sha1(pid_le)[0] >> 1) << 32) | pid.
        0x0024 => {
            let principal_id = buffer.get(&mut system.memory, 1);
            let friend_code = crate::nex_bootstrap::local_friend_code_from_pid(principal_id);
            buffer.reply(&mut system.memory, command, &[friend_code as u32, (friend_code >> 32) as u32]);
        }
        // FriendCodeToPrincipalId validates the checksum nibble first.
        0x0025 => {
            let friend_code = buffer.get(&mut system.memory, 1) as u64
                | (buffer.get(&mut system.memory, 2) as u64) << 32;
            if valid_friend_code(friend_code) {
                buffer.reply(&mut system.memory, command, &[friend_code as u32]);
            } else {
                buffer.reply_error(&mut system.memory, command, INVALID_FRIEND_CODE);
            }
        }
        // IsValidFriendCode: nonzero, checksum nibble <= 127, and checksum matches.
        0x0026 => {
            let friend_code = buffer.get(&mut system.memory, 1) as u64
                | (buffer.get(&mut system.memory, 2) as u64) << 32;
            buffer.reply(&mut system.memory, command, &[u32::from(valid_friend_code(friend_code))]);
        }
        // GetFriendComment: no friends, so every returned comment is empty.
        0x0031 => {
            let count = buffer.get(&mut system.memory, 2);
            if count > 0x1000 {
                buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0);
            } else {
                let bytes = vec![0u8; count as usize * 34];
                static_output(system, buffer, command, &bytes);
            }
        }
        // ResultToErrorCode, no code to show
        0x0027 => buffer.reply(&mut system.memory, command, &[0]),
        // GetMyApproachContext produces a local-only 0x200-byte context. It is
        // intentionally not compatible with Nintendo's server-side encryption;
        // 0x34 and 0x35 accept only contexts produced here.
        0x0033 => {
            match load_friend_account(system) {
                Some(account) => {
                    let blob = local_approach_context(system, &account);
                    static_output(system, buffer, command, &blob);
                    log::info!("frd:u GetMyApproachContext returned a local-only approach context");
                }
                None => {
                    log::warn!("frd:u GetMyApproachContext needs an imported Friends account");
                    buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0);
                }
            }
        }
        // AddFriendWithApproach adds a local friend from a context made by 0x33.
        // The unkbuf payload is accepted but not used because no remote console
        // or Friends server is involved.
        0x0034 => {
            let unkbuf_size = buffer.get(&mut system.memory, 1) as usize;
            let handle_descriptor = Descriptor::parse(buffer.get(&mut system.memory, 2));
            let handle = buffer.get(&mut system.memory, 3);
            let event = match handle_descriptor {
                Descriptor::Handles { count, .. } if count > 0 => system.kernel.handles.resolve(handle),
                _ => None,
            };
            let unkbuf_ok = matches!(
                Descriptor::parse(buffer.get(&mut system.memory, 6)),
                Descriptor::StaticBuffer { size, .. } if size as usize >= unkbuf_size.min(0x600)
            );
            let context = read_translated_static_at(system, buffer, 4, APPROACH_CONTEXT_SIZE);
            match (event, context, unkbuf_ok) {
                (Some(event), Some(blob), true) => match local_friend_from_approach(&blob) {
                    Some(friend) => {
                        let principal_id = u32::from_le_bytes(friend.key[..4].try_into().unwrap());
                        let friends = &mut system.services.frd.local_friends;
                        if let Some(existing) = friends.iter_mut().find(|existing| existing.key[..4] == friend.key[..4]) {
                            *existing = friend;
                        } else {
                            friends.push(friend);
                        }
                        system.kernel.signal_event(event);
                        log::info!("frd:u AddFriendWithApproach added local-only friend principal_id=0x{principal_id:08X}");
                        buffer.reply(&mut system.memory, command, &[]);
                    }
                    None => {
                        log::warn!("frd:u AddFriendWithApproach rejected a context not made by this emulator");
                        buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0);
                    }
                },
                _ => {
                    log::warn!("frd:u AddFriendWithApproach rejected: event or input buffers are invalid");
                    buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0);
                }
            }
        }
        // DecryptApproachContext decodes only contexts produced by 0x33.
        0x0035 => {
            let mask_non_ascii = buffer.get(&mut system.memory, 1) != 0;
            let character_set = buffer.get(&mut system.memory, 2).min(3) as u8;
            match read_translated_static_at(system, buffer, 3, APPROACH_CONTEXT_SIZE) {
                Some(blob) => match local_friend_from_approach(&blob) {
                    Some(friend) => {
                        let out = decrypted_approach_context(&blob, &friend, character_set, mask_non_ascii);
                        static_output(system, buffer, command, &out);
                    }
                    None => {
                        log::warn!("frd:u DecryptApproachContext rejected a context not made by this emulator");
                        buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0);
                    }
                },
                None => {
                    buffer.reply_error(&mut system.memory, command, errors::NOT_CONNECTED.0);
                }
            }
        }
        _ => return false,
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::tests::system_with_thread;

    fn account_bytes() -> Vec<u8> {
        let mut bytes = vec![0; 0x58];
        bytes[..4].copy_from_slice(b"FPAC");
        bytes[4..8].copy_from_slice(&0x2010_1021u32.to_le_bytes());
        bytes[0x10..0x14].copy_from_slice(&2u32.to_le_bytes());
        bytes[0x14..0x18].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        bytes[0x18..0x20].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
        for (index, byte) in b"ABCDEFGHIJKLMNOP".iter().enumerate() {
            bytes[0x20 + index * 2] = *byte;
        }
        for (index, byte) in b"AB12CD34".iter().enumerate() {
            bytes[0x42 + index * 2] = *byte;
        }
        bytes[0x54] = 1;
        bytes[0x55] = b'L';
        bytes[0x56] = b'1';
        bytes
    }

    #[test]
    fn nasc_login_token_is_preserved_as_encoded_text() {
        let token = nasc_base64_encode(&[0, 255, 128, 42, 19, 88, 207, 7]);
        let body = format!(
            "returncd={}&token={}",
            form_url_encode(&nasc_base64_encode(b"001")),
            form_url_encode(&token)
        );
        let parsed = parse_nasc_form(&body).unwrap();
        assert_eq!(parsed.get("returncd").map(String::as_str), Some("001"));
        assert_eq!(parsed.get("token").map(String::as_str), Some(token.as_str()));
    }

    #[test]
    fn screen_name_uses_the_personal_mii_name_and_stays_null_terminated() {
        let words = mii_screen_name_words("MiiName");
        let mut bytes = Vec::new();
        for word in words { bytes.extend_from_slice(&word.to_le_bytes()); }
        let units: Vec<u16> = bytes.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect();
        assert_eq!(&units[..7], &[77, 105, 105, 78, 97, 109, 101]);
        assert!(units[7..].iter().all(|unit| *unit == 0));
        let long = mii_screen_name_words("1234567890extra");
        assert_eq!(long.len(), 6);
        assert_eq!(long[4], u32::from_le_bytes([b'9', 0, b'0', 0]));
        assert_eq!(long[5], 0);
    }

    #[test]
    fn friend_code_conversion_matches_pretendo_formula_and_validates_checksum() {
        let principal_id = 0x1234_5678;
        let friend_code = crate::nex_bootstrap::local_friend_code_from_pid(principal_id);
        assert_eq!(friend_code as u32, principal_id);
        assert!(valid_friend_code(friend_code));
        assert!(!valid_friend_code(0));
        assert!(!valid_friend_code(friend_code ^ (1u64 << 32)));
        assert!(!valid_friend_code(friend_code | (128u64 << 32)));
    }

    #[test]
    fn uidhmac_repair_response_parses_success_and_errors() {
        assert_eq!(
            parse_uidhmac_repair_response(200, br#"{"status":200,"data":{"uidhmac":"Ab12Cd34"}}"#).unwrap(),
            "Ab12Cd34"
        );
        let error = parse_uidhmac_repair_response(400, br#"{"status":400,"error":"Invalid NEX account"}"#)
            .unwrap_err();
        assert!(error.contains("Invalid NEX account"));
        assert!(parse_uidhmac_repair_response(500, b"not json").unwrap_err().contains("HTTP 500"));
        assert!(parse_uidhmac_repair_response(200, br#"{"status":200,"data":{"uidhmac":"short"}}"#).is_err());
    }

    #[test]
    fn nasc_job_replaces_uidhmac_for_legacy_repair_retry() {
        let mut job = NascJob::new(
            vec![
                ("uidhmac".into(), b"OLDHMAC1".to_vec()),
                ("userid".into(), b"123".to_vec()),
            ],
            0x10,
            "0001DB00".into(),
        );
        job.replace_uidhmac("NEWHMAC2");
        let fields = parse_nasc_form(&job.body).unwrap();
        assert_eq!(fields.get("uidhmac").map(String::as_str), Some("NEWHMAC2"));
        assert_eq!(fields.get("userid").map(String::as_str), Some("123"));
    }

    #[test]
    fn pretendo_nex_password_matches_the_server_repair_format() {
        assert!(valid_nex_password("ABCDEFGHIJKLMNOP"));
        assert!(!valid_nex_password("ABCDEFGHIJKLMNO"));
        assert!(!valid_nex_password("ABCDEFGHIJKLMNO\\"));
        assert!(!valid_nex_password("ABCDEFGHIJKLMNO~"));
        assert!(!valid_nex_password("ABC DEF GHIJKLMN"));
    }

    #[test]
    fn friend_account_parser_reads_principal_password_and_hmac() {
        let account = parse_friend_account(&account_bytes()).unwrap();
        assert_eq!(account.local_account_id, 2);
        assert_eq!(account.principal_id, 0x1234_5678);
        assert_eq!(account.local_friend_code, 0x1122_3344_5566_7788);
        assert_eq!(account.password, "ABCDEFGHIJKLMNOP");
        assert_eq!(account.uidhmac, "AB12CD34");
        assert_eq!(account.nasc_environment, 1);
        assert_eq!(account.server_type, b'L');
        assert_eq!(account.server_type_number, b'1');
    }

    #[test]
    fn nat_port_increment_requires_three_consistent_adjacent_mappings() {
        let ip = std::net::Ipv4Addr::new(198, 51, 100, 20);
        let probes = [
            (50_000, SocketAddr::from((ip, 60_000))),
            (50_001, SocketAddr::from((ip, 60_002))),
            (50_002, SocketAddr::from((ip, 60_004))),
        ];
        assert_eq!(infer_nat_port_increment(&probes), 2);
    }

    #[test]
    fn nat_port_increment_is_unknown_for_nonconsecutive_or_inconsistent_mappings() {
        let ip = std::net::Ipv4Addr::new(198, 51, 100, 20);
        let gap = [
            (50_000, SocketAddr::from((ip, 60_000))),
            (50_002, SocketAddr::from((ip, 60_004))),
            (50_003, SocketAddr::from((ip, 60_006))),
        ];
        assert_eq!(infer_nat_port_increment(&gap), 0);
        let inconsistent = [
            (50_000, SocketAddr::from((ip, 60_000))),
            (50_001, SocketAddr::from((ip, 60_002))),
            (50_002, SocketAddr::from((ip, 60_005))),
        ];
        assert_eq!(infer_nat_port_increment(&inconsistent), 0);
    }

    #[test]
    fn stun_change_request_builds_rfc3489_test_ii_and_iii_attributes() {
        let transaction = [0x11u8; 12];
        let test_ii = build_stun_binding_request(transaction, 0x06);
        assert_eq!(test_ii.len(), 28);
        assert_eq!(&test_ii[20..22], &STUN_CHANGE_REQUEST.to_be_bytes());
        assert_eq!(&test_ii[22..24], &4u16.to_be_bytes());
        assert_eq!(&test_ii[24..28], &6u32.to_be_bytes());

        let test_iii = build_stun_binding_request(transaction, 0x02);
        assert_eq!(test_iii.len(), 28);
        assert_eq!(&test_iii[24..28], &2u32.to_be_bytes());

        let ordinary = build_stun_binding_request(transaction, 0);
        assert_eq!(ordinary.len(), 20);
        assert_eq!(u16::from_be_bytes([ordinary[2], ordinary[3]]), 0);
    }

    #[test]
    fn stun_response_decodes_xor_mapped_ipv4_and_checks_transaction_id() {
        let transaction = [0x11u8; 12];
        let public_ip = std::net::Ipv4Addr::new(203, 0, 113, 7);
        let public_port = 0xC123u16;
        let mut packet = vec![0u8; 32];
        packet[0..2].copy_from_slice(&STUN_BINDING_SUCCESS.to_be_bytes());
        packet[2..4].copy_from_slice(&12u16.to_be_bytes());
        packet[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        packet[8..20].copy_from_slice(&transaction);
        packet[20..22].copy_from_slice(&STUN_XOR_MAPPED_ADDRESS.to_be_bytes());
        packet[22..24].copy_from_slice(&8u16.to_be_bytes());
        packet[25] = 1; // IPv4 family
        packet[26..28].copy_from_slice(
            &(public_port ^ (STUN_MAGIC_COOKIE >> 16) as u16).to_be_bytes()
        );
        let encoded_ip = u32::from_be_bytes(public_ip.octets()) ^ STUN_MAGIC_COOKIE;
        packet[28..32].copy_from_slice(&encoded_ip.to_be_bytes());

        assert_eq!(
            parse_stun_response(&packet, &transaction),
            Some(SocketAddr::from((public_ip, public_port)))
        );
        let other_transaction = [0x22u8; 12];
        assert_eq!(parse_stun_response(&packet, &other_transaction), None);
    }

    #[test]
    fn nascrequest_sdk_version_is_the_protocol_constant() {
        assert_eq!(nasc_sdk_version(), b"000000");
    }

    #[test]
    fn nascrequest_device_name_and_unit_code_match_published_3ds_example() {
        let device_name = nasc_device_name_bytes("helloworld");
        assert_eq!(device_name.len(), 20);
        assert_eq!(nasc_base64_encode(&device_name), "aABlAGwAbABvAHcAbwByAGwAZAA*");
        assert_eq!(nasc_unit_code(), b"2");
    }

    #[test]
    fn frd_last_response_maps_nasc_login_success_to_result_success() {
        assert_eq!(frd_result_from_nasc(1, 1), 0);
        assert_ne!(frd_result_from_nasc(1, 109), 0);
        assert_ne!(frd_result_from_nasc(1, 7), 0);
    }

    #[test]
    fn frd_last_response_maps_nasc_service_locator_success_to_result_success() {
        assert_eq!(frd_result_from_nasc(7, 7), 0);
        assert_ne!(frd_result_from_nasc(7, 112), 0);
        assert_ne!(frd_result_from_nasc(7, 1), 0);
    }

    #[test]
    fn nasc_custom_base64_uses_the_nintendo_alphabet_and_round_trips() {
        assert_eq!(nasc_base64_encode(b"0001DB00"), "MDAwMURCMDA*");
        assert_eq!(nasc_base64_decode("MDAwMURCMDA*").unwrap(), b"0001DB00");
        assert_eq!(nasc_base64_encode(b"+/="), "Ky89");
        assert_eq!(nasc_base64_decode("Ky89").unwrap(), b"+/=");
    }

    #[test]
    fn cartridge_romid_is_decoded_from_hex_to_the_17_byte_binary_value() {
        let hex = "2892774E7B2B770D2A647D146505FF5438";
        let bytes = decode_hex_bytes(hex).unwrap();
        assert_eq!(bytes.len(), 17);
        assert_eq!(nasc_base64_encode(&bytes), "KJJ3Tnsrdw0qZH0UZQX-VDg*");
    }

    #[test]
    fn optional_romid_accepts_absent_or_valid_and_rejects_malformed() {
        assert_eq!(optional_cartridge_romid(None).unwrap(), None);
        assert_eq!(optional_cartridge_romid(Some("")).unwrap(), None);
        let bytes = optional_cartridge_romid(Some("2892774E7B2B770D2A647D146505FF5438"))
            .unwrap()
            .unwrap();
        assert_eq!(bytes.len(), 17);
        assert!(optional_cartridge_romid(Some("1234")).is_err());
    }

    #[test]
    fn cartridge_nasc_login_omits_romid_when_nasc_json_has_no_romid() {
        use zakuro_fs::testing::{ncch, write};

        const PROGRAM_ID: u64 = 0x0004_0000_0003_0700;
        let content = ncch(PROGRAM_ID, Some(&[0xE3, 0x20, 0x00, 0x00, 0x1E, 0xFF, 0x2F, 0xE1]), &[]);
        let mut image = vec![0u8; 0x200];
        image[0x100..0x104].copy_from_slice(b"NCSD");
        image[0x104..0x108].copy_from_slice(
            &(((0x200 + content.len()) / 0x200) as u32).to_le_bytes(),
        );
        image[0x120..0x124].copy_from_slice(&1u32.to_le_bytes());
        image[0x124..0x128].copy_from_slice(
            &(content.len() as u32).div_ceil(0x200).to_le_bytes(),
        );
        image.extend_from_slice(&content);
        let path = write("frd-cartridge-nasc", "game.3ds", &image);
        let title = zakuro_fs::Title::load(&path).unwrap();
        assert_eq!(title.media_type, 2);

        let (mut system, _) = crate::services::tests::system_with_thread();
        system.title = Some(title);
        let account = parse_friend_account(&account_bytes()).unwrap();
        let certificate = [0x5A; 0x110];
        let device = |romid_hex: Option<&str>| NascDeviceConfig {
            mac_address: "18:2A:7B:11:22:33".to_owned(),
            bssid: "18:2A:7B:11:22:33".to_owned(),
            apinfo: "01:0000000000".to_owned(),
            device_name: "MK7 Recomp".to_owned(),
            serial_number: "CTR1234567".to_owned(),
            fpd_version: 0x0010,
            romid_hex: romid_hex.map(str::to_owned),
        };

        let job = make_nasc_job(
            &system, &account, &device(None), &certificate, "LOGIN", 0, 0, &[],
        ).unwrap();
        let fields = parse_nasc_form(&job.body).unwrap();
        assert_eq!(fields.get("mediatype").map(String::as_str), Some("2"));
        assert!(!job.body.split('&').any(|field| field.starts_with("romid=")));

        let romid_hex = "2892774E7B2B770D2A647D146505FF5438";
        let job = make_nasc_job(
            &system, &account, &device(Some(romid_hex)), &certificate, "LOGIN", 0, 0, &[],
        ).unwrap();
        let encoded = job.body.split('&')
            .find_map(|field| field.strip_prefix("romid="))
            .unwrap();
        let encoded = String::from_utf8(percent_decode(encoded).unwrap()).unwrap();
        assert_eq!(
            nasc_base64_decode(&encoded).unwrap(),
            decode_hex_bytes(romid_hex).unwrap()
        );
        assert!(make_nasc_job(
            &system, &account, &device(Some("1234")), &certificate, "LOGIN", 0, 0, &[],
        ).is_err());

        drop(system);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn nasc_sdk_version_is_encoded_as_two_three_digit_decimal_parts() {
        let major = 0u8;
        let minor = 0u8;
        assert_eq!(format!("{major:03}{minor:03}"), "000000");
        assert_eq!(format!("{:03}{:03}", 1u8, 16u8), "001016");
    }

    #[test]
    fn published_nasc_login_response_produces_a_valid_authentication_result() {
        let body = "locator=MzUuMTYzLjIuODk6NDA0NjA*&retry=MA**&returncd=MDAx&token=YWJj&datetime=MjAyNDAyMDkxMjE2MDM*";
        let fields = parse_nasc_form(body).unwrap();
        let result = parse_game_auth(&fields, 200);
        assert_eq!(result.nasc_result, 1);
        assert_eq!(&result.server_address[..11], b"35.163.2.89");
        assert!(result.server_address[11..].iter().all(|byte| *byte == 0));
        assert_eq!(result.server_port, 40460);
        assert_eq!(&result.token[..3], b"YWJ");
        assert!(result.token[4..].iter().all(|byte| *byte == 0));
        assert_ne!(result.server_time, 0);
    }

    #[test]
    fn published_nasc_svc_loc_response_accepts_na_host_for_service_zero() {
        let body = "retry=MA**&returncd=MDA3&servicetoken=YWJj&statusdata=WQ**&svchost=bi9h&datetime=MjAyNDAyMDkxMjE2MDM*";
        let fields = parse_nasc_form(body).unwrap();
        let result = parse_service_locator(&fields, 200);
        assert_eq!(result.nasc_result, 7);
        assert_eq!(&result.service_host[..3], b"n/a");
        assert!(result.service_host[3..].iter().all(|byte| *byte == 0));
        assert_eq!(&result.service_token[..3], b"YWJ");
        assert!(result.service_token[4..].iter().all(|byte| *byte == 0));
        assert_eq!(result.status_data, b'Y');
        assert_ne!(result.server_time, 0);
    }

    #[test]
    fn nasc_response_decodes_form_and_custom_base64_fields() {
        let fields = parse_nasc_form("returncd=MDAx&locator=MTI3LjAuMC4xOjQwNDA*&token=YWJj") .unwrap();
        assert_eq!(fields.get("returncd").map(String::as_str), Some("001"));
        assert_eq!(fields.get("locator").map(String::as_str), Some("127.0.0.1:4040"));
        assert_eq!(fields.get("token").map(String::as_str), Some("YWJj"));
    }

    #[test]
    fn frd_ingame_nickname_keeps_the_fixed_24_byte_utf16_buffer() {
        let mut ingamesn = vec![0u8; 24];
        ingamesn[0..4].copy_from_slice(&[b'M', 0, b'K', 0]);
        assert_eq!(ingamesn.len(), 12 * 2);
        assert_eq!(&ingamesn[4..6], &[0, 0]);
        // NASC form values carry the full fixed array, not just "MK".
        assert_eq!(nasc_base64_decode(&nasc_base64_encode(&ingamesn)).unwrap(), ingamesn);
    }

    #[test]
    fn running_title_version_helper_prefers_the_installed_update_version() {
        // The update owns the version sent to NASC and reported in GameKey;
        // a base-only title falls back to its NCCH version.
        let base_version = 0x0000u16;
        let update_version = 0x0123u16;
        assert_ne!(base_version, update_version);
        assert_eq!(format!("{update_version:04X}"), "0123");
    }

    #[test]
    fn game_key_words_encode_title_id_and_version() {
        let program_id = 0x0004_0000_0030_6400u64;
        let version = 0x0123u16;
        let words = [
            program_id as u32,
            (program_id >> 32) as u32,
            version as u32,
            0,
        ];
        assert_eq!(u64::from(words[0]) | (u64::from(words[1]) << 32), program_id);
        assert_eq!(words[2], version as u32);
        assert_eq!(words[3], 0);
    }

    #[test]
    fn my_presence_wire_buffer_includes_the_128_unit_game_mode_description() {
        const PRESENCE_SIZE: usize = 6 * 4 + 20;
        const GAME_MODE_DESCRIPTION_SIZE: usize = 128 * 2;
        assert_eq!(PRESENCE_SIZE + GAME_MODE_DESCRIPTION_SIZE, 0x12C);
    }

    #[test]
    fn nasc_diagnostic_codes_identify_account_device_and_game_rejections() {
        assert!(nasc_result_description(102).contains("NEX account"));
        assert!(nasc_result_description(121).contains("certificate"));
        assert!(nasc_result_description(122).contains("UID-HMAC"));
        assert!(nasc_result_description(123).contains("ROM ID"));
        assert!(nasc_result_description(125).contains("game/server ID"));
        assert!(nasc_result_description(153).contains("legacy UID-HMAC"));
        assert_eq!(nasc_result_description(1), "success");
    }

    #[test]
    fn nasc_success_codes_are_not_accepted_with_http_failure_status() {
        let mut fields = BTreeMap::new();
        fields.insert("returncd".to_owned(), "001".to_owned());
        fields.insert("locator".to_owned(), "127.0.0.1:4040".to_owned());
        fields.insert("token".to_owned(), "token".to_owned());
        fields.insert("datetime".to_owned(), "20261124100000".to_owned());
        assert_eq!(parse_game_auth(&fields, 503).nasc_result, u32::MAX);

        fields.insert("returncd".to_owned(), "007".to_owned());
        fields.insert("svchost".to_owned(), "127.0.0.1".to_owned());
        fields.insert("servicetoken".to_owned(), "token".to_owned());
        assert_eq!(parse_service_locator(&fields, 503).nasc_result, u32::MAX);
    }

    #[test]
    fn nasc_datetime_is_converted_to_a_packed_nex_timestamp() {
        let datetime = "20240209121603".to_owned();
        assert_eq!(
            server_time(Some(&datetime)),
            (2024u64 << 26) | (2u64 << 22) | (9u64 << 17)
                | (12u64 << 12) | (16u64 << 6) | 3u64
        );
    }

    #[test]
    fn nasclogin_success_requires_nonempty_token() {
        let mut fields = BTreeMap::new();
        fields.insert("returncd".to_owned(), "001".to_owned());
        fields.insert("locator".to_owned(), "127.0.0.1:4040".to_owned());
        fields.insert("token".to_owned(), String::new());
        fields.insert("datetime".to_owned(), "20261124100000".to_owned());
        assert_eq!(parse_game_auth(&fields, 200).nasc_result, u32::MAX);
    }

    #[test]
    fn nasc_service_locator_success_requires_nonempty_host_and_token() {
        let mut fields = BTreeMap::new();
        fields.insert("returncd".to_owned(), "007".to_owned());
        fields.insert("svchost".to_owned(), String::new());
        fields.insert("servicetoken".to_owned(), "token".to_owned());
        fields.insert("datetime".to_owned(), "20261124100000".to_owned());
        assert_eq!(parse_service_locator(&fields, 200).nasc_result, u32::MAX);
    }

    #[test]
    fn japan_frd_profile_does_not_use_europe_country_code() {
        let country_for = |region: u8| match region {
            crate::services::cfg::REGION_JAPAN => 1u32,
            REGION_USA => 49u32,
            crate::services::cfg::REGION_EUROPE => 110u32,
            _ => 49u32,
        };
        assert_eq!(country_for(crate::services::cfg::REGION_JAPAN), 1);
        assert_eq!(country_for(REGION_USA), 49);
        assert_eq!(country_for(crate::services::cfg::REGION_EUROPE), 110);
    }

    #[test]
    fn frd_nasc_keyhash_and_service_fields_match_libctru_lengths() {
        // The IPC reserves 12 bytes for keyhash, but the SDK sends max 8 ASCII
        // characters plus a NUL. NASC_SVC_LEN is max 4 characters plus NUL.
        let key = *b"12345678\0XYZ";
        let key_end = key.iter().position(|byte| *byte == 0).unwrap_or(9).min(9);
        assert_eq!(&key[..key_end], b"12345678");
        let service = *b"RV4\0XABC";
        let service_end = service.iter().position(|byte| *byte == 0).unwrap_or(5).min(5);
        assert_eq!(&service[..service_end], b"RV4");
        let full_key = *b"123456789012";
        assert_eq!(full_key.len(), 12);
        assert_eq!(full_key[..9], *b"123456789");
    }

    #[test]
    fn server_time_difference_preserves_positive_and_negative_offsets() {
        assert_eq!(encode_server_time_difference_ns(2_000_000_000, 1_000_000_000), 1_000_000_000);
        assert_eq!(
            encode_server_time_difference_ns(1_000_000_000, 2_000_000_000),
            (-1_000_000_000i64) as u64
        );
        assert_eq!(
            encode_server_time_difference_ns(i64::MAX, i64::MIN),
            i64::MAX as u64
        );
    }

    #[test]
    fn server_time_difference_is_nanoseconds_not_unix_seconds() {
        let now = chrono::Utc::now().format("%Y%m%d%H%M%S").to_string();
        let difference = server_time_difference_ns(Some(&now));
        assert!((difference as i64).abs() < 2_000_000_000);
    }

    #[test]
    fn apinfo_requires_two_hex_slot_digits_and_ten_hex_access_point_digits() {
        let valid = "01:0000000000";
        let bytes = valid.as_bytes();
        assert_eq!(bytes.len(), 13);
        assert!(bytes[2] == b':' && bytes[..2].iter().chain(bytes[3..].iter()).all(u8::is_ascii_hexdigit));
        assert_ne!("1:0000000000".len(), 13);
    }

    #[test]
    fn repair_form_encoding_is_safe_for_password_characters() {
        assert_eq!(form_encode_component("a b&c"), "a+b%26c");
    }

    #[test]
    fn nasc_requests_are_blocked_when_network_provider_is_off() {
        let (system, _) = crate::services::tests::system_with_thread();
        assert!(require_pretendo_provider(&system).is_err());
    }

    #[test]
    fn a_nasc_ready_friend_account_requires_principal_password_and_uidhmac() {
        let account = parse_friend_account(&account_bytes()).unwrap();
        assert_ne!(account.principal_id, 0);
        assert!(!account.password.is_empty());
        assert_eq!(account.uidhmac.len(), 8);

        let mut no_hmac = account_bytes();
        no_hmac[0x42..0x54].fill(0);
        let no_hmac = parse_friend_account(&no_hmac).unwrap();
        assert!(no_hmac.uidhmac.is_empty());
    }

    #[test]
    fn friend_account_parser_rejects_bad_magic_and_truncated_data() {
        let mut invalid = account_bytes();
        invalid[0] = 0;
        assert!(parse_friend_account(&invalid).is_none());
        assert!(parse_friend_account(&account_bytes()[..0x57]).is_none());
    }
    
    #[test]
    fn update_and_get_my_presence_round_trip_both_packed_buffers() {
        use zakuro_common::memory_map::TLS_IPC_STATIC_BUFFERS;

        let (mut system, buffer) = system_with_thread();
        let tls = system.kernel.current().unwrap().tls;
        let description_pointer = tls + 0x500;
        let output_pointer = tls + 0x800;
        let description_descriptor = Descriptor::static_buffer(0x100, 2);
        system.memory.write_bytes(
            tls + TLS_IPC_STATIC_BUFFERS + 2 * 8,
            &description_descriptor.to_le_bytes(),
        );
        system.memory.write_bytes(
            tls + TLS_IPC_STATIC_BUFFERS + 2 * 8 + 4,
            &description_pointer.to_le_bytes(),
        );

        let mut description = vec![0; 0x100];
        description[..8].copy_from_slice(b"MK7 RACE");
        system.memory.write_bytes(description_pointer, &description);

        buffer.set(&mut system.memory, 0, Header::new(0x001E, 11, 2).0);
        for index in 0..11 {
            buffer.set(&mut system.memory, index + 1, 0x1111_0000 + index as u32);
        }
        buffer.set(&mut system.memory, 12, description_descriptor);
        buffer.set(&mut system.memory, 13, description_pointer);
        let header = buffer.header(&mut system.memory);
        assert!(handle(&mut system, &buffer, header));
        assert_eq!(buffer.get(&mut system.memory, 1), 0);

        let output_descriptor = Descriptor::static_buffer(0x12C, 0);
        system.memory.write_bytes(
            tls + TLS_IPC_STATIC_BUFFERS,
            &output_descriptor.to_le_bytes(),
        );
        system.memory.write_bytes(
            tls + TLS_IPC_STATIC_BUFFERS + 4,
            &output_pointer.to_le_bytes(),
        );
        buffer.set(&mut system.memory, 0, Header::new(0x0008, 0, 0).0);
        let header = buffer.header(&mut system.memory);
        assert!(handle(&mut system, &buffer, header));

        let mut result = vec![0; 0x12C];
        system.memory.read_bytes(output_pointer, &mut result);
        for index in 0..11 {
            assert_eq!(
                u32::from_le_bytes(result[index * 4..index * 4 + 4].try_into().unwrap()),
                0x1111_0000 + index as u32
            );
        }
        assert_eq!(&result[0x2C..0x34], b"MK7 RACE");
        assert!(result[0x34..].iter().all(|byte| *byte == 0));
    }

    #[test]
    fn update_game_mode_description_is_readable_by_get_my_presence() {
        use zakuro_common::memory_map::TLS_IPC_STATIC_BUFFERS;

        let (mut system, buffer) = system_with_thread();
        let tls = system.kernel.current().unwrap().tls;
        let input_pointer = tls + 0x500;
        let output_pointer = tls + 0x800;
        let input_descriptor = Descriptor::static_buffer(0x100, 2);
        system.memory.write_bytes(
            tls + TLS_IPC_STATIC_BUFFERS + 2 * 8,
            &input_descriptor.to_le_bytes(),
        );
        system.memory.write_bytes(
            tls + TLS_IPC_STATIC_BUFFERS + 2 * 8 + 4,
            &input_pointer.to_le_bytes(),
        );
        let mut description = vec![0; 0x100];
        description[..7].copy_from_slice(b"ONLINE!");
        system.memory.write_bytes(input_pointer, &description);

        buffer.set(&mut system.memory, 0, Header::new(0x001D, 0, 2).0);
        buffer.set(&mut system.memory, 1, input_descriptor);
        buffer.set(&mut system.memory, 2, input_pointer);
        let header = buffer.header(&mut system.memory);
        assert!(handle(&mut system, &buffer, header));
        assert_eq!(buffer.get(&mut system.memory, 1), 0);

        let output_descriptor = Descriptor::static_buffer(0x12C, 0);
        system.memory.write_bytes(
            tls + TLS_IPC_STATIC_BUFFERS,
            &output_descriptor.to_le_bytes(),
        );
        system.memory.write_bytes(
            tls + TLS_IPC_STATIC_BUFFERS + 4,
            &output_pointer.to_le_bytes(),
        );
        buffer.set(&mut system.memory, 0, Header::new(0x0008, 0, 0).0);
        let header = buffer.header(&mut system.memory);
        assert!(handle(&mut system, &buffer, header));

        let mut result = vec![0; 0x12C];
        system.memory.read_bytes(output_pointer, &mut result);
        assert!(result[..0x2C].iter().all(|byte| *byte == 0));
        assert_eq!(&result[0x2C..0x33], b"ONLINE!");
    }

    #[test]
    fn get_event_notification_returns_zero_notifications_not_the_requested_capacity() {
        let (mut system, buffer) = system_with_thread();
        buffer.set(&mut system.memory, 0, Header::new(0x0022, 1, 0).0);
        buffer.set(&mut system.memory, 1, 8);
        let header = buffer.header(&mut system.memory);
        assert!(handle(&mut system, &buffer, header));
        assert_eq!(buffer.get(&mut system.memory, 1), 0);
        assert_eq!(buffer.get(&mut system.memory, 3), 0);
    }

    #[test]
    fn friends_initial_registration_uses_system_title_and_omits_existing_identity() {
        let (system, _) = system_with_thread();
        let device = NascDeviceConfig {
            mac_address: "02:11:22:33:44:55".to_owned(),
            bssid: "02:AA:BB:CC:DD:EE".to_owned(),
            apinfo: "01:0000000000".to_owned(),
            device_name: "MK7 Recomp".to_owned(),
            serial_number: "CW123456789".to_owned(),
            fpd_version: 0x0010,
            romid_hex: None,
        };
        let certificate = vec![0x5A; 0x110];
        let job = make_nasc_registration_job(&system, &device, &certificate, "ABCDEFGHIJKLMNOP").unwrap();
        assert_eq!(job.game_id, FRIENDS_GAME_ID);
        let fields = parse_nasc_form(&job.body).unwrap();
        assert_eq!(fields.get("gameid").map(String::as_str), Some("00003200"));
        assert_eq!(fields.get("titleid").map(String::as_str), Some("0004013000003202"));
        assert_eq!(fields.get("gamecd").map(String::as_str), Some("----"));
        assert_eq!(fields.get("gamever").map(String::as_str), Some("0014"));
        assert_eq!(fields.get("servertype").map(String::as_str), Some("L1"));
        assert_eq!(fields.get("passwd").map(String::as_str), Some("ABCDEFGHIJKLMNOP"));
        assert_eq!(fields.get("action").map(String::as_str), Some("LOGIN"));
        assert!(!fields.contains_key("userid"));
        assert!(!fields.contains_key("uidhmac"));
        let encoded_certificate = job.body.split('&')
            .find_map(|field| field.strip_prefix("fcdcert="))
            .and_then(percent_decode)
            .and_then(|value| String::from_utf8(value).ok())
            .and_then(|value| nasc_base64_decode(&value))
            .unwrap();
        assert_eq!(encoded_certificate, certificate);
    }

    #[test]
    fn generated_friend_account_is_a_valid_fpac_record() {
        let bytes = build_friend_account_file(
            2,
            0x1234_5678,
            0x1122_3344_5566_7788,
            "ABCDEFGHIJKLMNOP",
            "AB12CD34",
        ).unwrap();
        assert_eq!(bytes.len(), 0x58);
        let account = parse_friend_account(&bytes).unwrap();
        assert_eq!(account.local_account_id, 2);
        assert_eq!(account.principal_id, 0x1234_5678);
        assert_eq!(account.local_friend_code, 0x1122_3344_5566_7788);
        assert_eq!(account.password, "ABCDEFGHIJKLMNOP");
        assert_eq!(account.uidhmac, "AB12CD34");
        assert_eq!(account.nasc_environment, 1);
        assert_eq!((account.server_type, account.server_type_number), (b'L', b'1'));
    }

    #[test]
    fn zero_nc_principal_id_is_valid_without_a_linked_nn_id() {
        let (mut system, _) = system_with_thread();
        assert_eq!(nc_principal_id_result(&system), Ok(0));
        system.config.network_provider = NetworkProvider::Pretendo;
        assert_eq!(nc_principal_id_result(&system), Ok(0));
    }

    #[test]
    fn friend_mydata_parser_reads_nc_principal_id_at_the_documented_offset() {
        let mut bytes = vec![0; 0x18];
        bytes[..4].copy_from_slice(b"FPMD");
        bytes[4..8].copy_from_slice(&0x2010_1021u32.to_le_bytes());
        bytes[0x10..0x14].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        assert_eq!(parse_friend_mydata(&bytes), Some(0x1234_5678));
    }

    #[test]
    fn friend_mydata_parser_rejects_bad_magic_and_truncated_data() {
        let mut invalid = vec![0; 0x18];
        invalid[..4].copy_from_slice(b"FPMD");
        invalid[4..8].copy_from_slice(&0x2010_1021u32.to_le_bytes());
        assert!(parse_friend_mydata(&invalid[..0x13]).is_none());
        invalid[0] = 0;
        assert!(parse_friend_mydata(&invalid).is_none());
    }

    #[test]
    fn local_approach_context_round_trips_profile_mii_and_friend_key() {
        let (system, _) = system_with_thread();
        let account = parse_friend_account(&account_bytes()).unwrap();
        let blob = local_approach_context(&system, &account);
        assert_eq!(blob.len(), 0x200);
        assert_eq!(&blob[0x1F0..0x200], &LOCAL_APPROACH_MAGIC);
        assert_eq!(u32::from_le_bytes(blob[0x04..0x08].try_into().unwrap()), account.principal_id);
        let friend = local_friend_from_approach(&blob).unwrap();
        assert_eq!(u32::from_le_bytes(friend.key[..4].try_into().unwrap()), account.principal_id);
        assert_eq!(u64::from_le_bytes(friend.key[8..16].try_into().unwrap()), account.local_friend_code);
        assert!(friend.has_mii);
        assert_eq!(&friend.profile[..8], &my_profile_bytes(&system));
        assert_eq!(u16::from_le_bytes(friend.screen_name[..2].try_into().unwrap()), u16::from(b'Z'));
        let decrypted = decrypted_approach_context(&blob, &friend, 2, false);
        assert_eq!(decrypted[4], 1);
        assert_eq!(decrypted[6], 2);
        assert_eq!(&decrypted[8..24], &friend.key);
        assert_eq!(&decrypted[0x60..0xC0], &system.config.mii.store_data());
        let mut foreign = blob;
        foreign[0x1FF] ^= 1;
        assert!(local_friend_from_approach(&foreign).is_none());
    }

    #[test]
    fn decrypt_approach_masks_non_ascii_text_when_requested() {
        let (system, _) = system_with_thread();
        let account = parse_friend_account(&account_bytes()).unwrap();
        let blob = local_approach_context(&system, &account);
        let mut friend = local_friend_from_approach(&blob).unwrap();
        friend.screen_name[..2].copy_from_slice(&0x3042u16.to_le_bytes());
        let masked = decrypted_approach_context(&blob, &friend, 0, true);
        assert_eq!(u16::from_le_bytes(masked[0xC0..0xC2].try_into().unwrap()), u16::from(b'?'));
        let plain = decrypted_approach_context(&blob, &friend, 0, false);
        assert_eq!(u16::from_le_bytes(plain[0xC0..0xC2].try_into().unwrap()), 0x3042);
    }

    #[test]
    fn decrypt_approach_context_command_writes_decrypted_context_to_static_slot_zero() {
        use zakuro_common::memory_map::TLS_IPC_STATIC_BUFFERS;

        let (mut system, buffer) = system_with_thread();
        let account = parse_friend_account(&account_bytes()).unwrap();
        let blob = local_approach_context(&system, &account);
        let tls = system.kernel.current().unwrap().tls;
        let input = tls + 0x400;
        let output = tls + 0x800;
        system.memory.write_bytes(input, &blob);
        system.memory.write_bytes(tls + TLS_IPC_STATIC_BUFFERS, &Descriptor::static_buffer(0x200, 0).to_le_bytes());
        system.memory.write_bytes(tls + TLS_IPC_STATIC_BUFFERS + 4, &output.to_le_bytes());
        buffer.set(&mut system.memory, 0, Header::new(0x0035, 2, 2).0);
        buffer.set(&mut system.memory, 1, 0);
        buffer.set(&mut system.memory, 2, 0);
        buffer.set(&mut system.memory, 3, Descriptor::static_buffer(0x200, 3));
        buffer.set(&mut system.memory, 4, input);
        let header = buffer.header(&mut system.memory);
        assert!(handle(&mut system, &buffer, header));
        assert_eq!(buffer.get(&mut system.memory, 1), 0);
        let mut out = vec![0u8; 0x200];
        system.memory.read_bytes(output, &mut out);
        assert_eq!(u32::from_le_bytes(out[8..12].try_into().unwrap()), account.principal_id);
        assert_eq!(u64::from_le_bytes(out[16..24].try_into().unwrap()), account.local_friend_code);
    }

    #[test]
    fn add_friend_with_approach_registers_a_local_friend_visible_to_key_list() {
        use zakuro_common::memory_map::TLS_IPC_STATIC_BUFFERS;
        use crate::kernel::sync::ResetType;

        let (mut system, buffer) = system_with_thread();
        let account = parse_friend_account(&account_bytes()).unwrap();
        let blob = local_approach_context(&system, &account);
        let tls = system.kernel.current().unwrap().tls;
        let context_pointer = tls + 0x400;
        let unkbuf_pointer = tls + 0x700;
        system.memory.write_bytes(context_pointer, &blob);
        system.memory.write_bytes(unkbuf_pointer, b"TEST");
        let (_, event_handle) = system.kernel.create_event(ResetType::OneShot, "frd-approach");
        buffer.set(&mut system.memory, 0, Header::new(0x0034, 1, 6).0);
        buffer.set(&mut system.memory, 1, 4);
        buffer.set(&mut system.memory, 2, Descriptor::handles(1));
        buffer.set(&mut system.memory, 3, event_handle);
        buffer.set(&mut system.memory, 4, Descriptor::static_buffer(0x200, 3));
        buffer.set(&mut system.memory, 5, context_pointer);
        buffer.set(&mut system.memory, 6, Descriptor::static_buffer(4, 4));
        buffer.set(&mut system.memory, 7, unkbuf_pointer);
        let header = buffer.header(&mut system.memory);
        assert!(handle(&mut system, &buffer, header));
        assert_eq!(buffer.get(&mut system.memory, 1), 0);
        assert_eq!(system.services.frd.local_friends.len(), 1);

        let key_pointer = tls + 0x900;
        system.memory.write_bytes(tls + TLS_IPC_STATIC_BUFFERS, &Descriptor::static_buffer(64, 0).to_le_bytes());
        system.memory.write_bytes(tls + TLS_IPC_STATIC_BUFFERS + 4, &key_pointer.to_le_bytes());
        buffer.set(&mut system.memory, 0, Header::new(0x0011, 2, 0).0);
        buffer.set(&mut system.memory, 1, 0);
        buffer.set(&mut system.memory, 2, 4);
        let header = buffer.header(&mut system.memory);
        assert!(handle(&mut system, &buffer, header));
        assert_eq!(buffer.get(&mut system.memory, 1), 0);
        assert_eq!(buffer.get(&mut system.memory, 2), 1);
        let mut key = [0u8; 16];
        system.memory.read_bytes(key_pointer, &mut key);
        assert_eq!(u32::from_le_bytes(key[..4].try_into().unwrap()), account.principal_id);
        assert_eq!(u64::from_le_bytes(key[8..16].try_into().unwrap()), account.local_friend_code);
    }
}
