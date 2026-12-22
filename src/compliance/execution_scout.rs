//! Execution-artifact scout.
//!
//! Prefetch names and header run counts, Shimcache path strings, and an
//! Amcache hive-header check. This module does not hash files, does not parse
//! prefetch trace blocks, and does not write a hive.

#[cfg(windows)]
use std::fs::File;
#[cfg(windows)]
use std::io::Read;
#[cfg(windows)]
use windows::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY, REG_BINARY, REG_VALUE_TYPE, RegCloseKey,
    RegOpenKeyExW, RegQueryValueExW,
};
#[cfg(windows)]
use windows::core::w;

use crate::core::ModuleStatus;
#[cfg(windows)]
use crate::core::OutriderError;
#[cfg(any(windows, test))]
use crate::core::Whitelist as PathWhitelist;

/// Prefetch files opened in one sweep. The rest are named as truncated.
#[cfg(windows)]
const PREFETCH_FILE_CAP: usize = 64;

/// Max bytes read from each `.pf` file for decompressed header inspection.
#[cfg(windows)]
const PREFETCH_MAX_BYTES: u64 = 64 * 1024;

/// AppCompatCache bytes this module will hold. A larger value is not walked.
#[cfg(windows)]
const SHIM_CAP: u32 = 1024 * 1024;

/// Path strings kept from one Shimcache blob.
#[cfg(any(windows, test))]
const PATH_CAP: usize = 256;

/// Findings that contribute to the score.
#[cfg(any(windows, test))]
const FINDING_CAP: u32 = 32;

/// Longest path accepted from a UTF-16 walk. A longer run is not guessed.
#[cfg(any(windows, test))]
const MAX_PATH_CHARS: usize = 520;

/// Read-only execution history. Weight stays under 0.8.
pub struct ExecutionScout;

impl ExecutionScout {
    /// Reads Prefetch, Shimcache, and the Amcache header.
    ///
    /// The module is `Error` only when both Prefetch and Shimcache could not
    /// be read. A locked or unknown Amcache hive is named `Amcache ERROR` and
    /// is not reported as a clean inventory.
    /// Live Prefetch and Amcache. Shimcache comes from `--hive` when that path is set.
    pub fn scan_with(hive: Option<&str>, follow: &[String]) -> (String, u8, ModuleStatus) {
        #[cfg(windows)]
        {
            let shim_file = hive.map(|path| {
                let followed = crate::core::offline_source::path_is_followed(path, follow);
                crate::core::offline_source::read_capped(path, followed)
            });
            let survey = perform_scan(shim_file);
            if survey.readable {
                (survey.message, survey.score, ModuleStatus::Ok)
            } else {
                (survey.message, 0, ModuleStatus::Error)
            }
        }
        #[cfg(not(windows))]
        {
            let _ = (hive, follow);
            (
                "Execution scout is not supported on this platform.".to_string(),
                0,
                ModuleStatus::Unsupported,
            )
        }
    }

    /// Fifteen points per untrusted path, capped so the module cannot floor the host.
    #[cfg(any(windows, test))]
    pub(crate) fn score_execution(findings: u32) -> u8 {
        findings.min(FINDING_CAP).saturating_mul(15).min(75) as u8
    }

    /// Header fields only. Decompresses Windows 10/11 MAM prefetch files via ntdll when possible.
    #[cfg(any(windows, test))]
    pub(crate) fn parse_prefetch(bytes: &[u8], file_name: &str) -> PrefetchRead {
        if bytes.len() >= 4
            && bytes[0] == b'M'
            && bytes[1] == b'A'
            && bytes[2] == b'M'
            && (bytes[3] == 0x04 || bytes[3] == 0x84)
        {
            if let Some(decompressed) = decompress_mam(bytes)
                && decompressed.len() >= 8
                && &decompressed[4..8] == b"SCCA"
            {
                let version = u32::from_le_bytes([
                    decompressed[0],
                    decompressed[1],
                    decompressed[2],
                    decompressed[3],
                ]);
                let name = header_executable_name(&decompressed)
                    .unwrap_or_else(|| name_from_prefetch_file(file_name));
                return PrefetchRead::Header {
                    name,
                    version,
                    run_count: run_count_at(version, &decompressed),
                };
            }
            return PrefetchRead::Compressed {
                name: name_from_prefetch_file(file_name),
            };
        }
        if bytes.len() < 8 || &bytes[4..8] != b"SCCA" {
            return PrefetchRead::NotPrefetch;
        }
        let version = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let name =
            header_executable_name(bytes).unwrap_or_else(|| name_from_prefetch_file(file_name));
        PrefetchRead::Header {
            name,
            version,
            run_count: run_count_at(version, bytes),
        }
    }

    /// One display token for a prefetch file.
    #[cfg(any(windows, test))]
    pub(crate) fn format_prefetch(read: &PrefetchRead) -> Option<String> {
        match read {
            PrefetchRead::Header {
                name,
                run_count: Some(count),
                ..
            } => Some(format!("{name} runs={count}")),
            PrefetchRead::Header {
                name,
                run_count: None,
                ..
            } => Some(format!("{name} runs=unread")),
            PrefetchRead::Compressed { name } => Some(format!("{name} compressed")),
            PrefetchRead::NotPrefetch => None,
        }
    }

    /// UTF-16 path strings in a Shimcache blob. The walk stops at [`PATH_CAP`].
    #[cfg(any(windows, test))]
    pub(crate) fn extract_utf16_paths(blob: &[u8]) -> (Vec<String>, bool) {
        let mut out = Vec::new();
        let mut capped = false;
        let mut index = 0usize;
        while index + 6 <= blob.len() {
            match path_at(blob, index) {
                Some((path, next)) if next > index => {
                    if out.len() >= PATH_CAP {
                        capped = true;
                        break;
                    }
                    if !out
                        .iter()
                        .any(|seen: &String| seen.eq_ignore_ascii_case(&path))
                    {
                        out.push(path);
                    }
                    index = next;
                }
                _ => index += 2,
            }
        }
        (out, capped)
    }

    /// A full path outside Windows and Program Files. An empty string is not a finding.
    #[cfg(any(windows, test))]
    pub(crate) fn execution_path_reason(path: &str) -> Option<&'static str> {
        let prepared = prepare_execution_path(path);
        if prepared.is_empty() {
            return None;
        }
        if is_trusted_execution_path(&prepared) {
            None
        } else {
            Some("Untrusted execution path")
        }
    }

    /// Hive signature and version only. Inventory bytes are not guessed.
    #[cfg(any(windows, test))]
    pub(crate) fn amcache_header_note(bytes: &[u8]) -> String {
        if bytes.len() < 0x1C || &bytes[..4] != b"regf" {
            return "Amcache ERROR: unknown header.".to_string();
        }
        let major = u32::from_le_bytes(bytes[0x14..0x18].try_into().unwrap());
        let minor = u32::from_le_bytes(bytes[0x18..0x1C].try_into().unwrap());
        if major == 1 && (3..=6).contains(&minor) {
            format!(
                "Amcache ERROR: hive header regf {major}.{minor}; inventory layout is not parsed."
            )
        } else {
            format!("Amcache ERROR: unknown hive version {major}.{minor}.")
        }
    }
}

/// What the first bytes of a `.pf` file are.
#[cfg(any(windows, test))]
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum PrefetchRead {
    Header {
        name: String,
        version: u32,
        run_count: Option<u32>,
    },
    Compressed {
        name: String,
    },
    NotPrefetch,
}

#[cfg(windows)]
struct Survey {
    message: String,
    score: u8,
    readable: bool,
}

#[cfg(windows)]
fn perform_scan(shim_file: Option<Result<Vec<u8>, String>>) -> Survey {
    let prefetch = read_prefetch();
    let shim = match shim_file {
        Some(Err(err)) => Err(err),
        Some(Ok(bytes)) => match crate::core::OfflineHive::parse(&bytes) {
            Ok(hive) => {
                let matches = hive.find_keys_by_suffix(&["Session Manager\\AppCompatCache"]);
                let mut found_shim = None;
                for (_k, values) in matches {
                    for v in values {
                        if v.name.eq_ignore_ascii_case("AppCompatCache") {
                            let (paths, paths_capped) =
                                ExecutionScout::extract_utf16_paths(&v.raw_data);
                            found_shim = Some(ShimList {
                                paths,
                                paths_capped,
                                truncated: false,
                            });
                            break;
                        }
                    }
                    if found_shim.is_some() {
                        break;
                    }
                }
                found_shim
                    .ok_or_else(|| "AppCompatCache key was not found in offline hive".to_string())
            }
            Err(e) => Err(format!("offline hive error: {e}")),
        },
        None => read_shimcache(),
    };
    let amcache = read_amcache_note();
    let readable = prefetch.is_ok() || shim.is_ok();

    let mut findings = Vec::new();
    let mut finding_overflow = false;
    let mut shim_note = String::new();
    if let Ok(shim) = &shim {
        for path in &shim.paths {
            if ExecutionScout::execution_path_reason(path).is_none() {
                continue;
            }
            if findings.len() as u32 >= FINDING_CAP {
                finding_overflow = true;
                continue;
            }
            findings.push(format!(
                "{} [Untrusted execution path]",
                prepare_execution_path(path)
            ));
        }
        let trunc = if shim.truncated {
            " Value exceeds the size cap.".to_string()
        } else if shim.paths_capped {
            format!(" Path list capped at {PATH_CAP}.")
        } else {
            String::new()
        };
        shim_note = format!("Shimcache {} paths.{trunc}", shim.paths.len());
    }

    let prefetch_note = match &prefetch {
        Ok(list) => {
            let body = if list.shown.is_empty() {
                "none parsed".to_string()
            } else {
                list.shown.join(" | ")
            };
            let trunc = if list.truncated {
                format!(" Prefetch list truncated at {PREFETCH_FILE_CAP}.")
            } else {
                String::new()
            };
            format!("Prefetch {} files: {body}.{trunc}", list.shown.len())
        }
        Err(err) => format!("Prefetch ERROR: {err}"),
    };
    let shim_note = match &shim {
        Ok(_) => shim_note,
        Err(err) => format!("Shimcache ERROR: {err}"),
    };
    let cap_note = if finding_overflow {
        format!(" Findings capped at {FINDING_CAP}.")
    } else {
        String::new()
    };
    let finding_note = if findings.is_empty() {
        "No untrusted execution paths.".to_string()
    } else {
        format!(
            "Found {} untrusted execution paths: {}.",
            findings.len(),
            findings.join(" | ")
        )
    };
    let score = if readable {
        ExecutionScout::score_execution(findings.len() as u32 + u32::from(finding_overflow))
    } else {
        0
    };
    Survey {
        message: format!("{prefetch_note} {shim_note} {amcache} {finding_note}{cap_note}"),
        score,
        readable,
    }
}

#[cfg(windows)]
struct PrefetchList {
    shown: Vec<String>,
    truncated: bool,
}

#[cfg(windows)]
fn read_prefetch() -> Result<PrefetchList, String> {
    let entries = std::fs::read_dir(r"C:\Windows\Prefetch").map_err(|err| err.to_string())?;
    let mut shown = Vec::new();
    let mut seen = 0usize;
    let mut truncated = false;
    for entry in entries.flatten() {
        let file_name = entry.file_name().to_string_lossy().to_string();
        if !file_name.to_lowercase().ends_with(".pf") {
            continue;
        }
        if seen >= PREFETCH_FILE_CAP {
            truncated = true;
            break;
        }
        seen += 1;
        let mut file = match File::open(entry.path()) {
            Ok(file) => file,
            Err(_) => continue,
        };
        let mut buf = Vec::new();
        let _ = (&mut file).take(PREFETCH_MAX_BYTES).read_to_end(&mut buf);
        if let Some(line) =
            ExecutionScout::format_prefetch(&ExecutionScout::parse_prefetch(&buf, &file_name))
        {
            shown.push(line);
        }
    }
    Ok(PrefetchList { shown, truncated })
}

/// Decompresses Windows 10/11 MAM-compressed prefetch data using ntdll!RtlDecompressBuffer.
#[cfg(windows)]
pub(crate) fn decompress_mam(bytes: &[u8]) -> Option<Vec<u8>> {
    if bytes.len() < 8 {
        return None;
    }
    let uncompressed_size = u32::from_le_bytes(bytes[4..8].try_into().ok()?) as usize;
    if uncompressed_size == 0 || uncompressed_size > 1024 * 1024 {
        return None;
    }
    let mut decompressed = vec![0u8; uncompressed_size];
    unsafe {
        use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
        use windows::core::{s, w};
        let ntdll = GetModuleHandleW(w!("ntdll.dll")).ok()?;
        let symbol = GetProcAddress(ntdll, s!("RtlDecompressBuffer"))?;
        type RtlDecompressBufferFn =
            unsafe extern "system" fn(
                u16,
                *mut u8,
                u32,
                *const u8,
                u32,
                *mut u32,
            ) -> windows::Win32::Foundation::NTSTATUS;
        let rtl_decompress: RtlDecompressBufferFn = std::mem::transmute(symbol);
        let mut final_size = 0u32;
        // COMPRESSION_FORMAT_XPRESS_HUFF = 4
        let status = rtl_decompress(
            4,
            decompressed.as_mut_ptr(),
            uncompressed_size as u32,
            bytes[8..].as_ptr(),
            (bytes.len() - 8) as u32,
            &mut final_size,
        );
        if status.0 == 0 && final_size > 0 {
            decompressed.truncate(final_size as usize);
            Some(decompressed)
        } else {
            None
        }
    }
}

#[cfg(not(windows))]
#[allow(dead_code)]
pub(crate) fn decompress_mam(_bytes: &[u8]) -> Option<Vec<u8>> {
    None
}

#[cfg(windows)]
struct ShimList {
    paths: Vec<String>,
    paths_capped: bool,
    truncated: bool,
}

#[cfg(windows)]
fn read_shimcache() -> Result<ShimList, String> {
    unsafe {
        let mut key = HKEY::default();
        let opened = RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            w!(r"SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache"),
            Some(0),
            KEY_READ | KEY_WOW64_64KEY,
            &mut key,
        );
        if opened.is_err() {
            return Err(OutriderError::AccessDenied.to_string());
        }
        let mut size = 0u32;
        let _ = RegQueryValueExW(key, w!("AppCompatCache"), None, None, None, Some(&mut size));
        if size == 0 {
            let _ = RegCloseKey(key);
            return Ok(ShimList {
                paths: Vec::new(),
                paths_capped: false,
                truncated: false,
            });
        }
        if size > SHIM_CAP {
            let _ = RegCloseKey(key);
            return Ok(ShimList {
                paths: Vec::new(),
                paths_capped: false,
                truncated: true,
            });
        }
        let mut buffer = vec![0u8; size as usize];
        let mut kind = REG_VALUE_TYPE::default();
        let mut got = size;
        let result = RegQueryValueExW(
            key,
            w!("AppCompatCache"),
            None,
            Some(&mut kind),
            Some(buffer.as_mut_ptr()),
            Some(&mut got),
        );
        let _ = RegCloseKey(key);
        if result.is_err() || kind != REG_BINARY {
            return Err("AppCompatCache was not a readable binary value.".into());
        }
        buffer.truncate(got as usize);
        let (paths, paths_capped) = ExecutionScout::extract_utf16_paths(&buffer);
        Ok(ShimList {
            paths,
            paths_capped,
            truncated: false,
        })
    }
}

#[cfg(windows)]
fn read_amcache_note() -> String {
    let mut file = match File::open(r"C:\Windows\AppCompat\Programs\Amcache.hve") {
        Ok(file) => file,
        Err(err) => return amcache_io_note(&err),
    };
    let mut buf = [0u8; 512];
    match file.read(&mut buf) {
        Ok(0) => "Amcache ERROR: unknown header.".to_string(),
        Ok(n) => ExecutionScout::amcache_header_note(&buf[..n]),
        Err(err) => amcache_io_note(&err),
    }
}

#[cfg(windows)]
fn amcache_io_note(err: &std::io::Error) -> String {
    let locked = err.kind() == std::io::ErrorKind::PermissionDenied
        || matches!(err.raw_os_error(), Some(5) | Some(32));
    if err.kind() == std::io::ErrorKind::NotFound {
        "Amcache ERROR: hive is absent.".to_string()
    } else if locked {
        "Amcache ERROR: hive is locked.".to_string()
    } else {
        format!("Amcache ERROR: {err}")
    }
}

#[cfg(any(windows, test))]
fn run_count_at(version: u32, bytes: &[u8]) -> Option<u32> {
    let offset = match version {
        17 => 84 + 60,
        23 => 84 + 68,
        26 => 84 + 124,
        30 | 31 => {
            let metrics = u32::from_le_bytes(bytes.get(84..88)?.try_into().ok()?);
            match metrics {
                0x130 => 84 + 124,
                0x128 => 84 + 116,
                _ => return None,
            }
        }
        _ => return None,
    };
    let raw = bytes.get(offset..offset + 4)?;
    Some(u32::from_le_bytes(raw.try_into().ok()?))
}

#[cfg(any(windows, test))]
fn header_executable_name(bytes: &[u8]) -> Option<String> {
    let raw = bytes.get(16..76)?;
    let units: Vec<u16> = raw
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .take_while(|unit| *unit != 0)
        .collect();
    let name = String::from_utf16_lossy(&units).trim().to_string();
    if name.is_empty() { None } else { Some(name) }
}

#[cfg(any(windows, test))]
fn name_from_prefetch_file(file_name: &str) -> String {
    let stem = file_name.rsplit(['\\', '/']).next().unwrap_or(file_name);
    let stem = stem
        .strip_suffix(".pf")
        .or_else(|| stem.strip_suffix(".PF"))
        .unwrap_or(stem);
    if let Some((name, hash)) = stem.rsplit_once('-')
        && hash.len() == 8
        && hash.chars().all(|ch| ch.is_ascii_hexdigit())
        && !name.is_empty()
    {
        return name.to_string();
    }
    stem.to_string()
}

#[cfg(any(windows, test))]
fn is_trusted_execution_path(prepared: &str) -> bool {
    if PathWhitelist::is_trusted_app_path(prepared) {
        return true;
    }
    // Windows Feature Update / Setup temporary staging (`C:\$Windows.~BT\Sources\...`)
    if prepared.contains(r":\$windows.~bt\sources\") {
        return true;
    }
    // Standard per-user Microsoft OneDrive installation under `%LOCALAPPDATA%\Microsoft\OneDrive\`
    if prepared.starts_with(r"c:\users\")
        && prepared.contains(r"\appdata\local\microsoft\onedrive\")
    {
        return true;
    }
    false
}

#[cfg(any(windows, test))]
fn prepare_execution_path(path: &str) -> String {
    let mut lower = first_path_token(path).replace('/', "\\").to_lowercase();
    if let Some(rest) = lower.strip_prefix(r"\??\") {
        lower = rest.to_string();
    }
    if let Some(rest) = lower.strip_prefix(r"\\?\") {
        lower = rest.to_string();
    }
    if let Some(rest) = lower.strip_prefix(r"\systemroot\") {
        lower = format!(r"c:\windows\{rest}");
    }
    if lower.starts_with(r"system32\") || lower.starts_with(r"syswow64\") {
        lower = format!(r"c:\windows\{lower}");
    }
    if let Some(rest) = strip_volume_prefix(&lower) {
        lower = format!("c:{rest}");
    }
    if lower.starts_with(r"\windows\") || lower.starts_with(r"\program files") {
        lower = format!("c:{lower}");
    }
    lower
}

#[cfg(any(windows, test))]
fn first_path_token(path: &str) -> String {
    let trimmed = path.trim().trim_matches('"');
    let lower = trimmed.to_lowercase();
    for extension in [
        ".exe", ".dll", ".sys", ".ocx", ".scr", ".com", ".bat", ".cmd", ".ps1", ".msi",
    ] {
        if let Some(index) = lower.find(extension) {
            let end = index + extension.len();
            let boundary = end == trimmed.len()
                || trimmed
                    .as_bytes()
                    .get(end)
                    .is_some_and(|byte| *byte == b' ' || *byte == b'"');
            if boundary {
                return trimmed[..end].to_string();
            }
        }
    }
    trimmed.to_string()
}

#[cfg(any(windows, test))]
fn strip_volume_prefix(path: &str) -> Option<&str> {
    let rest = path.strip_prefix(r"\device\harddiskvolume")?;
    let after = rest.trim_start_matches(|ch: char| ch.is_ascii_digit());
    if after == rest || !after.starts_with('\\') {
        None
    } else {
        Some(after)
    }
}

#[cfg(any(windows, test))]
fn path_at(blob: &[u8], start: usize) -> Option<(String, usize)> {
    if start + 6 > blob.len() {
        return None;
    }
    let first = utf16_unit(blob, start)?;
    let second = utf16_unit(blob, start + 2)?;
    let third = utf16_unit(blob, start + 4)?;
    let drive = is_ascii_letter(first) && second == u16::from(b':') && third == u16::from(b'\\');
    let rooted = first == u16::from(b'\\')
        && (second == u16::from(b'\\')
            || second == u16::from(b'?')
            || second == u16::from(b'D')
            || second == u16::from(b'd')
            || second == u16::from(b'S')
            || second == u16::from(b's'));
    if !drive && !rooted {
        return None;
    }
    let mut chars = Vec::new();
    let mut offset = start;
    while offset + 1 < blob.len() && chars.len() < MAX_PATH_CHARS {
        let unit = utf16_unit(blob, offset)?;
        if unit == 0 || !is_path_char(unit) {
            break;
        }
        chars.push(char::from_u32(u32::from(unit))?);
        offset += 2;
    }
    if chars.len() == MAX_PATH_CHARS || chars.len() < 8 {
        return None;
    }
    let path: String = chars.into_iter().collect();
    let final_component = path.rsplit('\\').next().unwrap_or("");
    if !final_component.contains('.') {
        return None;
    }
    let lower = path.to_lowercase();
    if lower.starts_with('\\')
        && !lower.starts_with(r"\??\")
        && !lower.starts_with(r"\\")
        && !lower.starts_with(r"\device\")
        && !lower.starts_with(r"\systemroot\")
    {
        return None;
    }
    let next = if offset + 1 < blob.len() && utf16_unit(blob, offset) == Some(0) {
        offset + 2
    } else {
        offset
    };
    if next <= start {
        None
    } else {
        Some((path, next))
    }
}

#[cfg(any(windows, test))]
fn utf16_unit(blob: &[u8], offset: usize) -> Option<u16> {
    let raw = blob.get(offset..offset + 2)?;
    Some(u16::from_le_bytes([raw[0], raw[1]]))
}

#[cfg(any(windows, test))]
fn is_ascii_letter(unit: u16) -> bool {
    matches!(unit, 0x41..=0x5A | 0x61..=0x7A)
}

#[cfg(any(windows, test))]
fn is_path_char(unit: u16) -> bool {
    if unit >= 128 {
        return false;
    }
    let ch = unit as u8 as char;
    ch.is_ascii_alphanumeric()
        || matches!(
            ch,
            ' ' | '\\'
                | ':'
                | '.'
                | '_'
                | '-'
                | '('
                | ')'
                | '+'
                | ','
                | '['
                | ']'
                | '\''
                | '@'
                | '$'
                | '~'
                | '&'
                | '{'
                | '}'
                | '^'
                | '%'
                | '!'
                | '#'
        )
}

#[cfg(test)]
mod tests {
    use super::{ExecutionScout, PrefetchRead};

    fn utf16_bytes(text: &str) -> Vec<u8> {
        text.encode_utf16()
            .flat_map(|unit| unit.to_le_bytes())
            .collect()
    }

    fn scca(
        version: u32,
        name: &str,
        metrics_offset: Option<u32>,
        run_at: usize,
        runs: u32,
    ) -> Vec<u8> {
        let mut bytes = vec![0u8; 256];
        bytes[..4].copy_from_slice(&version.to_le_bytes());
        bytes[4..8].copy_from_slice(b"SCCA");
        let wide: Vec<u8> = utf16_bytes(name);
        let copy = wide.len().min(58);
        bytes[16..16 + copy].copy_from_slice(&wide[..copy]);
        if let Some(metrics) = metrics_offset {
            bytes[84..88].copy_from_slice(&metrics.to_le_bytes());
        }
        bytes[run_at..run_at + 4].copy_from_slice(&runs.to_le_bytes());
        bytes
    }

    #[test]
    fn prefetch_headers_expose_the_run_count_and_do_not_guess() {
        let xp = scca(17, "EVIL.EXE", None, 144, 4);
        assert_eq!(
            ExecutionScout::parse_prefetch(&xp, "OTHER.EXE-AAAAAAAA.pf"),
            PrefetchRead::Header {
                name: "EVIL.EXE".into(),
                version: 17,
                run_count: Some(4),
            }
        );

        let win7 = scca(23, "NOTEPAD.EXE", None, 152, 9);
        match ExecutionScout::parse_prefetch(&win7, "NOTEPAD.EXE-11223344.pf") {
            PrefetchRead::Header {
                run_count: Some(9),
                version: 23,
                ..
            } => {}
            other => panic!("win7 header parsed as {other:?}"),
        }

        let win8 = scca(26, "CMD.EXE", None, 208, 2);
        match ExecutionScout::parse_prefetch(&win8, "CMD.EXE-AABBCCDD.pf") {
            PrefetchRead::Header {
                run_count: Some(2),
                version: 26,
                ..
            } => {}
            other => panic!("win8 header parsed as {other:?}"),
        }

        let win10 = scca(30, "POWERSHELL.EXE", Some(0x128), 200, 11);
        match ExecutionScout::parse_prefetch(&win10, "POWERSHELL.EXE-01020304.pf") {
            PrefetchRead::Header {
                run_count: Some(11),
                version: 30,
                ..
            } => {}
            other => panic!("win10 variant 2 parsed as {other:?}"),
        }

        let win10_v1 = scca(30, "A.EXE", Some(0x130), 208, 6);
        match ExecutionScout::parse_prefetch(&win10_v1, "A.EXE-DEADBEEF.pf") {
            PrefetchRead::Header {
                run_count: Some(6), ..
            } => {}
            other => panic!("win10 variant 1 parsed as {other:?}"),
        }

        let win11 = scca(31, "B.EXE", Some(0x128), 200, 3);
        match ExecutionScout::parse_prefetch(&win11, "B.EXE-CAFEBABE.pf") {
            PrefetchRead::Header {
                run_count: Some(3),
                version: 31,
                ..
            } => {}
            other => panic!("win11 header parsed as {other:?}"),
        }

        let unknown_layout = scca(30, "C.EXE", Some(0x111), 200, 99);
        match ExecutionScout::parse_prefetch(&unknown_layout, "C.EXE-ABCDEF01.pf") {
            PrefetchRead::Header {
                run_count: None,
                name,
                ..
            } => assert_eq!(name, "C.EXE"),
            other => panic!("unknown layout parsed as {other:?}"),
        }

        let mut mam = b"MAM\x04".to_vec();
        mam.extend_from_slice(&[0u8; 32]);
        assert_eq!(
            ExecutionScout::parse_prefetch(&mam, r"C:\Windows\Prefetch\EVIL.EXE-ABCDEF12.pf"),
            PrefetchRead::Compressed {
                name: "EVIL.EXE".into()
            }
        );
        assert_eq!(
            ExecutionScout::format_prefetch(&ExecutionScout::parse_prefetch(
                &mam,
                "EVIL.EXE-ABCDEF12.pf"
            )),
            Some("EVIL.EXE compressed".into())
        );
        assert_eq!(
            ExecutionScout::parse_prefetch(b"not a prefetch", "X.pf"),
            PrefetchRead::NotPrefetch
        );
    }

    #[test]
    fn shimcache_paths_score_only_outside_the_allowlist() {
        let mut blob = utf16_bytes(r"C:\Windows\System32\notepad.exe");
        blob.extend_from_slice(&[0, 0]);
        blob.extend(utf16_bytes(r"C:\Users\Public\evil.exe"));
        blob.extend_from_slice(&[0, 0]);
        blob.extend(utf16_bytes(
            r"\Device\HarddiskVolume2\Windows\System32\svchost.exe",
        ));
        blob.extend_from_slice(&[0, 0]);
        blob.extend(utf16_bytes(
            r"\Device\HarddiskVolume2\Users\Public\dropped.exe",
        ));
        blob.extend_from_slice(&[0, 0]);
        blob.extend(utf16_bytes(r"\SystemRoot\System32\cmd.exe"));
        blob.extend_from_slice(&[0, 0]);
        blob.extend(utf16_bytes(r"C:\Windows\Temp\svc.exe"));

        let (paths, capped) = ExecutionScout::extract_utf16_paths(&blob);
        assert!(!capped);
        assert!(
            paths
                .iter()
                .any(|path| path.eq_ignore_ascii_case(r"C:\Users\Public\evil.exe"))
        );
        assert!(
            ExecutionScout::execution_path_reason(r"C:\Windows\System32\notepad.exe").is_none()
        );
        assert!(ExecutionScout::execution_path_reason(r"\SystemRoot\System32\cmd.exe").is_none());
        assert!(
            ExecutionScout::execution_path_reason(
                r"\Device\HarddiskVolume2\Windows\System32\svchost.exe"
            )
            .is_none()
        );
        assert!(
            ExecutionScout::execution_path_reason(
                r"C:\Users\vboxuser\AppData\Local\Microsoft\OneDrive\OneDrive.exe"
            )
            .is_none()
        );
        assert!(
            ExecutionScout::execution_path_reason(r"C:\$WINDOWS.~BT\Sources\SetupPlatform.exe")
                .is_none()
        );
        assert_eq!(
            ExecutionScout::execution_path_reason(r"C:\Users\Public\evil.exe"),
            Some("Untrusted execution path")
        );
        assert_eq!(
            ExecutionScout::execution_path_reason(r"C:\Windows\Temp\svc.exe"),
            Some("Untrusted execution path")
        );
        assert_eq!(
            ExecutionScout::execution_path_reason(
                r"\Device\HarddiskVolume2\Users\Public\dropped.exe"
            ),
            Some("Untrusted execution path")
        );
        assert!(ExecutionScout::execution_path_reason("").is_none());
        assert_eq!(ExecutionScout::score_execution(1), 15);
        assert_eq!(ExecutionScout::score_execution(100), 75);
        assert!(ExecutionScout::score_execution(100) < 90);
    }

    #[test]
    fn the_module_weight_stays_under_the_host_floor() {
        assert_eq!(
            crate::core::sentinel_sync::sweep_weight("Execution Scout"),
            0.7
        );
        assert!(crate::core::sentinel_sync::sweep_weight("Execution Scout") < 0.8);
    }

    #[test]
    fn short_prefetch_and_a_blob_without_a_path_are_not_findings() {
        assert_eq!(
            ExecutionScout::parse_prefetch(b"SCCA", "X.pf"),
            PrefetchRead::NotPrefetch
        );
        assert_eq!(
            ExecutionScout::parse_prefetch(&[0, 1, 2], "X.pf"),
            PrefetchRead::NotPrefetch
        );
        let (paths, capped) = ExecutionScout::extract_utf16_paths(b"no-utf16-path");
        assert!(paths.is_empty());
        assert!(!capped);
        assert_eq!(
            ExecutionScout::amcache_header_note(&[1, 2, 3]),
            "Amcache ERROR: unknown header."
        );
    }

    #[test]
    fn amcache_unknown_headers_stay_errors() {
        assert_eq!(
            ExecutionScout::amcache_header_note(b"nope"),
            "Amcache ERROR: unknown header."
        );
        let mut hive = vec![0u8; 0x20];
        hive[..4].copy_from_slice(b"regf");
        hive[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
        hive[0x18..0x1C].copy_from_slice(&5u32.to_le_bytes());
        assert_eq!(
            ExecutionScout::amcache_header_note(&hive),
            "Amcache ERROR: hive header regf 1.5; inventory layout is not parsed."
        );
        hive[0x14..0x18].copy_from_slice(&9u32.to_le_bytes());
        hive[0x18..0x1C].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            ExecutionScout::amcache_header_note(&hive),
            "Amcache ERROR: unknown hive version 9.0."
        );
    }

    #[test]
    fn format_prefetch_and_path_normalization_variants() {
        use super::{name_from_prefetch_file, prepare_execution_path, strip_volume_prefix};
        assert_eq!(
            ExecutionScout::format_prefetch(&PrefetchRead::Header {
                name: "EVIL.EXE".into(),
                version: 30,
                run_count: Some(5),
            }),
            Some("EVIL.EXE runs=5".into())
        );
        assert_eq!(
            ExecutionScout::format_prefetch(&PrefetchRead::Header {
                name: "EVIL.EXE".into(),
                version: 30,
                run_count: None,
            }),
            Some("EVIL.EXE runs=unread".into())
        );
        assert_eq!(
            ExecutionScout::format_prefetch(&PrefetchRead::Compressed {
                name: "COMP.EXE".into(),
            }),
            Some("COMP.EXE compressed".into())
        );
        assert_eq!(
            ExecutionScout::format_prefetch(&PrefetchRead::NotPrefetch),
            None
        );

        assert_eq!(name_from_prefetch_file("CMD.EXE-087B4001.pf"), "CMD.EXE");
        assert_eq!(name_from_prefetch_file("CUSTOM.PF"), "CUSTOM");

        assert_eq!(
            prepare_execution_path(r#""\??\C:\Users\Public\beacon.exe" --arg"#),
            r"c:\users\public\beacon.exe"
        );
        assert_eq!(
            prepare_execution_path(r"\\?\system32\cmd.exe"),
            r"c:\windows\system32\cmd.exe"
        );
        assert_eq!(
            prepare_execution_path(r"\SystemRoot\System32\svchost.exe"),
            r"c:\windows\system32\svchost.exe"
        );
        assert_eq!(
            prepare_execution_path(r"\Device\HarddiskVolume2\Windows\explorer.exe"),
            r"c:\windows\explorer.exe"
        );
        assert_eq!(
            prepare_execution_path(r"\Program Files\App\tool.exe"),
            r"c:\program files\app\tool.exe"
        );
        assert_eq!(strip_volume_prefix(r"\device\harddiskvolume\bad"), None);
    }
}
