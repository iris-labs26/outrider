//! Join key for findings that name the same path or PID.
//!
//! One line per cluster. This is not a story engine and it does not call a model.

use std::collections::BTreeMap;

use crate::core::ModuleResult;
use crate::core::ModuleStatus;

/// How many shared keys the report keeps.
const CLUSTER_CAP: usize = 32;

/// One shared path or PID across modules.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct FindingCluster {
    /// Display id `cN` in report order. Covered by `body_sha256`.
    pub ids: Vec<String>,
    /// Shared path or PID key. At most 32 clusters are kept.
    pub path_or_pid: String,
    /// Module names that named this key.
    pub modules: Vec<String>,
    /// One display line. This is not a narrative.
    pub line: String,
}

/// Groups `Ok` rows with a score above zero that name the same path or PID.
///
/// A key seen in only one module is not a cluster. Path keys use the same
/// slash, case, `\??\`, and `\SystemRoot` rules as the driver and registry
/// checks. An unresolved `\Device\HarddiskVolumeN` path is left as written.
pub fn build_clusters(results: &[ModuleResult]) -> Vec<FindingCluster> {
    let mut grouped: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for result in results {
        if result.status != ModuleStatus::Ok || result.score == 0 {
            continue;
        }
        let mut seen = Vec::new();
        for key in cluster_keys(&result.message) {
            if seen.iter().any(|prior: &String| prior == &key) {
                continue;
            }
            seen.push(key.clone());
            grouped.entry(key).or_default().push(result.name.clone());
        }
    }

    let mut clusters = Vec::new();
    for (key, mut modules) in grouped {
        modules.sort();
        modules.dedup();
        if modules.len() < 2 {
            continue;
        }
        if clusters.len() >= CLUSTER_CAP {
            break;
        }
        let id = format!("c{}", clusters.len() + 1);
        let line = format!("{} modules referenced `{key}`", modules.len());
        clusters.push(FindingCluster {
            ids: vec![id],
            path_or_pid: key,
            modules,
            line,
        });
    }
    clusters
}

/// Normalized path and `pid:N` keys mentioned in one module message.
pub fn cluster_keys(message: &str) -> Vec<String> {
    let mut keys = Vec::new();
    let mut index = 0;
    while index < message.len() {
        if let Some((key, next)) = pid_at(message, index)
            .or_else(|| path_at(message, index))
            .filter(|(_, next)| *next > index)
        {
            if !keys.iter().any(|prior: &String| prior == &key) {
                keys.push(key);
            }
            index = next;
            continue;
        }
        index += message[index..]
            .chars()
            .next()
            .map(|ch| ch.len_utf8())
            .unwrap_or(1);
    }
    keys
}

fn pid_at(message: &str, index: usize) -> Option<(String, usize)> {
    let rest = message.get(index..)?;
    let boundary = index == 0
        || message[..index]
            .chars()
            .next_back()
            .is_some_and(|ch| !ch.is_ascii_alphanumeric());
    if !boundary {
        return None;
    }
    let rest_bytes = rest.as_bytes();
    if !rest_bytes
        .get(..3)
        .is_some_and(|b| b.eq_ignore_ascii_case(b"pid"))
    {
        return None;
    }
    let after_pid = rest.as_bytes().get(3).copied()?;
    if after_pid.is_ascii_alphanumeric() {
        return None;
    }
    let digits = rest[3..].trim_start();
    let number: String = digits
        .chars()
        .take_while(|ch| ch.is_ascii_digit())
        .collect();
    if number.is_empty() {
        return None;
    }
    let consumed = rest.len() - digits.len() + number.len();
    Some((format!("pid:{number}"), index + consumed))
}

fn path_at(message: &str, index: usize) -> Option<(String, usize)> {
    let rest = message.get(index..)?;
    let lower = rest.to_ascii_lowercase();
    let marker_len = if drive_prefix(&lower) {
        3
    } else if lower.starts_with(r"\\?\") || lower.starts_with(r"\??\") {
        4
    } else if lower.starts_with(r"\systemroot\") {
        12
    } else if lower.starts_with(r"\device\harddiskvolume") {
        22
    } else if lower.starts_with(r"\windows\") {
        9
    } else {
        return None;
    };
    let raw: String = rest.chars().take_while(|ch| is_path_char(*ch)).collect();
    if raw.len() < marker_len || !raw.contains('\\') && !raw.contains('/') {
        return None;
    }
    let key = normalize_cluster_path(&raw);
    if key.is_empty() {
        return None;
    }
    Some((key, index + raw.len()))
}

fn drive_prefix(lower: &str) -> bool {
    let bytes = lower.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

fn is_path_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric()
        || matches!(
            ch,
            ' ' | '\\'
                | '/'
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

/// Directory and device rules shared with the driver and registry path checks.
pub fn normalize_cluster_path(path: &str) -> String {
    let token = executable_token(path);
    let mut normalized = token
        .trim()
        .trim_matches('"')
        .replace('/', "\\")
        .to_lowercase();
    if let Some(rest) = normalized.strip_prefix(r"\\?\") {
        normalized = rest.to_string();
    }
    if let Some(rest) = normalized.strip_prefix(r"\??\") {
        normalized = rest.to_string();
    }
    if let Some(rest) = normalized.strip_prefix(r"\systemroot\") {
        normalized = format!(r"c:\windows\{rest}");
    }
    if normalized.starts_with(r"\windows\") {
        normalized = format!("c:{normalized}");
    }
    normalized
}

fn executable_token(value: &str) -> String {
    let value = value.trim().trim_matches('"');
    let lower = value.to_lowercase();
    for extension in [".exe", ".dll", ".sys", ".ocx"] {
        if let Some(index) = lower.find(extension) {
            let end = index + extension.len();
            let boundary = end == value.len()
                || value
                    .as_bytes()
                    .get(end)
                    .is_some_and(|byte| *byte == b' ' || *byte == b'"' || *byte == b'|');
            if boundary && let Some(slice) = value.get(..end) {
                return slice.to_string();
            }
        }
    }
    value.to_string()
}

#[cfg(test)]
mod tests {
    use super::build_clusters;
    use crate::core::{ModuleResult, ModuleStatus};

    fn row(name: &str, message: &str, score: u8, status: ModuleStatus) -> ModuleResult {
        ModuleResult {
            name: name.into(),
            message: message.into(),
            score,
            weight: 0.7,
            status,
        }
    }

    #[test]
    fn shared_paths_and_pids_cluster_and_lone_mentions_do_not() {
        let results = vec![
            row(
                "Registry Scout",
                r"Run key C:\Users\Public\a.exe",
                15,
                ModuleStatus::Ok,
            ),
            row(
                "BITS Phantom",
                r"unsigned job c:/users/public/a.exe extra",
                20,
                ModuleStatus::Ok,
            ),
            row(
                "Service Scout",
                r"\SystemRoot\System32\cmd.exe",
                15,
                ModuleStatus::Ok,
            ),
            row(
                "Driver Scout",
                r"c:\windows\system32\cmd.exe",
                15,
                ModuleStatus::Ok,
            ),
            row("RWX Hunter", r"pid 88 explorer.exe", 21, ModuleStatus::Ok),
            row("Lineage Scout", r"pid 88 parent 4", 15, ModuleStatus::Ok),
            row(
                "Token Scout",
                r"C:\Users\Public\only.exe",
                10,
                ModuleStatus::Ok,
            ),
            row("Pipe Audit", r"C:\Users\Public\a.exe", 0, ModuleStatus::Ok),
            row(
                "Task Triage",
                r"\Device\HarddiskVolume2\Windows\System32\cmd.exe",
                15,
                ModuleStatus::Ok,
            ),
        ];
        let clusters = build_clusters(&results);
        let public = clusters
            .iter()
            .find(|cluster| cluster.path_or_pid == r"c:\users\public\a.exe")
            .expect("public path");
        assert_eq!(public.modules, vec!["BITS Phantom", "Registry Scout"]);
        assert_eq!(
            public.line,
            "2 modules referenced `c:\\users\\public\\a.exe`"
        );
        let cmd = clusters
            .iter()
            .find(|cluster| cluster.path_or_pid == r"c:\windows\system32\cmd.exe")
            .expect("system32");
        assert_eq!(cmd.modules, vec!["Driver Scout", "Service Scout"]);
        assert!(
            clusters
                .iter()
                .any(|cluster| cluster.path_or_pid == "pid:88")
        );
        assert!(
            !clusters
                .iter()
                .any(|cluster| cluster.path_or_pid.contains("only.exe"))
        );
        assert!(
            !clusters
                .iter()
                .any(|cluster| cluster.path_or_pid.starts_with(r"\device\harddiskvolume"))
        );
    }

    #[test]
    fn a_lone_or_repeated_key_is_not_a_cluster() {
        let results = vec![
            row("Quiet", "no path and no pid here", 15, ModuleStatus::Ok),
            row("Drive", "see drive C: only", 15, ModuleStatus::Ok),
            row(
                "Once",
                r"C:\Users\Public\once.exe and again C:\Users\Public\once.exe",
                15,
                ModuleStatus::Ok,
            ),
            row("Zero", r"C:\Users\Public\once.exe", 0, ModuleStatus::Ok),
            row(
                "Blind",
                r"C:\Users\Public\once.exe",
                15,
                ModuleStatus::Error,
            ),
        ];
        assert!(build_clusters(&results).is_empty());
    }

    #[test]
    fn multibyte_utf8_messages_do_not_panic() {
        let results = vec![
            row(
                "A",
                "日本語プロセス — C:\\Program Files\\İtest\\app.exe pid 42",
                20,
                ModuleStatus::Ok,
            ),
            row(
                "B",
                "🔒 pid 42 running — C:\\Users\\Public\\beacon.exe",
                20,
                ModuleStatus::Ok,
            ),
        ];
        let clusters = build_clusters(&results);
        assert!(clusters.iter().any(|c| c.path_or_pid == "pid:42"));
    }
}
