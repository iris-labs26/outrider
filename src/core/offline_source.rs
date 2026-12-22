//! Read-only files the operator named. Live APIs stay the default.
//!
//! A reparse point is refused unless that same path was also passed to
//! `--follow`. A file over the byte cap is not read. This module does not
//! mount a volume and does not shell out.

use std::fs;
use std::path::Path;

/// Largest hive or event export this sweep will hold.
pub const OFFLINE_BYTE_CAP: u64 = 32 * 1024 * 1024;

/// Reads `path` when it is a regular file at or under `cap`.
///
/// `follow` permits a symlink or, on Windows, another reparse point.
pub fn read_capped(path: &str, follow: bool) -> Result<Vec<u8>, String> {
    read_capped_limit(path, follow, OFFLINE_BYTE_CAP)
}

/// Same rules as [`read_capped`], with the caller’s byte cap.
///
/// A reparse point needs `follow`. A directory, a missing path, and a file
/// over `cap` are errors. This function does not write the file.
pub fn read_capped_limit(path: &str, follow: bool, cap: u64) -> Result<Vec<u8>, String> {
    let link_meta = fs::symlink_metadata(path).map_err(|err| err.to_string())?;
    let reparse = link_meta.file_type().is_symlink() || windows_reparse(path);
    if reparse && !follow {
        return Err("reparse point refused".to_string());
    }
    let meta = if reparse {
        fs::metadata(path).map_err(|err| err.to_string())?
    } else {
        link_meta
    };
    if meta.is_dir() {
        return Err("path is a directory".to_string());
    }
    if meta.len() > cap {
        return Err("file exceeds the byte cap".to_string());
    }
    fs::read(Path::new(path)).map_err(|err| err.to_string())
}

/// True when `path` is one of the paths the operator passed to `--follow`.
pub fn path_is_followed(path: &str, follow: &[String]) -> bool {
    let wanted = fold_operator_path(path);
    follow.iter().any(|item| fold_operator_path(item) == wanted)
}

/// `regf` is recognized. The key tree is not guessed.
#[allow(dead_code)]
pub fn hive_layout_error(bytes: &[u8]) -> String {
    if bytes.len() < 4 || &bytes[..4] != b"regf" {
        "unknown hive header".to_string()
    } else {
        "hive key layout is not parsed".to_string()
    }
}

fn fold_operator_path(path: &str) -> String {
    path.replace('/', "\\").to_lowercase()
}

#[cfg(windows)]
fn windows_reparse(path: &str) -> bool {
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_REPARSE_POINT, GetFileAttributesW};
    use windows::core::PCWSTR;

    let wide: Vec<u16> = std::ffi::OsStr::new(path)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let attrs = unsafe { GetFileAttributesW(PCWSTR(wide.as_ptr())) };
    attrs != u32::MAX && attrs & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
}

#[cfg(not(windows))]
fn windows_reparse(_path: &str) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::{hive_layout_error, path_is_followed, read_capped_limit};
    use std::fs;
    use std::io::Write;

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("outrider-offline-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        dir.join(name)
    }

    #[test]
    fn a_reparse_point_needs_the_same_follow_path_and_the_cap_holds() {
        let real = scratch("hive.bin");
        let mut file = fs::File::create(&real).expect("create");
        file.write_all(b"regf-test").expect("write");
        let link = scratch("hive.link");
        let _ = fs::remove_file(&link);
        #[cfg(unix)]
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        #[cfg(unix)]
        {
            let link_text = link.to_string_lossy().to_string();
            let err = read_capped_limit(&link_text, false, 1024).expect_err("refused");
            assert_eq!(err, "reparse point refused");
            assert!(!path_is_followed(&link_text, &["other".into()]));
            assert!(path_is_followed(
                &link_text,
                &[link_text.replace('\\', "/")]
            ));
            assert!(read_capped_limit(&link_text, true, 1024).is_ok());
        }
        let real_text = real.to_string_lossy().to_string();
        let err = read_capped_limit(&real_text, false, 4).expect_err("cap");
        assert_eq!(err, "file exceeds the byte cap");
        let _ = fs::remove_file(&real);
        let _ = fs::remove_file(&link);
    }

    #[test]
    fn an_empty_path_a_missed_follow_list_and_a_zero_cap_fail() {
        let err = read_capped_limit("", false, 0).expect_err("empty path");
        assert!(!err.is_empty());
        assert!(!path_is_followed(
            r"C:\copy\SYSTEM",
            &[r"D:\other\SYSTEM".into()]
        ));

        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("hive.bin");
        fs::write(&file, b"regf").expect("write");
        let text = file.to_string_lossy().to_string();
        let err = read_capped_limit(&text, false, 0).expect_err("cap");
        assert_eq!(err, "file exceeds the byte cap");
    }

    #[test]
    fn hive_headers_are_not_guessed() {
        assert_eq!(hive_layout_error(b"nope"), "unknown hive header");
        assert_eq!(
            hive_layout_error(b"regf...."),
            "hive key layout is not parsed"
        );
    }
}
