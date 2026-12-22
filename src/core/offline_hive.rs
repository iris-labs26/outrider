//! Native, standalone, zero-dependency offline Windows Registry Hive parser (`regf`).
//!
//! Adheres strictly to the Ghost Protocol:
//! - 100% read-only in-memory parsing with comprehensive bounds-checking.
//! - Zero external crates, zero unsafe blocks, zero shell-outs.
//! - Cross-platform: runs on Linux, macOS, and Windows.
//!
//! Format Specification:
//! - Base Block (`0x0000..0x1000`): Magic `regf`, root cell relative offset at `0x24`.
//! - Hive Bins (`hbin`): Located starting at file offset `0x1000`.
//! - Cells: Relative offset + `0x1000`. Negative 32-bit size indicates allocated cell.
//! - Cell types:
//!   - `nk`: Named key node (Key descriptor, subkey list offset, value list offset).
//!   - `vk`: Value node (Value name, data type, data length, data offset/inline).
//!   - `lf`, `lh`, `li`, `ri`: Subkey lists and indexes.

use std::collections::HashMap;

/// A parsed registry value node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HiveValue {
    pub name: String,
    pub data_type: u32,
    pub raw_data: Vec<u8>,
    pub string_data: Option<String>,
}

/// A parsed registry key node.
#[derive(Debug, Clone)]
pub struct HiveKey {
    pub name: String,
    #[allow(dead_code)]
    pub cell_offset: u32,
    pub subkeys_count: u32,
    pub subkeys_list_offset: u32,
    pub values_count: u32,
    pub values_list_offset: u32,
}

/// In-memory offline registry hive parser.
#[derive(Debug)]
pub struct OfflineHive<'a> {
    data: &'a [u8],
    root_cell_offset: u32,
}

impl<'a> OfflineHive<'a> {
    /// Validates the `regf` header and initializes the hive reader.
    pub fn parse(data: &'a [u8]) -> Result<Self, &'static str> {
        if data.len() < 0x1000 {
            return Err("hive file is smaller than base block (4096 bytes)");
        }
        if &data[0..4] != b"regf" {
            return Err("unknown hive header (expected 'regf')");
        }

        let root_cell_offset = u32::from_le_bytes([data[0x24], data[0x25], data[0x26], data[0x27]]);
        Ok(Self {
            data,
            root_cell_offset,
        })
    }

    /// Resolves the absolute slice of an allocated cell given its hive-relative offset.
    fn get_cell_payload(&self, rel_offset: u32) -> Option<&'a [u8]> {
        let abs_offset = 0x1000usize.checked_add(rel_offset as usize)?;
        if abs_offset + 4 > self.data.len() {
            return None;
        }

        let raw_size = i32::from_le_bytes([
            self.data[abs_offset],
            self.data[abs_offset + 1],
            self.data[abs_offset + 2],
            self.data[abs_offset + 3],
        ]);

        // Negative size indicates an allocated (in-use) cell.
        if raw_size >= 0 {
            return None;
        }

        let cell_size = usize::try_from(raw_size.checked_neg()?).ok()?;
        let end = abs_offset.checked_add(cell_size)?;
        if end > self.data.len() || cell_size < 4 {
            return None;
        }

        Some(&self.data[abs_offset + 4..abs_offset + cell_size])
    }

    /// Parses a Named Key (`nk`) cell.
    pub fn parse_key(&self, rel_offset: u32) -> Option<HiveKey> {
        let payload = self.get_cell_payload(rel_offset)?;
        if payload.len() < 0x4C || &payload[0..2] != b"nk" {
            return None;
        }

        let flags = u16::from_le_bytes([payload[0x02], payload[0x03]]);
        let subkeys_count =
            u32::from_le_bytes([payload[0x14], payload[0x15], payload[0x16], payload[0x17]]);
        let subkeys_list_offset =
            u32::from_le_bytes([payload[0x1C], payload[0x1D], payload[0x1E], payload[0x1F]]);
        let values_count =
            u32::from_le_bytes([payload[0x24], payload[0x25], payload[0x26], payload[0x27]]);
        let values_list_offset =
            u32::from_le_bytes([payload[0x28], payload[0x29], payload[0x2A], payload[0x2B]]);
        let name_len = u16::from_le_bytes([payload[0x48], payload[0x49]]) as usize;

        if 0x4C + name_len > payload.len() {
            return None;
        }

        let name_bytes = &payload[0x4C..0x4C + name_len];
        let name = if flags & 0x0020 != 0 || flags & 0x0004 != 0 {
            // ASCII name
            String::from_utf8_lossy(name_bytes).into_owned()
        } else {
            // UTF-16LE or ASCII fallback
            if name_len.is_multiple_of(2) {
                let u16s: Vec<u16> = name_bytes
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                String::from_utf16_lossy(&u16s)
            } else {
                String::from_utf8_lossy(name_bytes).into_owned()
            }
        };

        Some(HiveKey {
            name,
            cell_offset: rel_offset,
            subkeys_count,
            subkeys_list_offset,
            values_count,
            values_list_offset,
        })
    }

    /// Retrieves the root key of the hive.
    pub fn root_key(&self) -> Option<HiveKey> {
        self.parse_key(self.root_cell_offset)
    }

    /// Enumerates direct child subkey cell offsets from an `lf`, `lh`, `li`, or `ri` list.
    fn collect_subkey_offsets(&self, list_offset: u32, out: &mut Vec<u32>, depth: usize) {
        if depth > 8 || list_offset == 0 || list_offset == 0xFFFF_FFFF {
            return;
        }
        let Some(payload) = self.get_cell_payload(list_offset) else {
            return;
        };
        if payload.len() < 4 {
            return;
        }

        let magic = &payload[0..2];
        let count = u16::from_le_bytes([payload[2], payload[3]]) as usize;

        match magic {
            b"lf" | b"lh" => {
                // Each element: 4 bytes child offset + 4 bytes hash/hint
                let elem_size = 8;
                for i in 0..count {
                    let start = 4 + i * elem_size;
                    if start + 4 <= payload.len() {
                        let offset = u32::from_le_bytes([
                            payload[start],
                            payload[start + 1],
                            payload[start + 2],
                            payload[start + 3],
                        ]);
                        out.push(offset);
                    }
                }
            }
            b"li" => {
                // Each element: 4 bytes child offset
                let elem_size = 4;
                for i in 0..count {
                    let start = 4 + i * elem_size;
                    if start + 4 <= payload.len() {
                        let offset = u32::from_le_bytes([
                            payload[start],
                            payload[start + 1],
                            payload[start + 2],
                            payload[start + 3],
                        ]);
                        out.push(offset);
                    }
                }
            }
            b"ri" => {
                // Index root: elements are 4 bytes pointing to sub-lists
                let elem_size = 4;
                for i in 0..count {
                    let start = 4 + i * elem_size;
                    if start + 4 <= payload.len() {
                        let sub_list_offset = u32::from_le_bytes([
                            payload[start],
                            payload[start + 1],
                            payload[start + 2],
                            payload[start + 3],
                        ]);
                        self.collect_subkey_offsets(sub_list_offset, out, depth + 1);
                    }
                }
            }
            _ => {}
        }
    }

    /// Retrieves all direct subkeys of a key.
    pub fn get_subkeys(&self, key: &HiveKey) -> Vec<HiveKey> {
        if key.subkeys_count == 0
            || key.subkeys_list_offset == 0
            || key.subkeys_list_offset == 0xFFFF_FFFF
        {
            return Vec::new();
        }

        let mut offsets = Vec::new();
        self.collect_subkey_offsets(key.subkeys_list_offset, &mut offsets, 0);

        let mut subkeys = Vec::new();
        for off in offsets {
            if let Some(sub) = self.parse_key(off) {
                subkeys.push(sub);
            }
        }
        subkeys
    }

    /// Parses a Value Key (`vk`) cell and extracts its typed data.
    pub fn parse_value(&self, rel_offset: u32) -> Option<HiveValue> {
        let payload = self.get_cell_payload(rel_offset)?;
        if payload.len() < 0x14 || &payload[0..2] != b"vk" {
            return None;
        }

        let name_len = u16::from_le_bytes([payload[0x02], payload[0x03]]) as usize;
        let data_len_raw =
            u32::from_le_bytes([payload[0x04], payload[0x05], payload[0x06], payload[0x07]]);
        let data_offset_or_inline = [payload[0x08], payload[0x09], payload[0x0A], payload[0x0B]];
        let data_type =
            u32::from_le_bytes([payload[0x0C], payload[0x0D], payload[0x0E], payload[0x0F]]);
        let flags = u16::from_le_bytes([payload[0x10], payload[0x11]]);

        // Value Name:
        let name = if name_len == 0 {
            "(Default)".to_string()
        } else if 0x14 + name_len <= payload.len() {
            let name_bytes = &payload[0x14..0x14 + name_len];
            if flags & 0x0001 != 0 {
                // ASCII
                String::from_utf8_lossy(name_bytes).into_owned()
            } else if name_len.is_multiple_of(2) {
                let u16s: Vec<u16> = name_bytes
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                String::from_utf16_lossy(&u16s)
            } else {
                String::from_utf8_lossy(name_bytes).into_owned()
            }
        } else {
            return None;
        };

        // Extract Data:
        let is_inline = data_len_raw & 0x8000_0000 != 0;
        let data_len = (data_len_raw & 0x7FFF_FFFF) as usize;

        let raw_data = if is_inline {
            let take_len = data_len.min(4);
            data_offset_or_inline[..take_len].to_vec()
        } else {
            let cell_off = u32::from_le_bytes(data_offset_or_inline);
            let cell_payload = self.get_cell_payload(cell_off)?;
            if data_len <= cell_payload.len() {
                cell_payload[..data_len].to_vec()
            } else {
                cell_payload.to_vec()
            }
        };

        // Convert string representation if applicable (REG_SZ = 1, REG_EXPAND_SZ = 2, REG_MULTI_SZ = 7)
        let string_data = match data_type {
            1 | 2 => {
                if raw_data.len() % 2 == 0 && raw_data.len() >= 2 {
                    let u16s: Vec<u16> = raw_data
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|c| u16::from_le_bytes([c[0], c[1]]))
                        .collect();
                    let s = String::from_utf16_lossy(&u16s);
                    Some(s.trim_end_matches('\0').to_string())
                } else {
                    let s = String::from_utf8_lossy(&raw_data);
                    Some(s.trim_end_matches('\0').to_string())
                }
            }
            4 => {
                // REG_DWORD
                if raw_data.len() >= 4 {
                    let val =
                        u32::from_le_bytes([raw_data[0], raw_data[1], raw_data[2], raw_data[3]]);
                    Some(val.to_string())
                } else {
                    None
                }
            }
            7 => {
                // REG_MULTI_SZ
                if raw_data.len() % 2 == 0 && raw_data.len() >= 2 {
                    let u16s: Vec<u16> = raw_data
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|c| u16::from_le_bytes([c[0], c[1]]))
                        .collect();
                    let s = String::from_utf16_lossy(&u16s);
                    let joined = s
                        .split('\0')
                        .filter(|part| !part.is_empty())
                        .collect::<Vec<_>>()
                        .join(" ");
                    Some(joined)
                } else {
                    let s = String::from_utf8_lossy(&raw_data);
                    Some(s.replace('\0', " ").trim().to_string())
                }
            }
            _ => None,
        };

        Some(HiveValue {
            name,
            data_type,
            raw_data,
            string_data,
        })
    }

    /// Enumerates all values defined directly on a key.
    pub fn get_values(&self, key: &HiveKey) -> Vec<HiveValue> {
        if key.values_count == 0
            || key.values_list_offset == 0
            || key.values_list_offset == 0xFFFF_FFFF
        {
            return Vec::new();
        }

        let Some(payload) = self.get_cell_payload(key.values_list_offset) else {
            return Vec::new();
        };

        let max_entries = payload.len() / 4;
        let count = (key.values_count as usize).min(max_entries);
        let mut values = Vec::with_capacity(count);
        for i in 0..count {
            let start = i * 4;
            if start + 4 <= payload.len() {
                let val_offset = u32::from_le_bytes([
                    payload[start],
                    payload[start + 1],
                    payload[start + 2],
                    payload[start + 3],
                ]);
                if let Some(val) = self.parse_value(val_offset) {
                    values.push(val);
                }
            }
        }
        values
    }

    /// Recursively walks the key tree to locate all keys whose path matches any of the target subkey patterns.
    ///
    /// For example: matching `Run`, `RunOnce`, `Winlogon`, `Session Manager`.
    pub fn find_keys_by_suffix(&self, target_suffixes: &[&str]) -> HashMap<String, Vec<HiveValue>> {
        let mut results = HashMap::new();
        if let Some(root) = self.root_key() {
            self.walk_recursive(&root, &root.name, target_suffixes, &mut results, 0);
        }
        results
    }

    fn walk_recursive(
        &self,
        current: &HiveKey,
        current_path: &str,
        target_suffixes: &[&str],
        out: &mut HashMap<String, Vec<HiveValue>>,
        depth: usize,
    ) {
        if depth > 16 {
            return;
        }

        // Check if current_path ends with any target suffix
        let path_lower = current_path.to_lowercase().replace('/', "\\");
        for &suffix in target_suffixes {
            let s_lower = suffix.to_lowercase().replace('/', "\\");
            if path_lower.ends_with(&s_lower) || path_lower == s_lower {
                let values = self.get_values(current);
                if !values.is_empty() {
                    out.insert(current_path.to_string(), values);
                }
                break;
            }
        }

        for sub in self.get_subkeys(current) {
            let next_path = format!("{}\\{}", current_path, sub.name);
            self.walk_recursive(&sub, &next_path, target_suffixes, out, depth + 1);
        }
    }
}

// ----------------------------------------------------------------------------
// Unit Tests & Fixtures
// ----------------------------------------------------------------------------

#[cfg(test)]
pub mod tests {
    use super::*;

    /// Constructs a valid synthetic `regf` hive buffer containing a root key and child keys with values.
    pub(crate) fn create_synthetic_hive() -> Vec<u8> {
        let mut data = vec![0u8; 8192]; // Base block (4096) + 1 hbin (4096)

        // 1. Base Block
        data[0..4].copy_from_slice(b"regf");
        data[0x24..0x28].copy_from_slice(&0x20u32.to_le_bytes()); // Root cell at rel_offset 0x20
        data[0x28..0x2C].copy_from_slice(&4096u32.to_le_bytes()); // Hive bins data size

        // 2. Hive Bin Header (at file offset 0x1000)
        let hbin_start = 0x1000;
        data[hbin_start..hbin_start + 4].copy_from_slice(b"hbin");
        data[hbin_start + 4..hbin_start + 8].copy_from_slice(&0u32.to_le_bytes()); // rel offset 0
        data[hbin_start + 8..hbin_start + 12].copy_from_slice(&4096u32.to_le_bytes()); // bin size

        // 3. Cell: Root Key `nk` (at rel_offset 0x20 -> file offset 0x1020)
        let root_off = hbin_start + 0x20;
        let root_size = -128i32; // Allocated cell size 128
        data[root_off..root_off + 4].copy_from_slice(&root_size.to_le_bytes());

        let root_p = root_off + 4;
        data[root_p..root_p + 2].copy_from_slice(b"nk");
        data[root_p + 2..root_p + 4].copy_from_slice(&0x0024u16.to_le_bytes()); // Flags: Root + ASCII
        data[root_p + 0x14..root_p + 0x18].copy_from_slice(&1u32.to_le_bytes()); // 1 subkey
        data[root_p + 0x1C..root_p + 0x20].copy_from_slice(&0x100u32.to_le_bytes()); // Subkey list at 0x100
        data[root_p + 0x48..root_p + 0x4A].copy_from_slice(&4u16.to_le_bytes()); // Name len 4
        data[root_p + 0x4C..root_p + 0x50].copy_from_slice(b"ROOT");

        // 4. Cell: Subkey List `lh` (at rel_offset 0x100 -> file offset 0x1100)
        let list_off = hbin_start + 0x100;
        let list_size = -64i32;
        data[list_off..list_off + 4].copy_from_slice(&list_size.to_le_bytes());

        let list_p = list_off + 4;
        data[list_p..list_p + 2].copy_from_slice(b"lh");
        data[list_p + 2..list_p + 4].copy_from_slice(&1u16.to_le_bytes()); // 1 element
        data[list_p + 4..list_p + 8].copy_from_slice(&0x200u32.to_le_bytes()); // Child key at 0x200
        data[list_p + 8..list_p + 12].copy_from_slice(b"Run\0"); // Hash/hint

        // 5. Cell: Child Key `Run` (at rel_offset 0x200 -> file offset 0x1200)
        let run_off = hbin_start + 0x200;
        let run_size = -128i32;
        data[run_off..run_off + 4].copy_from_slice(&run_size.to_le_bytes());

        let run_p = run_off + 4;
        data[run_p..run_p + 2].copy_from_slice(b"nk");
        data[run_p + 2..run_p + 4].copy_from_slice(&0x0004u16.to_le_bytes()); // ASCII
        data[run_p + 0x24..run_p + 0x28].copy_from_slice(&1u32.to_le_bytes()); // 1 value
        data[run_p + 0x28..run_p + 0x2C].copy_from_slice(&0x300u32.to_le_bytes()); // Values list at 0x300
        data[run_p + 0x48..run_p + 0x4A].copy_from_slice(&3u16.to_le_bytes());
        data[run_p + 0x4C..run_p + 0x4F].copy_from_slice(b"Run");

        // 6. Cell: Value List (at rel_offset 0x300 -> file offset 0x1300)
        let vlist_off = hbin_start + 0x300;
        let vlist_size = -32i32;
        data[vlist_off..vlist_off + 4].copy_from_slice(&vlist_size.to_le_bytes());
        data[vlist_off + 4..vlist_off + 8].copy_from_slice(&0x400u32.to_le_bytes()); // Value vk at 0x400

        // 7. Cell: Value `vk` (at rel_offset 0x400 -> file offset 0x1400)
        let vk_off = hbin_start + 0x400;
        let vk_size = -128i32;
        data[vk_off..vk_off + 4].copy_from_slice(&vk_size.to_le_bytes());

        let vk_p = vk_off + 4;
        data[vk_p..vk_p + 2].copy_from_slice(b"vk");
        data[vk_p + 2..vk_p + 4].copy_from_slice(&8u16.to_le_bytes()); // Name len 8 ("Backdoor")
        let data_str = "C:\\Windows\\Temp\\beacon.exe\0";
        let u16_bytes: Vec<u8> = data_str
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        data[vk_p + 4..vk_p + 8].copy_from_slice(&(u16_bytes.len() as u32).to_le_bytes());
        data[vk_p + 8..vk_p + 12].copy_from_slice(&0x500u32.to_le_bytes()); // Data cell at 0x500
        data[vk_p + 12..vk_p + 16].copy_from_slice(&1u32.to_le_bytes()); // REG_SZ
        data[vk_p + 16..vk_p + 18].copy_from_slice(&0x0001u16.to_le_bytes()); // ASCII name flag
        data[vk_p + 0x14..vk_p + 0x1C].copy_from_slice(b"Backdoor");

        // 8. Cell: Data Cell (at rel_offset 0x500 -> file offset 0x1500)
        let data_cell_off = hbin_start + 0x500;
        let data_cell_size = -(64i32);
        data[data_cell_off..data_cell_off + 4].copy_from_slice(&data_cell_size.to_le_bytes());
        data[data_cell_off + 4..data_cell_off + 4 + u16_bytes.len()].copy_from_slice(&u16_bytes);

        data
    }

    #[test]
    fn test_parse_synthetic_hive() {
        let hive_bytes = create_synthetic_hive();
        let hive = OfflineHive::parse(&hive_bytes).expect("parse hive");

        let root = hive.root_key().expect("root key");
        assert_eq!(root.name, "ROOT");

        let subkeys = hive.get_subkeys(&root);
        assert_eq!(subkeys.len(), 1);
        assert_eq!(subkeys[0].name, "Run");

        let values = hive.get_values(&subkeys[0]);
        assert_eq!(values.len(), 1);
        assert_eq!(values[0].name, "Backdoor");
        assert_eq!(values[0].data_type, 1);
        assert_eq!(
            values[0].string_data.as_deref(),
            Some("C:\\Windows\\Temp\\beacon.exe")
        );

        let matching = hive.find_keys_by_suffix(&["Run"]);
        assert!(matching.contains_key("ROOT\\Run"));
        let matched_vals = &matching["ROOT\\Run"];
        assert_eq!(matched_vals[0].name, "Backdoor");
        assert_eq!(
            matched_vals[0].string_data.as_deref(),
            Some("C:\\Windows\\Temp\\beacon.exe")
        );
    }

    #[test]
    fn test_corrupt_hive_rejection() {
        assert_eq!(
            OfflineHive::parse(b"short").unwrap_err(),
            "hive file is smaller than base block (4096 bytes)"
        );
        let mut bad_magic = vec![0u8; 4096];
        bad_magic[0..4].copy_from_slice(b"nope");
        assert_eq!(
            OfflineHive::parse(&bad_magic).unwrap_err(),
            "unknown hive header (expected 'regf')"
        );
    }

    fn write_cell(buf: &mut [u8], rel_off: usize, payload: &[u8]) {
        let hbin_start = 0x1000;
        let cell_off = hbin_start + rel_off;
        let total = (4 + payload.len()).div_ceil(8) * 8;
        let size_i32 = -(total as i32);
        buf[cell_off..cell_off + 4].copy_from_slice(&size_i32.to_le_bytes());
        buf[cell_off + 4..cell_off + 4 + payload.len()].copy_from_slice(payload);
    }

    #[test]
    fn test_hive_li_ri_lists_and_all_value_types() {
        let mut data = create_synthetic_hive();

        // Build an `nk` key at 0x600 with UTF-16LE name, `li` subkey list, and multiple `vk` value types
        let mut nk_li = vec![0u8; 0x58];
        nk_li[0..2].copy_from_slice(b"nk");
        nk_li[0x14..0x18].copy_from_slice(&1u32.to_le_bytes()); // 1 subkey
        nk_li[0x1C..0x20].copy_from_slice(&0x680u32.to_le_bytes()); // subkeys list at 0x680 (`ri`)
        nk_li[0x24..0x28].copy_from_slice(&5u32.to_le_bytes()); // 5 values
        nk_li[0x28..0x2C].copy_from_slice(&0x700u32.to_le_bytes()); // values list at 0x700
        let u16_name: Vec<u8> = "SubU16"
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        nk_li[0x48..0x4A].copy_from_slice(&(u16_name.len() as u16).to_le_bytes());
        nk_li[0x4C..0x4C + u16_name.len()].copy_from_slice(&u16_name);
        write_cell(&mut data, 0x600, &nk_li);

        // `ri` list at 0x680 pointing to `li` list at 0x6B0
        let mut ri = vec![0u8; 8];
        ri[0..2].copy_from_slice(b"ri");
        ri[2..4].copy_from_slice(&1u16.to_le_bytes());
        ri[4..8].copy_from_slice(&0x6B0u32.to_le_bytes());
        write_cell(&mut data, 0x680, &ri);

        // `li` list at 0x6B0 pointing to existing `Run` key at 0x200
        let mut li = vec![0u8; 8];
        li[0..2].copy_from_slice(b"li");
        li[2..4].copy_from_slice(&1u16.to_le_bytes());
        li[4..8].copy_from_slice(&0x200u32.to_le_bytes());
        write_cell(&mut data, 0x6B0, &li);

        // Values list at 0x700 (5 offsets: 0x740, 0x780, 0x7C0, 0x800, 0x840)
        let mut vlist = Vec::new();
        for off in [0x740u32, 0x780, 0x7C0, 0x800, 0x840] {
            vlist.extend_from_slice(&off.to_le_bytes());
        }
        write_cell(&mut data, 0x700, &vlist);

        // vk1 at 0x740: inline REG_DWORD (name_len=0 -> "(Default)")
        let mut vk1 = vec![0u8; 0x14];
        vk1[0..2].copy_from_slice(b"vk");
        vk1[0x04..0x08].copy_from_slice(&(0x8000_0004u32).to_le_bytes()); // inline 4 bytes
        vk1[0x08..0x0C].copy_from_slice(&42u32.to_le_bytes());
        vk1[0x0C..0x10].copy_from_slice(&4u32.to_le_bytes()); // REG_DWORD
        write_cell(&mut data, 0x740, &vk1);

        // vk2 at 0x780: UTF-16LE name, REG_MULTI_SZ (UTF-16LE) stored at 0x880
        let multi_u16: Vec<u8> = "one\0two\0\0"
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        write_cell(&mut data, 0x880, &multi_u16);
        let vk2_name: Vec<u8> = "Mu".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        let mut vk2 = vec![0u8; 0x14 + vk2_name.len()];
        vk2[0..2].copy_from_slice(b"vk");
        vk2[0x02..0x04].copy_from_slice(&(vk2_name.len() as u16).to_le_bytes());
        vk2[0x04..0x08].copy_from_slice(&(multi_u16.len() as u32).to_le_bytes());
        vk2[0x08..0x0C].copy_from_slice(&0x880u32.to_le_bytes());
        vk2[0x0C..0x10].copy_from_slice(&7u32.to_le_bytes()); // REG_MULTI_SZ
        vk2[0x14..].copy_from_slice(&vk2_name);
        write_cell(&mut data, 0x780, &vk2);

        // vk3 at 0x7C0: odd-length REG_SZ fallback & odd non-ASCII-flag name
        let mut vk3 = vec![0u8; 0x14 + 3];
        vk3[0..2].copy_from_slice(b"vk");
        vk3[0x02..0x04].copy_from_slice(&3u16.to_le_bytes());
        vk3[0x04..0x08].copy_from_slice(&(0x8000_0003u32).to_le_bytes());
        vk3[0x08..0x0B].copy_from_slice(b"abc");
        vk3[0x0C..0x10].copy_from_slice(&1u32.to_le_bytes()); // REG_SZ
        vk3[0x14..].copy_from_slice(b"odd");
        write_cell(&mut data, 0x7C0, &vk3);

        // vk4 at 0x800: odd-length REG_MULTI_SZ fallback
        let mut vk4 = vec![0u8; 0x14 + 2];
        vk4[0..2].copy_from_slice(b"vk");
        vk4[0x02..0x04].copy_from_slice(&2u16.to_le_bytes());
        vk4[0x04..0x08].copy_from_slice(&(0x8000_0003u32).to_le_bytes());
        vk4[0x08..0x0B].copy_from_slice(b"a\0b");
        vk4[0x0C..0x10].copy_from_slice(&7u32.to_le_bytes()); // REG_MULTI_SZ
        vk4[0x10..0x12].copy_from_slice(&1u16.to_le_bytes());
        vk4[0x14..].copy_from_slice(b"m2");
        write_cell(&mut data, 0x800, &vk4);

        // vk5 at 0x840: REG_BINARY (unknown string_data -> None)
        let mut vk5 = vec![0u8; 0x14 + 3];
        vk5[0..2].copy_from_slice(b"vk");
        vk5[0x02..0x04].copy_from_slice(&3u16.to_le_bytes());
        vk5[0x04..0x08].copy_from_slice(&(0x8000_0002u32).to_le_bytes());
        vk5[0x08..0x0A].copy_from_slice(&[0xDE, 0xAD]);
        vk5[0x0C..0x10].copy_from_slice(&3u32.to_le_bytes()); // REG_BINARY
        vk5[0x10..0x12].copy_from_slice(&1u16.to_le_bytes());
        vk5[0x14..].copy_from_slice(b"bin");
        write_cell(&mut data, 0x840, &vk5);

        let hive = OfflineHive::parse(&data).expect("parse extended hive");
        let k = hive.parse_key(0x600).expect("parse nk_li");
        assert_eq!(k.name, "SubU16");

        let subs = hive.get_subkeys(&k);
        assert_eq!(subs.len(), 1);
        assert_eq!(subs[0].name, "Run");

        let vals = hive.get_values(&k);
        assert_eq!(vals.len(), 5);
        assert_eq!(vals[0].name, "(Default)");
        assert_eq!(vals[0].string_data.as_deref(), Some("42"));
        assert_eq!(vals[1].name, "Mu");
        assert_eq!(vals[1].string_data.as_deref(), Some("one two"));
        assert_eq!(vals[2].name, "odd");
        assert_eq!(vals[2].string_data.as_deref(), Some("abc"));
        assert_eq!(vals[3].string_data.as_deref(), Some("a b"));
        assert_eq!(vals[4].string_data, None);

        // Edge cases: invalid offsets / depth cap / empty values
        assert!(hive.parse_key(0xFFFF_FFFF).is_none());
        assert!(hive.parse_value(0x600).is_none()); // nk is not vk
        let empty_key = HiveKey {
            name: "Empty".to_string(),
            cell_offset: 0,
            subkeys_count: 0,
            subkeys_list_offset: 0xFFFF_FFFF,
            values_count: 1,
            values_list_offset: 0xFFFF_FFFF,
        };
        assert!(hive.get_subkeys(&empty_key).is_empty());
        assert!(hive.get_values(&empty_key).is_empty());

        let mut deep_out = HashMap::new();
        hive.walk_recursive(&k, "ROOT", &["Run"], &mut deep_out, 17);
        assert!(deep_out.is_empty());
    }

    #[test]
    fn test_malformed_cell_i32_min_and_huge_values_count_do_not_panic_or_oom() {
        let mut data = create_synthetic_hive();
        // Overwrite cell size at 0x1020 with i32::MIN (0x8000_0000); `-i32::MIN` used to panic in debug.
        data[0x1020..0x1024].copy_from_slice(&i32::MIN.to_le_bytes());
        let hive1 = OfflineHive::parse(&data).expect("base header still valid");
        assert!(hive1.parse_key(0x20).is_none());

        // Valid hive, corrupt values_count to u32::MAX on a small value list cell
        let data2 = create_synthetic_hive();
        let hive2 = OfflineHive::parse(&data2).expect("parse hive");
        let bad_key = HiveKey {
            name: "Run".to_string(),
            cell_offset: 0x200,
            subkeys_count: 0,
            subkeys_list_offset: 0xFFFF_FFFF,
            values_count: u32::MAX,
            values_list_offset: 0x300,
        };
        let vals = hive2.get_values(&bad_key);
        assert_eq!(vals.len(), 1);
    }
}
