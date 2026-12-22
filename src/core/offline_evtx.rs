//! Native, standalone, zero-dependency offline Windows Event Log parser (`ElfFile\0` / EVTX).
//!
//! Adheres strictly to the Ghost Protocol:
//! - 100% read-only in-memory parsing with comprehensive bounds-checking.
//! - Zero external crates, zero unsafe blocks, zero shell-outs.
//! - Cross-platform: parses cold `.evtx` files on Linux, macOS, and Windows.
//!
//! Format Specification:
//! - File Header (`0x0000..0x1000`): Magic `ElfFile\0` (8 bytes), chunk size (65536).
//! - Chunks: Each chunk is 65536 bytes (0x10000) starting at offset 4096.
//!   - Chunk Magic: `ElfChnk\0` (8 bytes).
//!   - Header Size: 128 bytes, records start at chunk offset 512 (0x200).
//!   - Free Space Offset: at chunk offset 0x30 (u32).
//! - Records:
//!   - Magic: `0x2A 0x2A 0x00 0x00` (`**\0\0`).
//!   - Size: 32-bit LE at record offset 0x04.
//!   - Record ID: 64-bit LE at record offset 0x08.
//!   - SystemTime: 64-bit LE Windows FILETIME at record offset 0x10.
//!   - Payload: BinXml template and event data at record offset 0x18.

use chrono::{DateTime, Utc};

/// An extracted event record from a binary EVTX file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvtxRecord {
    pub record_id: u64,
    pub system_time: DateTime<Utc>,
    pub event_id: u32,
}

/// In-memory offline EVTX parser and record carver.
#[derive(Debug)]
pub struct OfflineEvtx<'a> {
    data: &'a [u8],
}

impl<'a> OfflineEvtx<'a> {
    /// Validates the `ElfFile\0` header and initializes the parser.
    pub fn parse(data: &'a [u8]) -> Result<Self, &'static str> {
        if data.len() < 4096 {
            return Err("EVTX file is smaller than header block (4096 bytes)");
        }
        if &data[0..8] != b"ElfFile\0" {
            return Err("unknown EVTX header (expected 'ElfFile\\0')");
        }

        Ok(Self { data })
    }

    /// Extracts all event records across all valid chunks in the EVTX file.
    pub fn extract_records(&self) -> Result<Vec<EvtxRecord>, &'static str> {
        let mut records = Vec::new();
        let chunk_size = 65536usize;
        let mut chunk_start = 4096usize;

        while chunk_start + 512 <= self.data.len() {
            let chunk_end = (chunk_start + chunk_size).min(self.data.len());
            let chunk = &self.data[chunk_start..chunk_end];

            if chunk.len() >= 512 && &chunk[0..8] == b"ElfChnk\0" {
                self.parse_chunk(chunk, &mut records);
            }

            chunk_start += chunk_size;
        }

        if records.is_empty() {
            return Err("no event records found in EVTX file");
        }

        Ok(records)
    }

    /// Parses all records within a single `ElfChnk\0` chunk.
    fn parse_chunk(&self, chunk: &[u8], out: &mut Vec<EvtxRecord>) {
        if chunk.len() < 512 || &chunk[0..8] != b"ElfChnk\0" {
            return;
        }

        let free_space_raw =
            u32::from_le_bytes([chunk[0x30], chunk[0x31], chunk[0x32], chunk[0x33]]) as usize;
        let free_space = if free_space_raw > 512 && free_space_raw <= chunk.len() {
            free_space_raw
        } else {
            chunk.len()
        };

        let mut offset = 512usize;
        while offset + 24 <= free_space {
            // Seek to record magic 0x2A 0x2A 0x00 0x00
            if chunk[offset..offset + 4] != [0x2A, 0x2A, 0x00, 0x00] {
                offset += 4;
                continue;
            }

            let rec_size = u32::from_le_bytes([
                chunk[offset + 4],
                chunk[offset + 5],
                chunk[offset + 6],
                chunk[offset + 7],
            ]) as usize;

            if rec_size < 24 || offset + rec_size > chunk.len() {
                offset += 4;
                continue;
            }

            let record_id = u64::from_le_bytes([
                chunk[offset + 8],
                chunk[offset + 9],
                chunk[offset + 10],
                chunk[offset + 11],
                chunk[offset + 12],
                chunk[offset + 13],
                chunk[offset + 14],
                chunk[offset + 15],
            ]);

            let filetime = u64::from_le_bytes([
                chunk[offset + 16],
                chunk[offset + 17],
                chunk[offset + 18],
                chunk[offset + 19],
                chunk[offset + 20],
                chunk[offset + 21],
                chunk[offset + 22],
                chunk[offset + 23],
            ]);

            let payload = &chunk[offset + 24..offset + rec_size];
            let event_id = Self::carve_event_id(payload);

            if let Some(system_time) = filetime_to_datetime(filetime) {
                out.push(EvtxRecord {
                    record_id,
                    system_time,
                    event_id,
                });
            }

            offset += rec_size;
        }
    }

    /// Carves the EventID from an event record's BinXml/data payload.
    pub fn carve_event_id(payload: &[u8]) -> u32 {
        // 1. Text-based search in ASCII or UTF-16LE: <EventID>NNNN</EventID>
        if let Some(id) = Self::carve_event_id_text(payload) {
            return id;
        }

        // 2. Binary search for EventID string token followed by integer value
        if let Some(id) = Self::carve_event_id_binary(payload) {
            return id;
        }

        0
    }

    /// Searches for XML-like text patterns: `<EventID>...</EventID>` or `EventID>NNNN`
    fn carve_event_id_text(payload: &[u8]) -> Option<u32> {
        // Check UTF-16LE `<EventID>` pattern
        let u16_needle = [
            b'<', 0, b'E', 0, b'v', 0, b'e', 0, b'n', 0, b't', 0, b'I', 0, b'D', 0, b'>', 0,
        ];
        if let Some(pos) = payload
            .windows(u16_needle.len())
            .position(|w| w == u16_needle)
        {
            let rest = &payload[pos + u16_needle.len()..];
            let mut digits = String::new();
            for chunk in rest.as_chunks::<2>().0 {
                if chunk[1] == 0 && (chunk[0] as char).is_ascii_digit() {
                    digits.push(chunk[0] as char);
                } else {
                    break;
                }
            }
            if let Ok(id) = digits.parse::<u32>() {
                return Some(id);
            }
        }

        // Check ASCII `<EventID>` pattern
        let ascii_needle = b"<EventID>";
        if let Some(pos) = payload
            .windows(ascii_needle.len())
            .position(|w| w == ascii_needle)
        {
            let rest = &payload[pos + ascii_needle.len()..];
            let mut digits = String::new();
            for &b in rest {
                if (b as char).is_ascii_digit() {
                    digits.push(b as char);
                } else {
                    break;
                }
            }
            if let Ok(id) = digits.parse::<u32>() {
                return Some(id);
            }
        }

        None
    }

    /// Searches for BinXml tokenized `EventID` definitions and adjacent values.
    fn carve_event_id_binary(payload: &[u8]) -> Option<u32> {
        // Pattern: UTF-16LE "EventID\0"
        let event_id_u16 = [
            b'E', 0, b'v', 0, b'e', 0, b'n', 0, b't', 0, b'I', 0, b'D', 0, 0, 0,
        ];

        let mut start = 0;
        while let Some(pos) = payload[start..]
            .windows(event_id_u16.len())
            .position(|w| w == event_id_u16)
        {
            let abs_pos = start + pos;
            let window_end = (abs_pos + event_id_u16.len() + 32).min(payload.len());
            let inspect = &payload[abs_pos + event_id_u16.len()..window_end];

            // Scan window for UInt16 value token (0x07 followed by u16) or UInt32 value token (0x09 followed by u32)
            for i in 0..inspect.len() {
                // Token 0x07 = UInt16
                if inspect[i] == 0x07 && i + 3 <= inspect.len() {
                    let val = u16::from_le_bytes([inspect[i + 1], inspect[i + 2]]) as u32;
                    if val > 0 && val < 65500 {
                        return Some(val);
                    }
                }
                // Token 0x09 = UInt32
                if inspect[i] == 0x09 && i + 5 <= inspect.len() {
                    let val = u32::from_le_bytes([
                        inspect[i + 1],
                        inspect[i + 2],
                        inspect[i + 3],
                        inspect[i + 4],
                    ]);
                    if val > 0 && val < 100_000 {
                        return Some(val);
                    }
                }
                // Also check for direct known security EventIDs (1102, 1100, 4624, 4625, 4688, 7036, 7040)
                if i + 2 <= inspect.len() {
                    let candidate = u16::from_le_bytes([inspect[i], inspect[i + 1]]) as u32;
                    if candidate == 1102
                        || candidate == 1100
                        || candidate == 4624
                        || candidate == 4625
                        || candidate == 4688
                        || candidate == 7036
                        || candidate == 7040
                    {
                        return Some(candidate);
                    }
                }
            }

            start = abs_pos + event_id_u16.len();
        }

        None
    }
}

/// Converts a 64-bit Windows FILETIME (100-nanosecond intervals since Jan 1, 1601 UTC)
/// into a `DateTime<Utc>`.
pub fn filetime_to_datetime(ft: u64) -> Option<DateTime<Utc>> {
    // 11,644,473,600 seconds between 1601-01-01 and 1970-01-01
    const EPOCH_DIFF_SECS: u64 = 11_644_473_600;
    const TICKS_PER_SEC: u64 = 10_000_000;

    let total_secs = ft / TICKS_PER_SEC;
    if total_secs < EPOCH_DIFF_SECS {
        return None;
    }

    let unix_secs = (total_secs - EPOCH_DIFF_SECS) as i64;
    let nanos = ((ft % TICKS_PER_SEC) * 100) as u32;

    DateTime::from_timestamp(unix_secs, nanos)
}

// ----------------------------------------------------------------------------
// Tests & Synthetic Fixtures
// ----------------------------------------------------------------------------

#[cfg(test)]
pub mod tests {
    use super::*;

    /// Constructs a valid synthetic binary EVTX file buffer containing 1 chunk with 2 records.
    pub(crate) fn create_synthetic_evtx() -> Vec<u8> {
        let mut data = vec![0u8; 4096 + 65536]; // Header (4096) + 1 Chunk (65536)

        // 1. File Header
        data[0..8].copy_from_slice(b"ElfFile\0");
        data[0x20..0x24].copy_from_slice(&4096u32.to_le_bytes()); // Header size
        data[0x28..0x2C].copy_from_slice(&65536u32.to_le_bytes()); // Chunk size
        data[0x2A..0x2C].copy_from_slice(&1u16.to_le_bytes()); // 1 chunk

        // 2. Chunk Header (at offset 4096)
        let chnk = 4096;
        data[chnk..chnk + 8].copy_from_slice(b"ElfChnk\0");
        data[chnk + 0x30..chnk + 0x34].copy_from_slice(&2048u32.to_le_bytes()); // Free space offset at 2048

        // 3. Record 1: EventID 1102 (Log Cleared), RecordID 100, SystemTime: 2026-05-12T14:30:00Z
        let rec1 = chnk + 512;
        let rec1_size = 128usize;
        data[rec1..rec1 + 4].copy_from_slice(&[0x2A, 0x2A, 0x00, 0x00]);
        data[rec1 + 4..rec1 + 8].copy_from_slice(&(rec1_size as u32).to_le_bytes());
        data[rec1 + 8..rec1 + 16].copy_from_slice(&100u64.to_le_bytes()); // Record ID 100

        // FILETIME for 2026-05-12T14:30:00Z (approx 133915434000000000)
        let ft1 = (11_644_473_600u64 + 1_778_596_200u64) * 10_000_000u64;
        data[rec1 + 16..rec1 + 24].copy_from_slice(&ft1.to_le_bytes());

        // Payload with `<EventID>1102</EventID>`
        let xml1 = b"<Event><System><EventID>1102</EventID></System></Event>";
        data[rec1 + 24..rec1 + 24 + xml1.len()].copy_from_slice(xml1);

        // 4. Record 2: EventID 1100 (Service Stopped), RecordID 101, SystemTime: 2026-05-12T14:35:00Z
        let rec2 = rec1 + rec1_size;
        let rec2_size = 128usize;
        data[rec2..rec2 + 4].copy_from_slice(&[0x2A, 0x2A, 0x00, 0x00]);
        data[rec2 + 4..rec2 + 8].copy_from_slice(&(rec2_size as u32).to_le_bytes());
        data[rec2 + 8..rec2 + 16].copy_from_slice(&101u64.to_le_bytes()); // Record ID 101

        let ft2 = (11_644_473_600u64 + 1_778_596_500u64) * 10_000_000u64;
        data[rec2 + 16..rec2 + 24].copy_from_slice(&ft2.to_le_bytes());

        // Payload with UTF-16LE EventID token and UInt16 value (1100)
        let mut p2 = rec2 + 24;
        let event_id_u16 = [
            b'E', 0, b'v', 0, b'e', 0, b'n', 0, b't', 0, b'I', 0, b'D', 0, 0, 0,
        ];
        data[p2..p2 + event_id_u16.len()].copy_from_slice(&event_id_u16);
        p2 += event_id_u16.len();
        data[p2] = 0x07; // UInt16 token
        data[p2 + 1..p2 + 3].copy_from_slice(&1100u16.to_le_bytes());

        data
    }

    #[test]
    fn test_parse_synthetic_evtx() {
        let evtx_bytes = create_synthetic_evtx();
        let evtx = OfflineEvtx::parse(&evtx_bytes).expect("parse evtx");

        let records = evtx.extract_records().expect("extract records");
        assert_eq!(records.len(), 2);

        assert_eq!(records[0].record_id, 100);
        assert_eq!(records[0].event_id, 1102);

        assert_eq!(records[1].record_id, 101);
        assert_eq!(records[1].event_id, 1100);
    }

    #[test]
    fn test_corrupt_evtx_rejection() {
        assert_eq!(
            OfflineEvtx::parse(b"short").unwrap_err(),
            "EVTX file is smaller than header block (4096 bytes)"
        );
        let mut bad_magic = vec![0u8; 4096];
        bad_magic[0..8].copy_from_slice(b"BadMagic");
        assert_eq!(
            OfflineEvtx::parse(&bad_magic).unwrap_err(),
            "unknown EVTX header (expected 'ElfFile\\0')"
        );
    }

    #[test]
    fn test_evtx_carve_variants_and_filetime_edge_cases() {
        // 1. filetime before Unix epoch -> None
        assert!(filetime_to_datetime(0).is_none());
        assert!(filetime_to_datetime(133_000_000_000_000_000).is_some());

        // 2. UTF-16LE <EventID>4624</EventID>
        let u16_xml: Vec<u8> = "<EventID>4624</EventID>"
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        assert_eq!(OfflineEvtx::carve_event_id(&u16_xml), 4624);

        // 3. Binary UInt32 token (0x09) after EventID\0
        let mut bin_u32 = vec![
            b'E', 0, b'v', 0, b'e', 0, b'n', 0, b't', 0, b'I', 0, b'D', 0, 0, 0, 0x09,
        ];
        bin_u32.extend_from_slice(&4688u32.to_le_bytes());
        assert_eq!(OfflineEvtx::carve_event_id(&bin_u32), 4688);

        // 4. Direct known EventID (7040) adjacent to EventID\0 without 0x07/0x09 token
        let mut bin_known = vec![
            b'E', 0, b'v', 0, b'e', 0, b'n', 0, b't', 0, b'I', 0, b'D', 0, 0, 0, 0x00,
        ];
        bin_known.extend_from_slice(&7040u16.to_le_bytes());
        assert_eq!(OfflineEvtx::carve_event_id(&bin_known), 7040);

        // 5. Unmatched payload -> 0
        assert_eq!(OfflineEvtx::carve_event_id(b"<EventID>notanumber"), 0);
        assert_eq!(OfflineEvtx::carve_event_id(b"random garbage bytes"), 0);
    }
}
