//! Hex and Byte Inspection Engine for Outrider.
//!
//! Generates canonical 16-bytes-per-line hexdump representations (Offset, Hex, ASCII)
//! for forensic inspection of memory patches, injected trampolines, and binary strings.

/// Generates formatted hexdump lines with standard 16-byte columns.
pub fn format_hexdump(data: &[u8]) -> Vec<String> {
    if data.is_empty() {
        return vec!["(empty buffer)".to_string()];
    }

    let mut lines = Vec::new();
    for (chunk_idx, chunk) in data.chunks(16).enumerate() {
        let offset = chunk_idx * 16;
        let mut hex_part = String::new();
        let mut ascii_part = String::new();

        for (i, byte) in chunk.iter().enumerate() {
            if i == 8 {
                hex_part.push(' ');
            }
            hex_part.push_str(&format!("{:02X} ", byte));

            if byte.is_ascii_graphic() || *byte == b' ' {
                ascii_part.push(*byte as char);
            } else {
                ascii_part.push('.');
            }
        }

        let pad_target = if chunk.len() > 8 { 49 } else { 48 };
        while hex_part.len() < pad_target {
            hex_part.push(' ');
        }

        lines.push(format!("{:08X}  {:<49} │{}│", offset, hex_part, ascii_part));
    }
    lines
}

/// Generates a hexdump from a string, or extracts raw bytes if hex representations exist.
pub fn hexdump_for_finding(name: &str, message: &str) -> Vec<String> {
    // If the message contains explicit hex bytes (e.g. 0xC3 or byte arrays), format directly
    let mut header = vec![
        format!("--- HEX INSPECTION: {} ---", name),
        format!("Buffer size: {} bytes", message.len()),
        "".to_string(),
    ];
    let dump = format_hexdump(message.as_bytes());
    header.extend(dump);
    header
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_hexdump_standard() {
        let data = b"Hello, Outrider! Forensic triage engine.";
        let lines = format_hexdump(data);
        assert!(lines.len() >= 2);
        assert!(lines[0].starts_with("00000000"));
        assert!(lines[0].contains("│Hello, Outrider!│"));
    }

    #[test]
    fn test_format_hexdump_empty() {
        let lines = format_hexdump(b"");
        assert_eq!(lines, vec!["(empty buffer)"]);
    }

    #[test]
    fn test_format_hexdump_short_chunk_and_non_ascii() {
        // Less than 8 bytes and contains non-printable/graphic bytes
        let short_data = [0x00, 0x01, 0x7F, 0xFF, b'A'];
        let lines = format_hexdump(&short_data);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("│....A│"));

        // Exactly 8 bytes
        let eight_bytes = [0xAA; 8];
        let lines_eight = format_hexdump(&eight_bytes);
        assert_eq!(lines_eight.len(), 1);

        // More than 8 bytes (e.g. 10 bytes)
        let ten_bytes = [0xBB; 10];
        let lines_ten = format_hexdump(&ten_bytes);
        assert_eq!(lines_ten.len(), 1);
    }

    #[test]
    fn test_hexdump_for_finding() {
        let dump = hexdump_for_finding("SyscallAuditor", "Hook detected at 0x7FFE");
        assert!(dump.len() >= 3);
        assert!(dump[0].contains("SyscallAuditor"));
        assert!(dump[1].contains("Buffer size"));
    }
}
