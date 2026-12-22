#[cfg(test)]
mod tests {
    use crate::persistence::bits_phantom::BitsPhantom;

    #[test]
    fn test_bits_heuristics() {
        // TLDs
        assert_eq!(
            BitsPhantom::is_suspicious("Update", "http://evil.top/payload"),
            Some("Malicious TLD")
        );

        // IP Downloads
        assert_eq!(
            BitsPhantom::is_suspicious("Job1", "http://192.168.1.100/malware"),
            Some("Direct IP Download")
        );

        // Executables
        assert_eq!(
            BitsPhantom::is_suspicious("Transfer", "http://attacker.com/revshell.exe"),
            Some("Unsigned Executable Download")
        );

        // Legitimate
        assert!(
            BitsPhantom::is_suspicious("Windows Update", "http://download.microsoft.com/patch.msi")
                .is_none()
        );
    }

    #[test]
    fn a_later_file_is_still_a_finding() {
        let urls = vec![
            "http://download.microsoft.com/patch.msi".to_string(),
            "http://attacker.com/revshell.exe".to_string(),
        ];
        let hits = BitsPhantom::suspicious_files("Update", &urls);
        assert!(
            hits.iter()
                .any(|hit| hit.contains("Unsigned Executable Download"))
        );
        assert!(hits.iter().all(|hit| !hit.contains("patch.msi")));
    }

    #[test]
    fn test_bits_entropy_name() {
        assert_eq!(
            BitsPhantom::is_suspicious("A1B2C3D4E5F6G7H8I9J0K1L2", "http://normal.com/data"),
            Some("High-Entropy Job Name")
        );
    }
}
