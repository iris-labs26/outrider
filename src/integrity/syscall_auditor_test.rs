#[cfg(test)]
mod tests {
    use crate::integrity::syscall_auditor::SyscallAuditor;

    #[test]
    fn test_analyze_bytes_clean() {
        let clean_prologue = [0x4C, 0x8B, 0xD1, 0xB8, 0x18]; // mov r10, rcx; mov eax, ...
        assert!(!SyscallAuditor::analyze_bytes(&clean_prologue));
    }

    #[test]
    fn test_analyze_bytes_hooked_jmp() {
        let hooked_jmp = [0xE9, 0x11, 0x22, 0x33, 0x44]; // JMP ...
        assert!(SyscallAuditor::analyze_bytes(&hooked_jmp));
    }

    #[test]
    fn test_analyze_bytes_hooked_prologue() {
        let weird_prologue = [0x90, 0x90, 0x90, 0x90, 0x90]; // NOPs
        assert!(SyscallAuditor::analyze_bytes(&weird_prologue));
    }

    #[test]
    fn test_count_modified_regions() {
        let clean = [
            0x4C, 0x8B, 0xD1, 0xB8, 0x18, 0x00, 0x00, 0x00, 0x0F, 0x05, 0xC3,
        ];
        // Identical memory: 0 regions
        assert_eq!(SyscallAuditor::count_modified_regions(&clean, &clean), 0);

        // One 5-byte hook: 1 region
        let mut hooked_one = clean;
        hooked_one[0..5].copy_from_slice(&[0xE9, 0xAA, 0xBB, 0xCC, 0xDD]);
        assert_eq!(
            SyscallAuditor::count_modified_regions(&clean, &hooked_one),
            1
        );

        // Two separated modifications: 2 regions
        let mut hooked_two = clean;
        hooked_two[0] = 0x90;
        hooked_two[10] = 0x90;
        assert_eq!(
            SyscallAuditor::count_modified_regions(&clean, &hooked_two),
            2
        );
    }

    #[test]
    fn test_extract_text_section_malformed() {
        use crate::integrity::Unhooker;
        // Truncated buffer fails gracefully
        assert!(Unhooker::extract_text_section(&[0u8; 10]).is_err());
        // Invalid MZ magic fails gracefully
        assert!(Unhooker::extract_text_section(&[0u8; 128]).is_err());
    }

    #[test]
    fn test_check_telemetry_patch() {
        // Clean prologue (e.g. standard sub rsp / mov)
        let clean = [0x48, 0x89, 0x5C, 0x24, 0x08];
        assert_eq!(SyscallAuditor::check_telemetry_patch(&clean), None);

        // Instant RET
        assert_eq!(
            SyscallAuditor::check_telemetry_patch(&[0xC3]),
            Some("Instant RET (0xC3)")
        );

        // Instant RET 0x14
        assert_eq!(
            SyscallAuditor::check_telemetry_patch(&[0xC2, 0x14, 0x00]),
            Some("Instant RET 0x14 (0xC2 14 00)")
        );

        // Zero Return
        assert_eq!(
            SyscallAuditor::check_telemetry_patch(&[0x31, 0xC0, 0xC3]),
            Some("Zero Return (31 C0 C3)")
        );

        // Zero Return x64
        assert_eq!(
            SyscallAuditor::check_telemetry_patch(&[0x48, 0x31, 0xC0, 0xC3]),
            Some("Zero Return x64 (48 31 C0 C3)")
        );

        // AMSI Error Return (0x80070057)
        assert_eq!(
            SyscallAuditor::check_telemetry_patch(&[0xB8, 0x57, 0x00, 0x07, 0x80, 0xC3]),
            Some("AMSI Error Bypass (B8 57 00 07 80 C3)")
        );
    }
}
