#[cfg(test)]
mod tests {
    use super::super::patch_auditor::{
        AutologgerSessionInfo, KernelModuleRange, MinifilterSecurityInfo, PatchAuditor,
    };
    #[cfg(not(windows))]
    use crate::core::ModuleStatus;

    #[test]
    fn test_clean_prologue_not_flagged() {
        // Standard ntdll syscall prologue (mov r10, rcx; mov eax, sys_id)
        let clean_ntdll = [0x4C, 0x8B, 0xD1, 0xB8, 0x24, 0x00, 0x00, 0x00];
        assert_eq!(PatchAuditor::check_telemetry_patch(&clean_ntdll), None);

        // Standard function prologue (push rbp; mov rbp, rsp)
        let clean_func = [0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83];
        assert_eq!(PatchAuditor::check_telemetry_patch(&clean_func), None);

        // Empty bytes
        assert_eq!(PatchAuditor::check_telemetry_patch(&[]), None);
    }

    #[test]
    fn test_ret_instant_patch() {
        let ret_patch = [0xC3, 0x90, 0x90, 0x90];
        assert_eq!(
            PatchAuditor::check_telemetry_patch(&ret_patch),
            Some("Instant RET (0xC3)")
        );
    }

    #[test]
    fn test_etw_ret_stack_patch() {
        let etw_patch_14 = [0xC2, 0x14, 0x00, 0x90];
        assert_eq!(
            PatchAuditor::check_telemetry_patch(&etw_patch_14),
            Some("Instant RET 0x14 (0xC2 14 00)")
        );

        let etw_patch_0c = [0xC2, 0x0C, 0x00, 0x90];
        assert_eq!(
            PatchAuditor::check_telemetry_patch(&etw_patch_0c),
            Some("Instant RET 0x0C (0xC2 0C 00)")
        );

        let etw_patch_08 = [0xC2, 0x08, 0x00, 0x90];
        assert_eq!(
            PatchAuditor::check_telemetry_patch(&etw_patch_08),
            Some("Instant RET 0x08 (0xC2 08 00)")
        );

        let etw_patch_04 = [0xC2, 0x04, 0x00, 0x90];
        assert_eq!(
            PatchAuditor::check_telemetry_patch(&etw_patch_04),
            Some("Instant RET 0x04 (0xC2 04 00)")
        );
    }

    #[test]
    fn test_zero_return_patches() {
        // 32-bit zero return
        let zero_x86 = [0x31, 0xC0, 0xC3, 0x90];
        assert_eq!(
            PatchAuditor::check_telemetry_patch(&zero_x86),
            Some("Zero Return (31 C0 C3)")
        );

        // 64-bit zero return
        let zero_x64 = [0x48, 0x31, 0xC0, 0xC3];
        assert_eq!(
            PatchAuditor::check_telemetry_patch(&zero_x64),
            Some("Zero Return x64 (48 31 C0 C3)")
        );
    }

    #[test]
    fn test_amsi_error_bypass_patch() {
        // mov eax, 0x80070057; ret
        let amsi_err = [0xB8, 0x57, 0x00, 0x07, 0x80, 0xC3];
        assert_eq!(
            PatchAuditor::check_telemetry_patch(&amsi_err),
            Some("AMSI Error Bypass (B8 57 00 07 80 C3)")
        );
    }

    #[test]
    fn test_success_spoof_return_patch() {
        // mov eax, 0; ret
        let s_ok = [0xB8, 0x00, 0x00, 0x00, 0x00, 0xC3];
        assert_eq!(
            PatchAuditor::check_telemetry_patch(&s_ok),
            Some("Success Spoof Return (B8 00 00 00 00 C3)")
        );
    }

    #[test]
    fn test_jmp_and_nop_patches() {
        // Relative 32-bit JMP
        let jmp_rel32 = [0xE9, 0x40, 0x12, 0x00, 0x00];
        assert_eq!(
            PatchAuditor::check_telemetry_patch(&jmp_rel32),
            Some("Hooking JMP rel32 (E9)")
        );

        // Short relative JMP
        let jmp_rel8 = [0xEB, 0x0E, 0x90, 0x90];
        assert_eq!(
            PatchAuditor::check_telemetry_patch(&jmp_rel8),
            Some("Hooking JMP rel8 (EB)")
        );

        // NOP sled
        let nop_sled = [0x90, 0x90, 0x90, 0x90];
        assert_eq!(
            PatchAuditor::check_telemetry_patch(&nop_sled),
            Some("NOP Sled Blinding (90 90 90)")
        );
    }

    #[test]
    fn test_decode_ex_fast_ref() {
        // Pointer with bottom 3 bits set as ref count
        let raw = 0xFFFF_F801_1234_5677u64; // 0x7 = 0b111
        let decoded = PatchAuditor::decode_ex_fast_ref(raw);
        assert_eq!(decoded, 0xFFFF_F801_1234_5670u64);
        assert_eq!(decoded & 0x7, 0);
    }

    #[test]
    fn test_audit_callback_array_clean() {
        let drivers = vec![
            KernelModuleRange {
                name: "ntoskrnl.exe".to_string(),
                base_address: 0xFFFF_F801_1000_0000,
                image_size: 0x00A0_0000,
            },
            KernelModuleRange {
                name: "fltmgr.sys".to_string(),
                base_address: 0xFFFF_F801_1100_0000,
                image_size: 0x0010_0000,
            },
        ];

        // Entries inside valid drivers with ref counts
        let raw_entries = [0xFFFF_F801_1000_1230 | 3, 0xFFFF_F801_1100_5670 | 1, 0, 0];

        let findings = PatchAuditor::audit_callback_array(
            "PspCreateProcessNotifyRoutine",
            &raw_entries,
            &drivers,
        );
        assert!(
            findings.is_empty(),
            "Expected no findings, got: {:?}",
            findings
        );
    }

    #[test]
    fn test_audit_callback_array_zeroed_holes() {
        let drivers = vec![KernelModuleRange {
            name: "ntoskrnl.exe".to_string(),
            base_address: 0xFFFF_F801_1000_0000,
            image_size: 0x0100_0000,
        }];

        // Entry 0 valid, Entry 1 zeroed (HOLE), Entry 2 valid
        let raw_entries = [
            0xFFFF_F801_1000_1000 | 1,
            0x0000_0000_0000_0000,
            0xFFFF_F801_1000_2000 | 2,
            0x0000_0000_0000_0000,
        ];

        let findings = PatchAuditor::audit_callback_array(
            "PspCreateProcessNotifyRoutine",
            &raw_entries,
            &drivers,
        );
        assert_eq!(findings.len(), 1);
        assert!(findings[0].contains("Zeroed callback hole detected"));
        assert!(findings[0].contains("PspCreateProcessNotifyRoutine[1]"));
    }

    #[test]
    fn test_audit_callback_array_unbacked_and_noncanonical() {
        let drivers = vec![KernelModuleRange {
            name: "ntoskrnl.exe".to_string(),
            base_address: 0xFFFF_F801_1000_0000,
            image_size: 0x0100_0000,
        }];

        let raw_entries = [
            0x0000_7FFF_1234_5670 | 1, // Userland / non-canonical
            0xFFFF_F801_9999_0000 | 2, // Outside ntoskrnl range (unbacked)
        ];

        let findings = PatchAuditor::audit_callback_array(
            "PspCreateThreadNotifyRoutine",
            &raw_entries,
            &drivers,
        );
        assert_eq!(findings.len(), 2);
        assert!(findings[0].contains("Non-canonical kernel callback address"));
        assert!(findings[1].contains("Unbacked kernel callback routine"));
    }

    #[test]
    fn test_audit_autologger_entries() {
        let clean_entries = vec![
            AutologgerSessionInfo {
                session_name: "DefenderApiLogger".to_string(),
                start_value: 1,
                etw_ti_blinded: false,
            },
            AutologgerSessionInfo {
                session_name: "Circular Kernel Context Logger".to_string(),
                start_value: 0,
                etw_ti_blinded: false,
            },
        ];
        assert!(PatchAuditor::audit_autologger_entries(&clean_entries).is_empty());

        let blinded_entries = vec![AutologgerSessionInfo {
            session_name: "DefenderAuditLogger".to_string(),
            start_value: 0,       // Suppressed
            etw_ti_blinded: true, // ETW-TI disabled
        }];
        let findings = PatchAuditor::audit_autologger_entries(&blinded_entries);
        assert_eq!(findings.len(), 2);
        assert!(findings[0].contains("SUPPRESSED (Start = 0)"));
        assert!(findings[1].contains("ETW-TI) provider is BLINDED"));
    }

    #[test]
    fn test_audit_security_minifilters() {
        let active_edr = ["WinDefend", "Sense"];
        let clean_filters = vec![MinifilterSecurityInfo {
            driver_name: "WdFilter".to_string(),
            altitude: 328010, // In Anti-Virus range 320000-329999
        }];
        assert!(PatchAuditor::audit_security_minifilters(&active_edr, &clean_filters).is_empty());

        let detached_filters = vec![MinifilterSecurityInfo {
            driver_name: "NullFilter".to_string(),
            altitude: 40000,
        }];
        let findings = PatchAuditor::audit_security_minifilters(&active_edr, &detached_filters);
        assert_eq!(findings.len(), 1);
        assert!(
            findings[0].contains(
                "Active security service(s) [WinDefend, Sense] detected without registered"
            )
        );
    }

    #[test]
    fn test_scoring_patches() {
        assert_eq!(PatchAuditor::score_patches(0), 0);
        assert_eq!(PatchAuditor::score_patches(1), 30);
        assert_eq!(PatchAuditor::score_patches(2), 60);
        assert_eq!(PatchAuditor::score_patches(3), 90);
        assert_eq!(PatchAuditor::score_patches(4), 100);
        assert_eq!(PatchAuditor::score_patches(10), 100);

        // Multi-vector scoring
        assert_eq!(PatchAuditor::score_patch_findings(0, 0, 0, 0), 0);
        assert_eq!(PatchAuditor::score_patch_findings(1, 0, 0, 0), 30);
        assert_eq!(PatchAuditor::score_patch_findings(0, 1, 0, 0), 40);
        assert_eq!(PatchAuditor::score_patch_findings(0, 0, 1, 0), 50);
        assert_eq!(PatchAuditor::score_patch_findings(0, 0, 0, 1), 35);
        assert_eq!(PatchAuditor::score_patch_findings(1, 1, 0, 0), 70);
        assert_eq!(PatchAuditor::score_patch_findings(1, 1, 1, 1), 100); // capped at 100
    }

    #[test]
    #[cfg(not(windows))]
    fn test_patch_auditor_linux_stub() {
        let (message, score, status) = PatchAuditor::scan();
        assert_eq!(score, 0);
        assert_eq!(status, ModuleStatus::Unsupported);
        assert!(message.contains("not supported"));
    }
}
