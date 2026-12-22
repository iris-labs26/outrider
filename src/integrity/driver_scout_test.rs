#[cfg(test)]
mod tests {
    use crate::integrity::driver_scout::{DriverScout, DriverServiceInfo};

    #[test]
    fn test_normalize_kernel_paths() {
        assert_eq!(
            DriverScout::normalize_path("\\SystemRoot\\System32\\drivers\\test.sys"),
            "c:\\windows\\system32\\drivers\\test.sys"
        );
        assert_eq!(
            DriverScout::normalize_path("\\??\\C:\\temp\\malware.sys"),
            "c:\\temp\\malware.sys"
        );
        assert_eq!(
            DriverScout::normalize_path("C:\\Windows\\System32\\drivers\\etc"),
            "c:\\windows\\system32\\drivers\\etc"
        );
    }

    #[test]
    fn harddisk_volume_keeps_the_path_until_a_drive_is_known() {
        let raw = r"\Device\HarddiskVolume2\Users\Public\evil.sys";
        assert_eq!(
            DriverScout::normalize_path(raw),
            r"\device\harddiskvolume2\users\public\evil.sys"
        );
        assert_ne!(DriverScout::normalize_path(raw), r"c:\public\evil.sys");
        assert_eq!(
            DriverScout::normalize_path_with_volumes(raw, &[("\\device\\harddiskvolume2", "d:")]),
            r"d:\users\public\evil.sys"
        );
    }

    #[test]
    fn a_failed_signature_is_not_saved_by_the_directory() {
        assert!(DriverScout::should_report(
            r"c:\windows\system32\drivers\tcpip.sys",
            false
        ));
        assert!(!DriverScout::should_report(
            r"c:\windows\system32\drivers\tcpip.sys",
            true
        ));
        assert!(DriverScout::should_report(
            r"c:\users\public\evil.sys",
            true
        ));
    }

    #[test]
    fn catalog_exceptions_are_exact_file_names() {
        assert!(DriverScout::is_catalog_exception(
            r"c:\windows\system32\ntoskrnl.exe"
        ));
        assert!(DriverScout::is_catalog_exception(
            r"c:\windows\system32\drivers\pci.sys"
        ));
        assert!(DriverScout::is_catalog_exception(
            r"c:\windows\syswow64\hal.dll"
        ));
        assert!(!DriverScout::is_catalog_exception(
            r"c:\windows\system32\drivers\vboxguest.sys"
        ));
        assert!(!DriverScout::is_catalog_exception(
            r"c:\windows\system32\notntoskrnl.exe"
        ));
        assert!(!DriverScout::is_catalog_exception(
            r"c:\users\public\system32\ntoskrnl.exe"
        ));
        assert!(!DriverScout::is_catalog_exception(
            r"c:\windows\temp\ntoskrnl.exe"
        ));
        assert!(!DriverScout::should_report(
            r"c:\windows\system32\ntoskrnl.exe",
            false
        ));
    }

    #[test]
    fn a_short_driver_buffer_grows_and_the_cap_truncates() {
        assert_eq!(DriverScout::driver_retry(1024, 16_384, 8, 8192), Ok(2049));
        assert_eq!(DriverScout::driver_retry(8192, 70_000, 8, 8192), Err(true));
        assert_eq!(DriverScout::driver_retry(1024, 100, 8, 8192), Err(false));
    }

    #[test]
    fn test_driver_heuristics() {
        // Legitimate
        assert!(!DriverScout::is_suspicious(
            "c:\\windows\\system32\\drivers\\tcpip.sys"
        ));
        assert!(!DriverScout::is_suspicious(
            "c:\\windows\\system32\\driverstore\\file.sys"
        ));

        // Suspicious
        assert!(DriverScout::is_suspicious("c:\\users\\public\\bad.sys"));
        assert!(DriverScout::is_suspicious("c:\\windows\\temp\\rootkit.sys"));
        assert!(DriverScout::is_suspicious("c:\\$recycle.bin\\evil.sys"));
        assert!(DriverScout::is_suspicious("c:\\programdata\\something.sys"));
    }

    #[test]
    fn known_vulnerable_byovd_drivers_are_flagged_even_if_signed_in_drivers_dir() {
        assert!(DriverScout::is_known_vulnerable(
            "c:\\windows\\system32\\drivers\\rtcore64.sys"
        ));
        assert!(DriverScout::is_known_vulnerable(
            "c:\\windows\\system32\\drivers\\gdrv.sys"
        ));
        assert!(DriverScout::is_known_vulnerable(
            "c:\\windows\\system32\\drivers\\dbutil_2_3.sys"
        ));
        assert!(DriverScout::is_known_vulnerable(
            "c:\\windows\\system32\\drivers\\mhyprot2.sys"
        ));
        assert!(DriverScout::is_known_vulnerable(
            "c:\\windows\\system32\\drivers\\procexp.sys"
        ));
        assert!(!DriverScout::is_known_vulnerable(
            "c:\\windows\\system32\\drivers\\tcpip.sys"
        ));

        // Even with signature_ok = true in legitimate directory, BYOVD is reported
        assert!(DriverScout::should_report(
            "c:\\windows\\system32\\drivers\\rtcore64.sys",
            true
        ));
        assert!(DriverScout::should_report(
            "c:\\windows\\system32\\drivers\\gdrv.sys",
            true
        ));
        assert!(DriverScout::should_report(
            "c:\\windows\\system32\\drivers\\mhyprot2.sys",
            true
        ));
    }

    #[test]
    fn test_vulnerable_driver_catalog_cve_lookup() {
        let rtcore =
            DriverScout::get_vulnerable_driver_info(r"c:\windows\system32\drivers\rtcore64.sys")
                .expect("rtcore64 should be in catalog");
        assert_eq!(rtcore.cve, "CVE-2019-16098");
        assert!(rtcore.description.contains("MSI Afterburner"));

        let gdrv = DriverScout::get_vulnerable_driver_info(r"C:\Temp\gdrv.sys")
            .expect("gdrv should be in catalog");
        assert_eq!(gdrv.cve, "CVE-2018-19320");

        let mhyprot = DriverScout::get_vulnerable_driver_info(r"mhyprot2.sys")
            .expect("mhyprot2 should be in catalog");
        assert_eq!(mhyprot.cve, "LOLDrivers-001");

        assert!(
            DriverScout::get_vulnerable_driver_info(r"c:\windows\system32\drivers\clean.sys")
                .is_none()
        );
    }

    #[test]
    fn test_audit_unbacked_driver_objects() {
        let driver_objects = vec![
            "tcpip".to_string(),
            "disk".to_string(),
            "null".to_string(),
            "ksecdd".to_string(),
            "ShadowRootkit".to_string(),
            "HiddenManualMapDrv".to_string(),
        ];

        let loaded_drivers = vec!["tcpip.sys".to_string(), "disk.sys".to_string()];

        let unbacked = DriverScout::audit_unbacked_driver_objects(&driver_objects, &loaded_drivers);

        assert_eq!(unbacked.len(), 2);
        assert!(unbacked[0].contains("ShadowRootkit"));
        assert!(unbacked[1].contains("HiddenManualMapDrv"));
    }

    #[test]
    fn test_audit_driver_services_entries() {
        let services = vec![
            DriverServiceInfo {
                service_name: "CleanDriver".into(),
                image_path: r"system32\drivers\clean.sys".into(),
                service_type: 1,
                start_type: 3,
            },
            DriverServiceInfo {
                service_name: "RogueDriver".into(),
                image_path: r"C:\Users\Public\rogue.sys".into(),
                service_type: 1,
                start_type: 2,
            },
            DriverServiceInfo {
                service_name: "VulnerableDriver".into(),
                image_path: r"C:\Windows\System32\drivers\rtcore64.sys".into(),
                service_type: 1,
                start_type: 3,
            },
        ];

        let loaded = vec!["clean.sys".to_string()];
        let findings = DriverScout::audit_driver_services_entries(&services, &loaded);

        assert_eq!(findings.len(), 2);
        assert!(findings[0].contains("CVE-2019-16098") || findings[0].contains("RogueDriver"));
        assert!(findings[1].contains("CVE-2019-16098") || findings[1].contains("RogueDriver"));
    }

    #[test]
    fn test_compute_driver_hash() {
        let mut tmp = std::env::temp_dir();
        tmp.push("test_driver_hash.sys");
        let content = b"MZ\x90\x00synthetic_driver_bytes_for_testing";
        let _ = std::fs::write(&tmp, content);

        let hash = DriverScout::compute_driver_hash(&tmp.to_string_lossy());
        assert!(hash.is_some());
        let expected = crate::core::sha256::sha256_hex(content);
        assert_eq!(hash.unwrap(), expected);

        let _ = std::fs::remove_file(&tmp);
        assert!(DriverScout::compute_driver_hash(&tmp.to_string_lossy()).is_none());
    }

    #[test]
    fn service_backed_driver_objects_are_not_flagged_as_unlinked() {
        let driver_objects = vec![
            "MEIx64".to_string(),
            "VBoxNetAdp".to_string(),
            "PnpManager".to_string(),
            "WMIxWDM".to_string(),
            "TrueRootkitObj".to_string(),
        ];
        let loaded = vec![
            "teedriverw10x64.sys".to_string(),
            "vboxnetadp6.sys".to_string(),
        ];
        let services = vec![
            DriverServiceInfo {
                service_name: "MEIx64".into(),
                image_path:
                    r"\SystemRoot\System32\DriverStore\FileRepository\heci.inf\TeeDriverW10x64.sys"
                        .into(),
                service_type: 1,
                start_type: 3,
            },
            DriverServiceInfo {
                service_name: "VBoxNetAdp".into(),
                image_path: r"\SystemRoot\system32\DRIVERS\VBoxNetAdp6.sys".into(),
                service_type: 1,
                start_type: 3,
            },
        ];
        let unbacked = DriverScout::audit_unbacked_driver_objects_with_services(
            &driver_objects,
            &loaded,
            &services,
        );
        assert_eq!(unbacked.len(), 1);
        assert!(unbacked[0].contains("TrueRootkitObj"));
    }

    #[test]
    fn virtual_crash_dump_drivers_are_recognized() {
        assert!(DriverScout::is_virtual_dump_driver(
            r"c:\windows\system32\drivers\dump_stornvme.sys"
        ));
        assert!(DriverScout::is_virtual_dump_driver(
            r"C:\Windows\System32\drivers\dump_dumpfve.sys"
        ));
        assert!(!DriverScout::is_virtual_dump_driver(
            r"c:\users\public\dump_evil.sys"
        ));
    }
}
