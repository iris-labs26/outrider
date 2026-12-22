#[cfg(test)]
mod tests {
    use crate::identity::token_scout::TokenScout;
    #[cfg(windows)]
    use windows::Win32::Foundation::LUID;
    #[cfg(windows)]
    use windows::Win32::Security::SE_PRIVILEGE_ENABLED;

    #[test]
    fn test_suspicious_holder() {
        assert!(!TokenScout::is_suspicious_holder("lsass.exe"));
        assert!(!TokenScout::is_suspicious_holder("svchost.exe"));

        assert!(TokenScout::is_suspicious_holder("malware.exe"));
        assert!(TokenScout::is_suspicious_holder("cmd.exe"));
        assert!(TokenScout::is_suspicious_holder("powershell.exe"));
        assert!(TokenScout::is_suspicious_holder("juicypotato.exe"));
    }

    #[cfg(windows)]
    #[test]
    fn test_has_enabled_privilege() {
        let luid = LUID {
            LowPart: 1,
            HighPart: 2,
        };
        let privileges = vec![(luid, SE_PRIVILEGE_ENABLED.0)];

        assert!(TokenScout::has_enabled_privilege(&privileges, &Some(luid)));

        let other_luid = LUID {
            LowPart: 3,
            HighPart: 4,
        };
        assert!(!TokenScout::has_enabled_privilege(
            &privileges,
            &Some(other_luid)
        ));

        let disabled_privs = vec![(luid, 0)];
        assert!(!TokenScout::has_enabled_privilege(
            &disabled_privs,
            &Some(luid)
        ));
    }
}
