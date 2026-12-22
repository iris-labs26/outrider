#[cfg(test)]
mod tests {
    use crate::volatile::dns_interrogator::DnsInterrogator;

    #[test]
    fn test_dns_whitelist() {
        assert!(DnsInterrogator::analyze_domain("update.microsoft.com").is_none());
        assert!(DnsInterrogator::analyze_domain("services.google.com").is_none());
        assert!(DnsInterrogator::analyze_domain("test.local").is_none());
    }

    #[test]
    fn test_high_risk_tlds() {
        assert_eq!(
            DnsInterrogator::analyze_domain("malware.top"),
            Some("High-Risk TLD")
        );
        assert_eq!(
            DnsInterrogator::analyze_domain("phish.xyz"),
            Some("High-Risk TLD")
        );
        assert_eq!(
            DnsInterrogator::analyze_domain("evil.tk"),
            Some("High-Risk TLD")
        );
        assert!(DnsInterrogator::analyze_domain("example.cc").is_none());
    }

    #[test]
    fn dga_alone_stays_under_the_host_floor() {
        assert_eq!(DnsInterrogator::score_dns(0, 1), 5);
        assert_eq!(DnsInterrogator::score_dns(0, 20), 15);
        assert!(DnsInterrogator::score_dns(0, 20) < 90);
        assert_eq!(DnsInterrogator::score_dns(1, 0), 25);
    }

    #[test]
    fn test_dga_detection() {
        // High entropy, low vowel ratio
        assert_eq!(
            DnsInterrogator::analyze_domain("xpfjghw729kdnsqz.com"),
            Some("DGA Pattern Detected")
        );

        // Long but has enough vowels (not DGA)
        assert!(DnsInterrogator::analyze_domain("thisisasuperlongbutnormaldomain.com").is_none());
    }

    #[test]
    fn test_embedded_extensions() {
        assert_eq!(
            DnsInterrogator::analyze_domain("invoice.pdf.exe"),
            Some("Embedded File Extension")
        );
        assert_eq!(
            DnsInterrogator::analyze_domain("backup.zip"),
            Some("Embedded File Extension")
        );
        assert_eq!(
            DnsInterrogator::analyze_domain("payload.bat.malicious.net"),
            Some("Embedded File Extension")
        );

        // Words with 'exe' or 'zip' substrings that are not file extension labels must stay clean
        assert!(DnsInterrogator::analyze_domain("healthy.exercise.com").is_none());
        assert!(DnsInterrogator::analyze_domain("tax.exempt.org").is_none());
    }
}
