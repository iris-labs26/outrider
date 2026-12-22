#[cfg(test)]
mod tests {
    use crate::compliance::event_gap_detector::{EventGapDetector, LogObservation};
    use chrono::{TimeZone, Timelike, Utc};

    fn at(hour: u32, minute: u32) -> LogObservation {
        LogObservation {
            system_time: Utc.with_ymd_and_hms(2026, 5, 12, hour, minute, 0).unwrap(),
            event_id: 4624,
            record_id: None,
        }
    }

    #[test]
    fn test_extract_timestamp_from_xml() {
        let xml = r#"<Event><System><TimeCreated SystemTime='2026-05-12T14:30:05.1234567Z'/></System></Event>"#;
        let expected = Utc.with_ymd_and_hms(2026, 5, 12, 14, 30, 5).unwrap();

        let extracted = EventGapDetector::extract_timestamp(xml).unwrap();
        assert_eq!(extracted.date_naive(), expected.date_naive());
        assert_eq!(extracted.hour(), expected.hour());
    }

    #[test]
    fn test_extract_timestamp_invalid() {
        assert!(EventGapDetector::extract_timestamp("invalid xml").is_none());
        assert!(
            EventGapDetector::extract_timestamp("<TimeCreated SystemTime='bad-date'/>").is_none()
        );
    }

    #[test]
    fn idle_gap_is_not_scored() {
        let mut newer = at(18, 0);
        newer.record_id = Some(20);
        let mut older = at(12, 0);
        older.record_id = Some(19);
        let assessment = EventGapDetector::assess_log(&[newer, older]);
        assert_eq!(assessment.score, 0);
        assert!(assessment.summary.contains("Unscored idle gaps"));
        assert!(!assessment.summary.contains("CRITICAL"));
    }

    #[test]
    fn cleared_log_scores_without_calling_an_idle_gap_critical() {
        let mut clear = at(18, 0);
        clear.event_id = 1102;
        clear.record_id = Some(3);
        let mut older = at(12, 0);
        older.record_id = Some(2);
        let assessment = EventGapDetector::assess_log(&[clear, older]);
        assert_eq!(assessment.score, 90);
        assert!(assessment.summary.contains("1102"));
        assert!(assessment.summary.contains("gap"));
    }

    #[test]
    fn record_id_drop_scores_below_the_host_floor() {
        let mut newer = at(18, 5);
        newer.record_id = Some(4);
        let mut older = at(18, 4);
        older.record_id = Some(9000);
        let assessment = EventGapDetector::assess_log(&[newer, older]);
        assert_eq!(assessment.score, 35);
        assert!(assessment.score < 90);
        assert!(assessment.summary.contains("record id dropped"));
    }

    #[test]
    fn observation_reads_event_and_record_ids() {
        let xml = r#"<Event><System><EventID>1102</EventID><EventRecordID>12</EventRecordID><TimeCreated SystemTime='2026-05-12T14:30:05.1234567Z'/></System></Event>"#;
        let observation = EventGapDetector::observation_from_xml(xml).unwrap();
        assert_eq!(observation.event_id, 1102);
        assert_eq!(observation.record_id, Some(12));
    }

    #[test]
    fn a_non_anchor_export_and_a_long_idle_list_stay_unscored() {
        let xml = br#"<Event><System><EventID>4624</EventID><EventRecordID>8</EventRecordID><TimeCreated SystemTime='2026-05-12T14:30:05.1234567Z'/></System></Event>"#;
        let events = EventGapDetector::observations_from_export(xml).expect("xml");
        assert_eq!(events[0].event_id, 4624);
        assert_eq!(EventGapDetector::assess_log(&events).score, 0);

        let mut idle = Vec::new();
        for step in (0..10).rev() {
            let mut event = at(0, 0);
            event.system_time += chrono::Duration::hours(step * 2);
            event.event_id = 4624;
            event.record_id = Some(step as u64);
            idle.push(event);
        }
        let assessment = EventGapDetector::assess_log(&idle);
        assert_eq!(assessment.score, 0);
        assert!(assessment.summary.contains('…'));
        assert!(!assessment.summary.contains("CRITICAL"));
    }

    #[test]
    fn an_xml_export_and_a_binary_evtx_both_score() {
        let xml = br#"<Event><System><EventID>1102</EventID><EventRecordID>12</EventRecordID><TimeCreated SystemTime='2026-05-12T14:30:05.1234567Z'/></System></Event>"#;
        let events = EventGapDetector::observations_from_export(xml).expect("xml");
        assert_eq!(events.len(), 1);
        assert_eq!(EventGapDetector::assess_log(&events).score, 90);
        let err = EventGapDetector::observations_from_export(b"ElfFile\0rest").expect_err("binary");
        assert_eq!(err, "EVTX file is smaller than header block (4096 bytes)");
        let err = EventGapDetector::observations_from_export(b"not an export").expect_err("header");
        assert_eq!(err, "unknown EVTX header");
    }

    #[test]
    fn binary_evtx_records_score_and_assess_log_correctly() {
        let evtx_bytes = crate::core::offline_evtx::tests::create_synthetic_evtx();
        let events = EventGapDetector::observations_from_export(&evtx_bytes).expect("parse evtx");
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].event_id, 1100); // Sorted newest first
        assert_eq!(events[1].event_id, 1102);

        let assessment = EventGapDetector::assess_log(&events);
        assert!(assessment.score >= 90);
        assert!(assessment.summary.contains("Security log cleared (1102)"));
        assert!(
            assessment
                .summary
                .contains("Event log service stopped (1100)")
        );
    }

    #[test]
    fn test_service_stopped_and_record_holes() {
        let mut stop = at(18, 0);
        stop.event_id = 1100; // Service stopped
        stop.record_id = Some(500);

        let mut older = at(12, 0);
        older.event_id = 4624;
        older.record_id = Some(200); // 300 hole (> 100)

        let assessment = EventGapDetector::assess_log(&[stop, older]);
        // Base 40 for service stop + 20 for scored gap + 35 for record id hole = 95
        assert_eq!(assessment.score, 95);
        assert!(assessment.summary.contains("1100"));
        assert!(assessment.summary.contains("record id hole"));
    }

    #[test]
    fn normal_shutdown_1100_without_hole_or_clear_is_not_scored() {
        let mut shutdown = at(22, 0);
        shutdown.event_id = 1100;
        shutdown.record_id = Some(500);
        let mut prev = at(20, 0);
        prev.event_id = 4624;
        prev.record_id = Some(495);
        let assessment = EventGapDetector::assess_log(&[shutdown, prev]);
        assert_eq!(assessment.score, 0);
        assert!(!assessment.summary.contains("Anti-forensic indicators"));
    }

    #[test]
    fn test_export_encoding_and_file_scan() {
        use std::io::Write;

        // UTF-8 BOM
        let mut utf8_bom = vec![0xEF, 0xBB, 0xBF];
        utf8_bom.extend_from_slice(br#"<Event><System><EventID>1102</EventID><EventRecordID>12</EventRecordID><TimeCreated SystemTime='2026-05-12T14:30:05.1234567Z'/></System></Event>"#);
        let obs = EventGapDetector::observations_from_export(&utf8_bom).unwrap();
        assert_eq!(obs.len(), 1);

        // UTF-16 LE BOM
        let xml_str = "<Event><System><EventID>1102</EventID><EventRecordID>1</EventRecordID><TimeCreated SystemTime='2026-05-12T14:30:05.1234567Z'/></System></Event>";
        let mut utf16_bytes = vec![0xFF, 0xFE];
        for u in xml_str.encode_utf16() {
            utf16_bytes.extend_from_slice(&u.to_le_bytes());
        }
        let obs_u16 = EventGapDetector::observations_from_export(&utf16_bytes).unwrap();
        assert_eq!(obs_u16.len(), 1);

        // Odd-length UTF-16
        let bad_utf16 = vec![0xFF, 0xFE, 0x41];
        assert!(EventGapDetector::observations_from_export(&bad_utf16).is_err());

        // File scan with tempfile
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        tmp.write_all(&utf8_bom).unwrap();
        let path = tmp.path().to_str().unwrap();

        let (msg, score, status) = EventGapDetector::scan_with(Some(path), &[]);
        assert_eq!(status, crate::core::ModuleStatus::Ok);
        assert_eq!(score, 90);
        assert!(msg.contains("1102"));

        // Platform fallback
        let (plat_msg, plat_score, plat_status) = EventGapDetector::scan();
        #[cfg(not(windows))]
        {
            assert_eq!(plat_status, crate::core::ModuleStatus::Unsupported);
            assert_eq!(plat_score, 0);
            assert!(plat_msg.contains("not supported"));
        }
        #[cfg(windows)]
        {
            let _ = (plat_msg, plat_score, plat_status);
        }
    }
}
