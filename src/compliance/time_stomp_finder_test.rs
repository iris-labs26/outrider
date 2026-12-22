#[cfg(test)]
mod tests {
    use crate::compliance::time_stomp_finder::{
        NtfsTimes, TimeStompFinder, modified_in_the_future, ntfs_times_from_record, si_before_fn,
    };
    use std::fs::File;
    use std::io::Write;
    use std::time::{Duration, SystemTime};
    use tempfile::tempdir;

    #[test]
    fn test_analyze_timestamps_normal() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("normal.txt");
        let mut file = File::create(&file_path).unwrap();
        writeln!(file, "test").unwrap();

        // Should be clean
        assert!(TimeStompFinder::analyze_timestamps(file_path.to_str().unwrap()).is_none());
    }

    #[test]
    fn test_analyze_timestamps_nonexistent() {
        assert!(TimeStompFinder::analyze_timestamps("C:\\nonexistent\\file.exe").is_none());
    }

    #[test]
    fn whole_second_filetime_is_not_a_stomp() {
        let stamp = 132_000_000_000_000_000; // divisible by 10_000_000
        assert!(
            si_before_fn(&NtfsTimes {
                si_created: stamp,
                si_modified: stamp,
                fn_created: stamp,
                fn_modified: stamp,
            })
            .is_none()
        );
    }

    #[test]
    fn si_backdated_past_file_name_is_a_stomp() {
        let file_name = 132_000_000_000_000_000;
        let backdated = file_name - (3_600 * 10_000_000) - 1;
        assert_eq!(
            si_before_fn(&NtfsTimes {
                si_created: backdated,
                si_modified: backdated,
                fn_created: file_name,
                fn_modified: file_name,
            }),
            Some("$STANDARD_INFORMATION earlier than $FILE_NAME")
        );
    }

    #[test]
    fn future_timestamp_needs_more_than_one_hour() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        assert!(!modified_in_the_future(now + Duration::from_secs(600), now));
        assert!(modified_in_the_future(now + Duration::from_secs(3601), now));
    }

    #[test]
    fn a_short_record_is_not_a_stomp_and_a_whole_second_stamp_is_not_either() {
        assert!(ntfs_times_from_record(b"FILE").is_none());
        assert!(ntfs_times_from_record(&[0u8; 8]).is_none());
        let stamp = 132_000_000_000_000_000;
        assert!(
            si_before_fn(&NtfsTimes {
                si_created: stamp,
                si_modified: stamp,
                fn_created: stamp,
                fn_modified: stamp,
            })
            .is_none()
        );
    }

    #[test]
    fn ntfs_record_yields_both_time_pairs() {
        let hour = 3_600 * 10_000_000 + 1;
        let record = sample_record(100, 200, 100 + hour, 200 + hour);
        let times = ntfs_times_from_record(&record).unwrap();
        assert_eq!(times.si_created, 100);
        assert_eq!(times.fn_created, 100 + hour);
        assert!(si_before_fn(&times).is_some());
    }

    fn sample_record(
        si_created: u64,
        si_modified: u64,
        fn_created: u64,
        fn_modified: u64,
    ) -> Vec<u8> {
        let mut record = vec![0u8; 512];
        record[0..4].copy_from_slice(b"FILE");
        // usa_count < 2 means there is no sector fixup to apply.
        record[4] = 0x30;
        record[6] = 1;
        record[0x14] = 0x30;

        let si_value = {
            let mut value = vec![0u8; 32];
            value[0..8].copy_from_slice(&si_created.to_le_bytes());
            value[8..16].copy_from_slice(&si_modified.to_le_bytes());
            value
        };
        let fn_value = {
            let mut value = vec![0u8; 66];
            value[8..16].copy_from_slice(&fn_created.to_le_bytes());
            value[16..24].copy_from_slice(&fn_modified.to_le_bytes());
            value[65] = 1; // Win32 name
            value
        };
        write_attr(&mut record, 0x30, 0x10, &si_value);
        let next = 0x30 + align8(24 + si_value.len());
        write_attr(&mut record, next, 0x30, &fn_value);
        let end = next + align8(24 + fn_value.len());
        record[end..end + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        record
    }

    fn align8(len: usize) -> usize {
        (len + 7) & !7
    }

    fn write_attr(record: &mut [u8], offset: usize, attr_type: u32, value: &[u8]) {
        let length = align8(24 + value.len());
        record[offset..offset + 4].copy_from_slice(&attr_type.to_le_bytes());
        record[offset + 4..offset + 8].copy_from_slice(&(length as u32).to_le_bytes());
        record[offset + 16..offset + 20].copy_from_slice(&(value.len() as u32).to_le_bytes());
        record[offset + 20] = 24;
        record[offset + 24..offset + 24 + value.len()].copy_from_slice(value);
    }

    #[test]
    fn test_platform_scan_fallback() {
        let (msg, score, status) = TimeStompFinder::scan();
        #[cfg(not(windows))]
        {
            assert_eq!(status, crate::core::ModuleStatus::Unsupported);
            assert_eq!(score, 0);
            assert!(msg.contains("not supported"));
        }
        #[cfg(windows)]
        {
            let _ = (msg, score, status);
        }
    }

    #[test]
    fn test_apply_update_sequence_fixup_and_rejections() {
        use super::super::time_stomp_finder::apply_update_sequence;

        // Valid 1024-byte FILE record with usa_off=48, usa_count=3 (2 sectors)
        let mut rec = vec![0u8; 1024];
        rec[0..4].copy_from_slice(b"FILE");
        rec[4..6].copy_from_slice(&48u16.to_le_bytes());
        rec[6..8].copy_from_slice(&3u16.to_le_bytes());
        // Signature 0xABCD, sector 0 replacement 0x1122, sector 1 replacement 0x3344
        rec[48..50].copy_from_slice(&0xABCDu16.to_le_bytes());
        rec[50..52].copy_from_slice(&0x1122u16.to_le_bytes());
        rec[52..54].copy_from_slice(&0x3344u16.to_le_bytes());
        rec[510..512].copy_from_slice(&0xABCDu16.to_le_bytes());
        rec[1022..1024].copy_from_slice(&0xABCDu16.to_le_bytes());
        assert!(apply_update_sequence(&mut rec));
        assert_eq!(&rec[510..512], &0x1122u16.to_le_bytes());
        assert_eq!(&rec[1022..1024], &0x3344u16.to_le_bytes());

        // Signature mismatch -> false
        assert!(!apply_update_sequence(&mut rec));

        // usa_count < 2 -> true
        let mut small_usa = vec![0u8; 64];
        small_usa[0..4].copy_from_slice(b"FILE");
        small_usa[4..6].copy_from_slice(&48u16.to_le_bytes());
        small_usa[6..8].copy_from_slice(&1u16.to_le_bytes());
        assert!(apply_update_sequence(&mut small_usa));

        // Out-of-bounds sectors -> false
        small_usa[6..8].copy_from_slice(&4u16.to_le_bytes());
        assert!(!apply_update_sequence(&mut small_usa));
    }
}
