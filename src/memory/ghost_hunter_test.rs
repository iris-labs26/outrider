//! Unit tests for Ghost Hunter: Anti-Forensic DKOM Process & Sleeping Beacon Triage

use super::ghost_hunter::{GhostHunter, GhostThreat};
use crate::core::ModuleStatus;

#[test]
fn test_clean_system_evaluates_zero() {
    let findings: Vec<GhostThreat> = Vec::new();
    let score = GhostHunter::score_findings(&findings);
    assert_eq!(score, 0);
}

#[test]
fn test_dkom_ghost_detection_from_threads() {
    let snapshot_pids = vec![4, 500, 600, 700];
    let thread_pids = vec![500, 600, 700, 1337]; // 1337 is missing from snapshot!
    let window_pids = vec![500];
    let handle_pids = vec![600];

    let ghosts =
        GhostHunter::find_dkom_ghost_pids(&snapshot_pids, &thread_pids, &window_pids, &handle_pids);

    assert_eq!(ghosts.len(), 1);
    assert_eq!(ghosts[0].0, 1337);
    assert!(ghosts[0].1.contains("Thread"));
    assert!(GhostHunter::is_dkom_ghost(1337, &snapshot_pids));
    assert!(!GhostHunter::is_dkom_ghost(500, &snapshot_pids));
}

#[test]
fn test_dkom_ghost_detection_from_windows_and_handles() {
    let snapshot_pids = vec![4, 100, 200];
    let thread_pids = vec![100];
    let window_pids = vec![200, 4040]; // 4040 has an active window but no process entry
    let handle_pids = vec![100, 5050]; // 5050 is held open by csrss but unlinked

    let ghosts =
        GhostHunter::find_dkom_ghost_pids(&snapshot_pids, &thread_pids, &window_pids, &handle_pids);

    assert_eq!(ghosts.len(), 2);
    let ghost_pids: Vec<u32> = ghosts.iter().map(|(pid, _)| *pid).collect();
    assert!(ghost_pids.contains(&4040));
    assert!(ghost_pids.contains(&5050));
}

#[test]
fn test_unbacked_thread_start_heuristics() {
    const COMMIT: u32 = 0x1000;
    const PRIVATE: u32 = 0x20000;
    const MAPPED: u32 = 0x40000;
    const IMAGE: u32 = 0x1000000;
    const EXEC: u32 = 0x10;
    const EXEC_READ: u32 = 0x20;
    const EXEC_RW: u32 = 0x40;
    const READWRITE: u32 = 0x04;

    // Legitimate PE image backed code
    assert!(!GhostHunter::is_unbacked_thread_start(
        COMMIT, EXEC_READ, IMAGE
    ));
    // Non-executable memory
    assert!(!GhostHunter::is_unbacked_thread_start(
        COMMIT, READWRITE, PRIVATE
    ));
    // Non-committed memory
    assert!(!GhostHunter::is_unbacked_thread_start(
        0x2000, EXEC_READ, PRIVATE
    ));

    // Malicious unbacked private execution (shellcode / reflective DLL)
    assert!(GhostHunter::is_unbacked_thread_start(COMMIT, EXEC, PRIVATE));
    assert!(GhostHunter::is_unbacked_thread_start(
        COMMIT, EXEC_READ, PRIVATE
    ));
    assert!(GhostHunter::is_unbacked_thread_start(
        COMMIT, EXEC_RW, PRIVATE
    ));
    // Mapped unbacked section
    assert!(GhostHunter::is_unbacked_thread_start(
        COMMIT, EXEC_READ, MAPPED
    ));
}

#[test]
fn test_sleeping_beacon_heuristics() {
    // Both unbacked start and waiting state must hold
    assert!(GhostHunter::is_sleeping_beacon(true, true));
    assert!(!GhostHunter::is_sleeping_beacon(true, false));
    assert!(!GhostHunter::is_sleeping_beacon(false, true));
    assert!(!GhostHunter::is_sleeping_beacon(false, false));
}

#[test]
fn test_score_accumulation_caps_at_100() {
    let findings = vec![
        GhostThreat::DkomGhostProcess {
            pid: 1337,
            source: "Thread Enumeration",
        },
        GhostThreat::SleepingBeacon {
            pid: 2020,
            tid: 4040,
            start_addr: 0x7fff0000,
        },
        GhostThreat::UnbackedThreadStart {
            pid: 3030,
            tid: 6060,
            start_addr: 0x7fee0000,
            mem_type: "MEM_PRIVATE",
        },
    ];

    let score = GhostHunter::score_findings(&findings);
    assert_eq!(score, 100);

    // Single finding scores
    let dkom_only = vec![GhostThreat::DkomGhostProcess {
        pid: 1337,
        source: "Thread",
    }];
    assert_eq!(GhostHunter::score_findings(&dkom_only), 85);

    let beacon_only = vec![GhostThreat::SleepingBeacon {
        pid: 2020,
        tid: 4040,
        start_addr: 0x7fff0000,
    }];
    assert_eq!(GhostHunter::score_findings(&beacon_only), 70);

    let unbacked_only = vec![GhostThreat::UnbackedThreadStart {
        pid: 3030,
        tid: 6060,
        start_addr: 0x7fee0000,
        mem_type: "MEM_PRIVATE",
    }];
    assert_eq!(GhostHunter::score_findings(&unbacked_only), 50);
}

#[test]
fn test_platform_scan_execution() {
    let (msg, score, status) = GhostHunter::scan();
    #[cfg(windows)]
    {
        assert!(status == ModuleStatus::Ok || status == ModuleStatus::Error);
        assert!(score <= 100);
        assert!(!msg.is_empty());
    }
    #[cfg(not(windows))]
    {
        assert_eq!(status, ModuleStatus::Unsupported);
        assert_eq!(score, 0);
        assert!(msg.contains("not supported"));
    }
}
