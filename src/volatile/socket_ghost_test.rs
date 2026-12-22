#[cfg(test)]
mod tests {
    use crate::volatile::socket_ghost::{SocketGhost, SocketInfo};

    fn socket(
        local: &str,
        remote: &str,
        remote_port: u16,
        pid: u32,
        protocol: &'static str,
    ) -> SocketInfo {
        SocketInfo {
            local_addr: local.into(),
            _local_port: 4444,
            remote_addr: remote.into(),
            remote_port,
            pid,
            _protocol: protocol,
        }
    }

    #[test]
    fn test_ghost_logic() {
        // PID 0 on a web port stays quiet. Kernel telemetry uses that pid.
        let orphaned_web = socket("192.168.1.2", "1.2.3.4", 80, 0, "TCP");
        assert!(!SocketGhost::is_ghost(&orphaned_web, &[], false, false));

        let orphaned_malicious = socket("192.168.1.2", "1.2.3.4", 4444, 0, "TCP");
        assert!(SocketGhost::is_ghost(
            &orphaned_malicious,
            &[],
            false,
            false
        ));

        let suspicious_system = socket("192.168.1.2", "5.6.7.8", 6667, 4, "TCP");
        assert!(SocketGhost::is_ghost(&suspicious_system, &[], false, false));

        // A live owner on 443 is clean, including when OpenProcess fails.
        let normal = socket("192.168.1.2", "8.8.8.8", 443, 1234, "TCP");
        assert!(!SocketGhost::is_ghost(&normal, &[1234], false, false));
        assert!(!SocketGhost::is_ghost(&normal, &[], false, true));
    }

    #[test]
    fn a_dead_owner_on_https_is_a_ghost() {
        let https = socket("192.168.1.2", "8.8.8.8", 443, 9999, "TCP");
        assert!(SocketGhost::is_ghost(&https, &[4, 100], false, false));
    }

    #[test]
    fn access_denied_on_a_live_pid_is_not_a_ghost() {
        let other = socket("192.168.1.2", "8.8.8.8", 4444, 50, "TCP");
        assert!(!SocketGhost::is_ghost(&other, &[50], false, false));
    }

    #[test]
    fn a_truncated_process_list_does_not_invent_ghosts() {
        let https = socket("192.168.1.2", "8.8.8.8", 443, 9999, "TCP");
        assert!(!SocketGhost::is_ghost(&https, &[], true, false));
    }

    #[test]
    fn loopback_stays_quiet_and_udp_without_a_remote_can_be_a_ghost() {
        let v4 = socket("127.0.0.1", "127.0.0.1", 9, 9999, "TCP");
        let v6 = socket("::1", "::1", 9, 9999, "TCP");
        assert!(!SocketGhost::is_ghost(&v4, &[], false, false));
        assert!(!SocketGhost::is_ghost(&v6, &[], false, false));

        let udp = socket("0.0.0.0", "0.0.0.0", 0, 9999, "UDP");
        assert!(SocketGhost::is_ghost(&udp, &[], false, false));
        assert!(!SocketGhost::is_ghost(&udp, &[9999], false, false));
    }
}
