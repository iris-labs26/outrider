//! TCP and UDP tables.
//!
//! Reads the connection tables. Does not open a socket and does not send.

#[cfg(windows)]
use std::net::{Ipv4Addr, Ipv6Addr};
#[cfg(windows)]
use windows::Win32::Foundation::CloseHandle;
#[cfg(windows)]
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6TABLE_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
    MIB_UDP6TABLE_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
#[cfg(windows)]
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};
#[cfg(windows)]
use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};

use crate::core::ModuleStatus;
#[cfg(windows)]
use crate::core::process_enum::enumerate_pids;
#[cfg(windows)]
use crate::core::{OutriderError, Result as OutriderResult};

/// The Socket Ghost forensic tool.
///
/// It identifies "Orphaned" or suspicious network connections by cross-referencing
/// the system's network tables with the active process list. It flags sockets
/// owned by PIDs that no longer exist or system processes connecting to high-risk ports.
pub struct SocketGhost;

/// Internal structure representing a snapshot of a network socket.
#[cfg(any(windows, test))]
#[derive(Debug)]
pub struct SocketInfo {
    pub local_addr: String,
    pub _local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub pid: u32,
    pub _protocol: &'static str,
}

impl SocketGhost {
    /// Scans active TCP and UDP tables to find "Orphaned" or suspicious connections.
    pub fn scan() -> (String, u8, ModuleStatus) {
        #[cfg(windows)]
        unsafe {
            match Self::perform_scan() {
                Ok((message, score)) => (message, score, ModuleStatus::Ok),
                Err(e) => (
                    format!("Network Analysis Failed: {}", e),
                    0,
                    ModuleStatus::Error,
                ),
            }
        }
        #[cfg(not(windows))]
        {
            (
                "Network scanning is not supported on this platform.".to_string(),
                0,
                ModuleStatus::Unsupported,
            )
        }
    }

    /// Reads TCP and UDP owner tables and compares them to the process list.
    ///
    /// Does not open a socket. A missing table is recorded in the message.
    #[cfg(windows)]
    unsafe fn perform_scan() -> OutriderResult<(String, u8)> {
        let mut ghost_count = 0;
        let mut total_sockets = 0;
        let mut results = Vec::new();
        let mut notes = Vec::new();

        // The process list confirms a missing owner. OpenProcess is only a hint.
        let processes = unsafe { enumerate_pids()? };
        if processes.truncated {
            notes.push("Process list truncated.".to_string());
        }

        let (tcp_sockets, tcp_v6) = unsafe { Self::get_tcp_table()? };
        if !tcp_v6 {
            notes.push("IPv6 TCP table unavailable.".to_string());
        }
        total_sockets += tcp_sockets.len();
        for s in tcp_sockets {
            let opened = unsafe { Self::process_opened(s.pid) };
            if Self::is_ghost(&s, &processes.pids, processes.truncated, opened) {
                ghost_count += 1;
                results.push(format!(
                    "{}:{} (PID {})",
                    s.remote_addr, s.remote_port, s.pid
                ));
            }
        }

        let (udp_sockets, udp_v6) = unsafe { Self::get_udp_table()? };
        if !udp_v6 {
            notes.push("IPv6 UDP table unavailable.".to_string());
        }
        total_sockets += udp_sockets.len();
        for s in udp_sockets {
            let opened = unsafe { Self::process_opened(s.pid) };
            if Self::is_ghost(&s, &processes.pids, processes.truncated, opened) {
                ghost_count += 1;
                results.push(format!("UDP {} (PID {})", s.local_addr, s.pid));
            }
        }

        let note = if notes.is_empty() {
            String::new()
        } else {
            format!(" {}", notes.join(" "))
        };
        if ghost_count == 0 {
            Ok((
                format!("Clean. Checked {total_sockets} active sockets.{note}"),
                0,
            ))
        } else {
            let msg = format!(
                "Detected {ghost_count} ghost/suspicious sockets: {}.{note}",
                results.join(", ")
            );
            // Ghost sockets are a moderate indicator of rootkit-like hidden behavior.
            let score = (ghost_count as u8 * 25).min(100);
            Ok((msg, score))
        }
    }

    /// True when `OpenProcess` succeeds. Failure is not proof the process exited.
    #[cfg(windows)]
    unsafe fn process_opened(pid: u32) -> bool {
        if pid <= 4 {
            return false;
        }
        match unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) } {
            Ok(handle) => {
                let _ = unsafe { CloseHandle(handle) };
                true
            }
            Err(_) => false,
        }
    }

    /// A socket is a ghost when its owner is absent from a complete process list.
    ///
    /// Loopback stays quiet. Port 80 and 443 do not hide a dead owner.
    /// Access denied is not absence: `opened` or a pid still in `live` keeps it clean.
    /// A truncated process list never turns a missing pid into a ghost.
    #[cfg(any(windows, test))]
    pub(crate) fn is_ghost(
        socket: &SocketInfo,
        live: &[u32],
        truncated: bool,
        opened: bool,
    ) -> bool {
        if is_loopback(&socket.remote_addr) || is_loopback(&socket.local_addr) {
            return false;
        }

        // PID 0 is kernel telemetry. Flag it only on a non-web remote port.
        if socket.pid == 0 && socket.remote_port != 0 && socket._protocol != "UDP" {
            return socket.remote_port != 80 && socket.remote_port != 443;
        }

        // PID 4 (System) usually handles SMB. IRC or Tor ports are a finding.
        if socket.pid == 4 && (socket.remote_port == 6667 || socket.remote_port == 9001) {
            return true;
        }

        if socket.pid <= 4 {
            return false;
        }
        if opened || live.contains(&socket.pid) || truncated {
            return false;
        }
        true
    }

    /// IPv4 and IPv6 TCP owner tables. The bool is true when IPv6 was read.
    #[cfg(windows)]
    unsafe fn get_tcp_table() -> OutriderResult<(Vec<SocketInfo>, bool)> {
        let v4 = unsafe { Self::read_tcp4() };
        let v6 = unsafe { Self::read_tcp6() };
        match (v4, v6) {
            (Ok(mut rows), Ok(more)) => {
                rows.extend(more);
                Ok((rows, true))
            }
            (Ok(rows), Err(_)) => Ok((rows, false)),
            (Err(_), Ok(rows)) => Ok((rows, true)),
            (Err(err), Err(_)) => Err(err),
        }
    }

    /// IPv4 and IPv6 UDP owner tables. UDP has no remote peer.
    #[cfg(windows)]
    unsafe fn get_udp_table() -> OutriderResult<(Vec<SocketInfo>, bool)> {
        let v4 = unsafe { Self::read_udp4() };
        let v6 = unsafe { Self::read_udp6() };
        match (v4, v6) {
            (Ok(mut rows), Ok(more)) => {
                rows.extend(more);
                Ok((rows, true))
            }
            (Ok(rows), Err(_)) => Ok((rows, false)),
            (Err(_), Ok(rows)) => Ok((rows, true)),
            (Err(err), Err(_)) => Err(err),
        }
    }

    /// IPv4 TCP owner table via `GetExtendedTcpTable`. Read-only.
    #[cfg(windows)]
    unsafe fn read_tcp4() -> OutriderResult<Vec<SocketInfo>> {
        let mut dw_size = 0u32;
        let _ = unsafe {
            GetExtendedTcpTable(
                None,
                &mut dw_size,
                false,
                AF_INET.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        let mut buffer = vec![0u8; dw_size as usize];
        if unsafe {
            GetExtendedTcpTable(
                Some(buffer.as_mut_ptr() as *mut _),
                &mut dw_size,
                false,
                AF_INET.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        } != 0
        {
            return Err(OutriderError::Internal("Failed to get TCP table".into()));
        }
        let table = unsafe { &*(buffer.as_ptr() as *const MIB_TCPTABLE_OWNER_PID) };
        let rows_ptr = table.table.as_ptr();
        let mut sockets = Vec::new();
        for i in 0..table.dwNumEntries {
            let row = unsafe { &*rows_ptr.add(i as usize) };
            sockets.push(SocketInfo {
                local_addr: Ipv4Addr::from(u32::from_be(row.dwLocalAddr)).to_string(),
                _local_port: u16::from_be(row.dwLocalPort as u16),
                remote_addr: Ipv4Addr::from(u32::from_be(row.dwRemoteAddr)).to_string(),
                remote_port: u16::from_be(row.dwRemotePort as u16),
                pid: row.dwOwningPid,
                _protocol: "TCP",
            });
        }
        Ok(sockets)
    }

    /// IPv6 TCP owner table via `GetExtendedTcpTable`. Read-only.
    #[cfg(windows)]
    unsafe fn read_tcp6() -> OutriderResult<Vec<SocketInfo>> {
        let mut dw_size = 0u32;
        let _ = unsafe {
            GetExtendedTcpTable(
                None,
                &mut dw_size,
                false,
                AF_INET6.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        let mut buffer = vec![0u8; dw_size as usize];
        if unsafe {
            GetExtendedTcpTable(
                Some(buffer.as_mut_ptr() as *mut _),
                &mut dw_size,
                false,
                AF_INET6.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        } != 0
        {
            return Err(OutriderError::Internal(
                "Failed to get IPv6 TCP table".into(),
            ));
        }
        let table = unsafe { &*(buffer.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID) };
        let rows_ptr = table.table.as_ptr();
        let mut sockets = Vec::new();
        for i in 0..table.dwNumEntries {
            let row = unsafe { &*rows_ptr.add(i as usize) };
            sockets.push(SocketInfo {
                local_addr: Ipv6Addr::from(row.ucLocalAddr).to_string(),
                _local_port: u16::from_be(row.dwLocalPort as u16),
                remote_addr: Ipv6Addr::from(row.ucRemoteAddr).to_string(),
                remote_port: u16::from_be(row.dwRemotePort as u16),
                pid: row.dwOwningPid,
                _protocol: "TCP",
            });
        }
        Ok(sockets)
    }

    /// IPv4 UDP owner table via `GetExtendedUdpTable`. Read-only.
    #[cfg(windows)]
    unsafe fn read_udp4() -> OutriderResult<Vec<SocketInfo>> {
        let mut dw_size = 0u32;
        let _ = unsafe {
            GetExtendedUdpTable(
                None,
                &mut dw_size,
                false,
                AF_INET.0 as u32,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        let mut buffer = vec![0u8; dw_size as usize];
        if unsafe {
            GetExtendedUdpTable(
                Some(buffer.as_mut_ptr() as *mut _),
                &mut dw_size,
                false,
                AF_INET.0 as u32,
                UDP_TABLE_OWNER_PID,
                0,
            )
        } != 0
        {
            return Err(OutriderError::Internal("Failed to get UDP table".into()));
        }
        let table = unsafe { &*(buffer.as_ptr() as *const MIB_UDPTABLE_OWNER_PID) };
        let rows_ptr = table.table.as_ptr();
        let mut sockets = Vec::new();
        for i in 0..table.dwNumEntries {
            let row = unsafe { &*rows_ptr.add(i as usize) };
            sockets.push(SocketInfo {
                local_addr: Ipv4Addr::from(u32::from_be(row.dwLocalAddr)).to_string(),
                _local_port: u16::from_be(row.dwLocalPort as u16),
                remote_addr: "0.0.0.0".to_string(),
                remote_port: 0,
                pid: row.dwOwningPid,
                _protocol: "UDP",
            });
        }
        Ok(sockets)
    }

    /// IPv6 UDP owner table via `GetExtendedUdpTable`. Read-only.
    #[cfg(windows)]
    unsafe fn read_udp6() -> OutriderResult<Vec<SocketInfo>> {
        let mut dw_size = 0u32;
        let _ = unsafe {
            GetExtendedUdpTable(
                None,
                &mut dw_size,
                false,
                AF_INET6.0 as u32,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        let mut buffer = vec![0u8; dw_size as usize];
        if unsafe {
            GetExtendedUdpTable(
                Some(buffer.as_mut_ptr() as *mut _),
                &mut dw_size,
                false,
                AF_INET6.0 as u32,
                UDP_TABLE_OWNER_PID,
                0,
            )
        } != 0
        {
            return Err(OutriderError::Internal(
                "Failed to get IPv6 UDP table".into(),
            ));
        }
        let table = unsafe { &*(buffer.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID) };
        let rows_ptr = table.table.as_ptr();
        let mut sockets = Vec::new();
        for i in 0..table.dwNumEntries {
            let row = unsafe { &*rows_ptr.add(i as usize) };
            sockets.push(SocketInfo {
                local_addr: Ipv6Addr::from(row.ucLocalAddr).to_string(),
                _local_port: u16::from_be(row.dwLocalPort as u16),
                remote_addr: "::".to_string(),
                remote_port: 0,
                pid: row.dwOwningPid,
                _protocol: "UDP",
            });
        }
        Ok(sockets)
    }
}

/// Loopback stays suppressed for both families. Unspecified is not loopback.
#[cfg(any(windows, test))]
fn is_loopback(addr: &str) -> bool {
    if let Ok(v4) = addr.parse::<std::net::Ipv4Addr>() {
        return v4.is_loopback();
    }
    if let Ok(v6) = addr.parse::<std::net::Ipv6Addr>() {
        return v6.is_loopback();
    }
    false
}
