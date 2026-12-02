//! Windows backend: `GetExtendedTcpTable` for sockets, `sysinfo` for process
//! details, `OpenProcess` + `TerminateProcess` for killing.

use super::{ProcessSource, Signal, SignalOutcome};
use crate::error::{Error, Result};
use crate::model::{Ancestor, ProcessBrief, ProcessInfo, RawSocket};
use std::collections::BTreeMap;
use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, Uid, UpdateKind};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, HANDLE, NO_ERROR,
    STILL_ACTIVE,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID, MIB_TCP_STATE_ESTAB,
    TCP_TABLE_CLASS, TCP_TABLE_OWNER_PID_CONNECTIONS, TCP_TABLE_OWNER_PID_LISTENER,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetExitCodeProcess, OpenProcess, OpenProcessToken, TerminateProcess,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
};

pub struct WindowsSource {
    system: Mutex<System>,
    current_user: Option<Uid>,
}

impl Default for WindowsSource {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsSource {
    pub fn new() -> Self {
        let mut system = System::new();
        let current_user = sysinfo::get_current_pid().ok().and_then(|pid| {
            system.refresh_processes_specifics(
                ProcessesToUpdate::Some(&[pid]),
                false,
                ProcessRefreshKind::nothing().with_user(UpdateKind::Always),
            );
            system.process(pid).and_then(|p| p.user_id().cloned())
        });
        Self {
            system: Mutex::new(system),
            current_user,
        }
    }
}

/// Call `GetExtendedTcpTable` for one address family, growing the buffer
/// until it fits. Returned as `u64`s so the table is suitably aligned.
fn tcp_table(family: u16, class: TCP_TABLE_CLASS) -> Result<Vec<u64>> {
    let mut size: u32 = 0;
    // SAFETY: a null table pointer with size 0 asks only for the size needed.
    unsafe {
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            u32::from(family),
            class,
            0,
        )
    };
    for _ in 0..8 {
        let mut buf: Vec<u64> = vec![0; (size as usize).div_ceil(8) + 1];
        let mut buf_size = (buf.len() * 8) as u32;
        // SAFETY: `buf` is writable and `buf_size` is its exact length in bytes.
        let rc = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr().cast(),
                &mut buf_size,
                0,
                u32::from(family),
                class,
                0,
            )
        };
        match rc {
            NO_ERROR => return Ok(buf),
            // The table grew between calls; `buf_size` now holds the new size.
            ERROR_INSUFFICIENT_BUFFER => size = buf_size,
            other => return Err(Error::Scan(format!("GetExtendedTcpTable error {other}"))),
        }
    }
    Err(Error::Scan("TCP table kept growing".into()))
}

/// View the rows of a `MIB_TCP(6)TABLE_OWNER_PID` buffer: a `u32` entry count
/// followed by the row array (aligned to the row type).
fn rows<T>(buf: &[u64]) -> &[T] {
    let bytes = buf.len() * 8;
    if bytes < 4 {
        return &[];
    }
    let count = (buf[0] & 0xFFFF_FFFF) as usize;
    let offset = std::mem::align_of::<T>().max(4);
    let available = (bytes - offset) / size_of::<T>();
    let n = count.min(available);
    // SAFETY: `buf` is 8-aligned and at least `offset + n * size_of::<T>()`
    // bytes long (checked above); the API fills the rows with plain-old-data
    // structs at that offset, and `T` is one of those row types.
    unsafe {
        let start = buf.as_ptr().cast::<u8>().add(offset).cast::<T>();
        std::slice::from_raw_parts(start, n)
    }
}

/// Ports are stored in network byte order in the low 16 bits.
fn port_from(dw_local_port: u32) -> u16 {
    u16::from_be((dw_local_port & 0xFFFF) as u16)
}

fn open_process(access: u32, pid: u32) -> std::result::Result<isize, u32> {
    // SAFETY: OpenProcess has no memory-safety preconditions; failure is
    // reported through a null handle and GetLastError.
    let handle = unsafe { OpenProcess(access, 0, pid) };
    if handle.is_null() {
        // SAFETY: GetLastError has no preconditions.
        Err(unsafe { GetLastError() })
    } else {
        Ok(handle as isize)
    }
}

fn close(handle: isize) {
    // SAFETY: `handle` came from a successful OpenProcess and is closed once.
    unsafe { CloseHandle(handle as _) };
}

impl ProcessSource for WindowsSource {
    fn listening_sockets(&self) -> Result<Vec<RawSocket>> {
        let mut out = Vec::new();

        let v4 = tcp_table(AF_INET, TCP_TABLE_OWNER_PID_LISTENER)?;
        for row in rows::<MIB_TCPROW_OWNER_PID>(&v4) {
            // dwLocalAddr holds the address bytes in network order.
            let addr = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
            out.push(RawSocket {
                port: port_from(row.dwLocalPort),
                address: IpAddr::V4(addr),
                pid: row.dwOwningPid,
            });
        }

        let v6 = tcp_table(AF_INET6, TCP_TABLE_OWNER_PID_LISTENER)?;
        for row in rows::<MIB_TCP6ROW_OWNER_PID>(&v6) {
            out.push(RawSocket {
                port: port_from(row.dwLocalPort),
                address: IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr)),
                pid: row.dwOwningPid,
            });
        }
        Ok(out)
    }

    fn process_info(&self, pid: u32) -> Option<ProcessInfo> {
        // PID 0 and 4 are kernel pseudo-processes that sysinfo may not report.
        match pid {
            0 => return Some(system_process(pid, "System Idle Process")),
            4 => return Some(system_process(pid, "System")),
            _ => {}
        }
        let mut system = self.system.lock().ok()?;
        let spid = Pid::from_u32(pid);
        system.refresh_processes_specifics(
            ProcessesToUpdate::Some(&[spid]),
            true,
            ProcessRefreshKind::nothing()
                .with_memory()
                .with_exe(UpdateKind::Always)
                .with_cmd(UpdateKind::Always)
                .with_cwd(UpdateKind::Always)
                .with_environ(UpdateKind::Always)
                .with_user(UpdateKind::Always),
        );
        let p = system.process(spid)?;
        let launch_env: BTreeMap<String, String> = p
            .environ()
            .iter()
            .filter_map(|e| {
                let e = e.to_string_lossy();
                let (key, value) = e.split_once('=')?;
                // Windows environment keys are case-insensitive.
                let key = crate::origin::ENV_KEYS
                    .iter()
                    .find(|k| k.eq_ignore_ascii_case(key))?;
                Some((key.to_string(), value.to_string()))
            })
            .collect();
        let user = p.user_id();
        let accessible = p.exe().is_some() || user.is_some();
        Some(ProcessInfo {
            pid,
            parent_pid: p.parent().map(|pp| pp.as_u32()),
            name: p.name().to_string_lossy().into_owned(),
            exe: p.exe().map(|e| e.to_path_buf()),
            cmd: p
                .cmd()
                .iter()
                .map(|a| a.to_string_lossy().into_owned())
                .collect(),
            cwd: p
                .cwd()
                .filter(|c| !c.as_os_str().is_empty())
                .map(|c| c.to_path_buf()),
            memory_bytes: Some(p.memory()).filter(|&m| m > 0),
            start_time: Some(p.start_time()).filter(|&t| t > 0),
            owned_by_current_user: matches!((user, &self.current_user), (Some(a), Some(b)) if a == b),
            accessible,
            has_tty: None,
            launch_env,
        })
    }

    fn ancestor(&self, pid: u32) -> Option<Ancestor> {
        if pid == 0 || pid == 4 {
            return None;
        }
        let mut system = self.system.lock().ok()?;
        let spid = Pid::from_u32(pid);
        system.refresh_processes_specifics(
            ProcessesToUpdate::Some(&[spid]),
            true,
            ProcessRefreshKind::nothing().with_exe(UpdateKind::OnlyIfNotSet),
        );
        let p = system.process(spid)?;
        Some(Ancestor {
            pid,
            parent_pid: p.parent().map(|pp| pp.as_u32()),
            name: p.name().to_string_lossy().into_owned(),
            exe: p.exe().map(|e| e.to_path_buf()),
            start_time: Some(p.start_time()).filter(|&t| t > 0),
        })
    }

    fn inbound_connections(&self, pid: u32, ports: &[u16]) -> Option<u32> {
        let established = MIB_TCP_STATE_ESTAB as u32;
        let mut count = 0;
        let v4 = tcp_table(AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS).ok()?;
        for row in rows::<MIB_TCPROW_OWNER_PID>(&v4) {
            if row.dwOwningPid == pid
                && row.dwState == established
                && ports.contains(&port_from(row.dwLocalPort))
            {
                count += 1;
            }
        }
        let v6 = tcp_table(AF_INET6, TCP_TABLE_OWNER_PID_CONNECTIONS).ok()?;
        for row in rows::<MIB_TCP6ROW_OWNER_PID>(&v6) {
            if row.dwOwningPid == pid
                && row.dwState == established
                && ports.contains(&port_from(row.dwLocalPort))
            {
                count += 1;
            }
        }
        Some(count)
    }

    fn process_table(&self) -> Vec<ProcessBrief> {
        let Ok(mut system) = self.system.lock() else {
            return Vec::new();
        };
        system.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing().with_user(UpdateKind::OnlyIfNotSet),
        );
        system
            .processes()
            .values()
            .map(|p| ProcessBrief {
                pid: p.pid().as_u32(),
                parent_pid: p.parent().map(|pp| pp.as_u32()),
                name: p.name().to_string_lossy().into_owned(),
                start_time: Some(p.start_time()).filter(|&t| t > 0),
                owned_by_current_user: matches!(
                    (p.user_id(), &self.current_user),
                    (Some(a), Some(b)) if a == b
                ),
            })
            .collect()
    }

    fn is_alive(&self, pid: u32) -> bool {
        match open_process(PROCESS_QUERY_LIMITED_INFORMATION, pid) {
            Ok(h) => {
                let mut code: u32 = 0;
                // SAFETY: `h` is a valid process handle; `code` is writable.
                let ok = unsafe { GetExitCodeProcess(h as _, &mut code) };
                close(h);
                ok == 0 || code == STILL_ACTIVE as u32
            }
            Err(e) => e == ERROR_ACCESS_DENIED,
        }
    }

    fn is_elevated(&self) -> bool {
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: GetCurrentProcess returns a pseudo-handle that needs no
        // closing; `token` is a writable HANDLE.
        let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
        if opened == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut len = 0u32;
        // SAFETY: `token` is a valid token handle opened with TOKEN_QUERY;
        // `elevation` is a writable buffer of the size passed.
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenElevation,
                (&mut elevation as *mut TOKEN_ELEVATION).cast(),
                size_of::<TOKEN_ELEVATION>() as u32,
                &mut len,
            )
        };
        // SAFETY: `token` came from a successful OpenProcessToken.
        unsafe { CloseHandle(token) };
        ok != 0 && elevation.TokenIsElevated != 0
    }

    fn signal(&self, pid: u32, _signal: Signal) -> SignalOutcome {
        // Windows has no SIGTERM for other console processes, so both levels
        // terminate. Never touch the kernel pseudo-processes.
        if pid == 0 || pid == 4 {
            return SignalOutcome::PermissionDenied;
        }
        match open_process(PROCESS_TERMINATE, pid) {
            Ok(h) => {
                // SAFETY: `h` is a valid handle opened with PROCESS_TERMINATE.
                let ok = unsafe { TerminateProcess(h as _, 1) };
                close(h);
                if ok != 0 {
                    SignalOutcome::Sent
                } else if self.is_alive(pid) {
                    SignalOutcome::PermissionDenied
                } else {
                    SignalOutcome::NotFound
                }
            }
            Err(ERROR_ACCESS_DENIED) => SignalOutcome::PermissionDenied,
            Err(_) => SignalOutcome::NotFound,
        }
    }
}

fn system_process(pid: u32, name: &str) -> ProcessInfo {
    ProcessInfo {
        pid,
        name: name.to_string(),
        accessible: false,
        ..Default::default()
    }
}
