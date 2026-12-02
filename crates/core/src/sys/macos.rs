//! macOS backend: libproc FFI. No `lsof`, no subprocesses.
//!
//! Scan: `proc_listallpids` → `PROC_PIDLISTFDS` per PID → `proc_pidfdinfo`
//! (`PROC_PIDFDSOCKETINFO`) per socket fd, keeping TCP sockets in `LISTEN`.

use super::{ProcessSource, Signal, SignalOutcome};
use crate::error::Result;
use crate::model::{Ancestor, ProcessBrief, ProcessInfo, RawSocket};
use libc::{c_char, c_int, c_void};
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::sync::OnceLock;

// `struct socket_fdinfo` from <sys/proc_info.h> is not in the libc crate.
// Rather than mirror its large nested unions, we read the handful of fields
// we need at fixed offsets. Offsets were taken from the macOS SDK with
// `offsetof` and are identical on arm64 and x86_64.
const SOCKET_FDINFO_SIZE: usize = 792;
const OFF_SOI_FAMILY: usize = 184;
const OFF_SOI_KIND: usize = 256;
const OFF_TCP_LPORT: usize = 268;
const OFF_TCP_VFLAG: usize = 288;
const OFF_TCP_LADDR6: usize = 312;
const OFF_TCP_LADDR4: usize = 324;
const OFF_TCP_STATE: usize = 344;

const PROC_PIDFDSOCKETINFO: c_int = 3;
const SOCKINFO_TCP: i32 = 2;
const TSI_S_LISTEN: i32 = 1;
const TSI_S_ESTABLISHED: i32 = 4;
const INI_IPV6: u8 = 0x2;
const PROC_FLAG_CONTROLT: u32 = 0x80;
/// `pbi_status` of a zombie: exited, waiting to be reaped by its parent.
const SZOMB: u32 = 5;

#[repr(C, align(8))]
struct SocketFdInfo([u8; SOCKET_FDINFO_SIZE]);

impl SocketFdInfo {
    fn i32_at(&self, off: usize) -> i32 {
        let mut b = [0u8; 4];
        b.copy_from_slice(&self.0[off..off + 4]);
        i32::from_ne_bytes(b)
    }
}

pub struct MacSource {
    uid: u32,
}

impl Default for MacSource {
    fn default() -> Self {
        Self::new()
    }
}

impl MacSource {
    pub fn new() -> Self {
        // SAFETY: getuid has no preconditions and cannot fail.
        let uid = unsafe { libc::getuid() };
        Self { uid }
    }
}

fn last_errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn all_pids() -> Vec<c_int> {
    // SAFETY: a null buffer with size 0 asks only for the PID count.
    let n = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
    if n <= 0 {
        return Vec::new();
    }
    // Head-room for processes spawned between the two calls.
    let mut pids: Vec<c_int> = vec![0; n as usize + 128];
    let bytes = (pids.len() * size_of::<c_int>()) as c_int;
    // SAFETY: `pids` is a valid, writable buffer of exactly `bytes` bytes.
    let got = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast::<c_void>(), bytes) };
    if got <= 0 {
        return Vec::new();
    }
    pids.truncate(got as usize);
    pids.retain(|&p| p > 0);
    pids
}

/// Fill `buf` with the PID's open fds. Reuses the buffer across PIDs so a scan
/// usually costs one syscall per process.
fn list_fds(pid: c_int, buf: &mut Vec<libc::proc_fdinfo>) -> bool {
    buf.clear();
    loop {
        let cap = buf.capacity();
        let bytes = (cap * size_of::<libc::proc_fdinfo>()) as c_int;
        // SAFETY: the buffer has room for `cap` proc_fdinfo entries, i.e.
        // `bytes` bytes; the kernel writes at most that many.
        let got = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDLISTFDS,
                0,
                buf.as_mut_ptr().cast::<c_void>(),
                bytes,
            )
        };
        if got <= 0 {
            return false;
        }
        let n = got as usize / size_of::<libc::proc_fdinfo>();
        if n >= cap {
            // Possibly truncated: grow and retry.
            buf.reserve(cap * 2);
            continue;
        }
        // SAFETY: the kernel initialised the first `n` entries (n < cap).
        unsafe { buf.set_len(n) };
        return true;
    }
}

fn socket_info(pid: c_int, fd: i32) -> Option<SocketFdInfo> {
    let mut info = SocketFdInfo([0; SOCKET_FDINFO_SIZE]);
    // SAFETY: `info` is a writable, 8-aligned buffer of SOCKET_FDINFO_SIZE
    // bytes, which equals sizeof(struct socket_fdinfo).
    let got = unsafe {
        libc::proc_pidfdinfo(
            pid,
            fd,
            PROC_PIDFDSOCKETINFO,
            (&mut info as *mut SocketFdInfo).cast::<c_void>(),
            SOCKET_FDINFO_SIZE as c_int,
        )
    };
    (got as usize == SOCKET_FDINFO_SIZE).then_some(info)
}

/// TCP state, local port and local address of a socket, if it's TCP/IP.
fn tcp_socket(info: &SocketFdInfo) -> Option<(i32, u16, IpAddr)> {
    if info.i32_at(OFF_SOI_KIND) != SOCKINFO_TCP {
        return None;
    }
    let family = info.i32_at(OFF_SOI_FAMILY);
    if family != libc::AF_INET && family != libc::AF_INET6 {
        return None;
    }
    // insi_lport holds the port in network byte order in its low 16 bits.
    let port = u16::from_be(info.i32_at(OFF_TCP_LPORT) as u16);
    let vflag = info.0[OFF_TCP_VFLAG];
    let addr = if vflag & INI_IPV6 != 0 {
        let mut b = [0u8; 16];
        b.copy_from_slice(&info.0[OFF_TCP_LADDR6..OFF_TCP_LADDR6 + 16]);
        IpAddr::V6(Ipv6Addr::from(b))
    } else {
        let mut b = [0u8; 4];
        b.copy_from_slice(&info.0[OFF_TCP_LADDR4..OFF_TCP_LADDR4 + 4]);
        IpAddr::V4(Ipv4Addr::from(b))
    };
    Some((info.i32_at(OFF_TCP_STATE), port, addr))
}

fn listening_address(info: &SocketFdInfo) -> Option<(u16, IpAddr)> {
    match tcp_socket(info)? {
        (TSI_S_LISTEN, port, addr) => Some((port, addr)),
        _ => None,
    }
}

const SCAN_THREADS: usize = 4;

/// Listening TCP sockets owned by `pids`.
fn sockets_for(pids: &[c_int]) -> Vec<RawSocket> {
    let mut out = Vec::new();
    let mut fds: Vec<libc::proc_fdinfo> = Vec::with_capacity(512);
    for &pid in pids {
        // Fails with EPERM for other users' processes; that's expected.
        if !list_fds(pid, &mut fds) {
            continue;
        }
        for fd in fds.iter() {
            if fd.proc_fdtype != libc::PROX_FDTYPE_SOCKET as u32 {
                continue;
            }
            let Some(info) = socket_info(pid, fd.proc_fd) else {
                continue;
            };
            if let Some((port, address)) = listening_address(&info) {
                out.push(RawSocket {
                    port,
                    address,
                    pid: pid as u32,
                });
            }
        }
    }
    out
}

fn c_chars_to_string(chars: &[c_char]) -> String {
    let bytes: Vec<u8> = chars
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c as u8)
        .collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Parent and name of any process, including other users' (`login` runs as
/// root between Terminal and the shell), which `PROC_PIDTBSDINFO` refuses.
fn short_info(pid: c_int) -> Option<libc::proc_bsdshortinfo> {
    // SAFETY: proc_bsdshortinfo is plain old data; all-zero is a valid value.
    let mut info: libc::proc_bsdshortinfo = unsafe { std::mem::zeroed() };
    let size = size_of::<libc::proc_bsdshortinfo>() as c_int;
    // SAFETY: `info` is a writable buffer of exactly `size` bytes.
    let got = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDT_SHORTBSDINFO,
            0,
            (&mut info as *mut libc::proc_bsdshortinfo).cast::<c_void>(),
            size,
        )
    };
    (got == size).then_some(info)
}

fn bsd_info(pid: c_int) -> std::result::Result<libc::proc_bsdinfo, i32> {
    // SAFETY: proc_bsdinfo is plain old data; all-zero is a valid value.
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = size_of::<libc::proc_bsdinfo>() as c_int;
    // SAFETY: `info` is a writable buffer of exactly `size` bytes.
    let got = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            (&mut info as *mut libc::proc_bsdinfo).cast::<c_void>(),
            size,
        )
    };
    if got == size {
        Ok(info)
    } else {
        Err(last_errno())
    }
}

fn resident_memory(pid: c_int) -> Option<u64> {
    // SAFETY: proc_taskinfo is plain old data; all-zero is a valid value.
    let mut info: libc::proc_taskinfo = unsafe { std::mem::zeroed() };
    let size = size_of::<libc::proc_taskinfo>() as c_int;
    // SAFETY: `info` is a writable buffer of exactly `size` bytes.
    let got = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTASKINFO,
            0,
            (&mut info as *mut libc::proc_taskinfo).cast::<c_void>(),
            size,
        )
    };
    (got == size).then_some(info.pti_resident_size)
}

fn cwd(pid: c_int) -> Option<PathBuf> {
    // SAFETY: proc_vnodepathinfo is plain old data; all-zero is valid.
    let mut info: libc::proc_vnodepathinfo = unsafe { std::mem::zeroed() };
    let size = size_of::<libc::proc_vnodepathinfo>() as c_int;
    // SAFETY: `info` is a writable buffer of exactly `size` bytes.
    let got = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDVNODEPATHINFO,
            0,
            (&mut info as *mut libc::proc_vnodepathinfo).cast::<c_void>(),
            size,
        )
    };
    if got != size {
        return None;
    }
    let flat: Vec<c_char> = info.pvi_cdir.vip_path.iter().flatten().copied().collect();
    let s = c_chars_to_string(&flat);
    (!s.is_empty()).then(|| PathBuf::from(s))
}

fn exe_path(pid: c_int) -> Option<PathBuf> {
    let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: `buf` is writable and its length is passed as the size.
    let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast::<c_void>(), buf.len() as u32) };
    if n <= 0 {
        return None;
    }
    buf.truncate(n as usize);
    Some(PathBuf::from(OsStr::from_bytes(&buf)))
}

fn arg_max() -> usize {
    static ARG_MAX: OnceLock<usize> = OnceLock::new();
    *ARG_MAX.get_or_init(|| {
        let mut mib = [libc::CTL_KERN, libc::KERN_ARGMAX];
        let mut value: c_int = 0;
        let mut len = size_of::<c_int>();
        // SAFETY: mib has 2 valid entries; `value`/`len` describe a writable
        // c_int-sized buffer.
        let rc = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                2,
                (&mut value as *mut c_int).cast::<c_void>(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc == 0 && value > 0 {
            value as usize
        } else {
            256 * 1024
        }
    })
}

/// Command line and launch environment via `KERN_PROCARGS2`: `argc` (i32),
/// exec path, NUL padding, `argc` NUL-terminated arguments, then the
/// environment as `KEY=VALUE` strings. Only keys in
/// [`crate::origin::ENV_KEYS`] are kept.
fn command_line(pid: c_int) -> (Vec<String>, BTreeMap<String, String>) {
    let mut buf = vec![0u8; arg_max()];
    let mut len = buf.len();
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
    // SAFETY: mib has 3 valid entries; `buf`/`len` describe a writable buffer.
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            3,
            buf.as_mut_ptr().cast::<c_void>(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || len < 4 {
        return Default::default();
    }
    buf.truncate(len);
    let argc = i32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]).max(0) as usize;
    let rest = &buf[4..];
    // Skip the exec path and the NUL padding after it.
    let Some(path_end) = rest.iter().position(|&b| b == 0) else {
        return Default::default();
    };
    let Some(args_start) = rest[path_end..].iter().position(|&b| b != 0) else {
        return Default::default();
    };
    let mut strings = rest[path_end + args_start..].split(|&b| b == 0);
    let args = strings
        .by_ref()
        .take(argc)
        .map(|a| String::from_utf8_lossy(a).into_owned())
        .collect();
    let mut env = BTreeMap::new();
    for entry in strings.take_while(|e| !e.is_empty()) {
        let entry = String::from_utf8_lossy(entry);
        if let Some((key, value)) = entry.split_once('=') {
            if crate::origin::ENV_KEYS.contains(&key) {
                env.insert(key.to_string(), value.to_string());
            }
        }
    }
    (args, env)
}

impl ProcessSource for MacSource {
    fn listening_sockets(&self) -> Result<Vec<RawSocket>> {
        let pids = all_pids();
        // One libproc call per process (plus one per socket fd) dominates the
        // scan. The calls are independent, so spread them over a few threads:
        // an idle Mac runs a single thread at low clocks, and this keeps a
        // periodic scan well under 10 ms.
        let threads = std::thread::available_parallelism()
            .map_or(1, |n| n.get())
            .clamp(1, SCAN_THREADS);
        let chunk = pids.len().div_ceil(threads).max(1);
        let mut out = Vec::new();
        std::thread::scope(|scope| {
            let workers: Vec<_> = pids
                .chunks(chunk)
                .map(|part| scope.spawn(move || sockets_for(part)))
                .collect();
            for w in workers {
                // A worker only panics on a bug; skip its share rather than abort.
                if let Ok(found) = w.join() {
                    out.extend(found);
                }
            }
        });
        Ok(out)
    }

    fn process_info(&self, pid: u32) -> Option<ProcessInfo> {
        let cpid = pid as c_int;
        match bsd_info(cpid) {
            Ok(bsd) => {
                let name = {
                    let long = c_chars_to_string(&bsd.pbi_name);
                    if long.is_empty() {
                        c_chars_to_string(&bsd.pbi_comm)
                    } else {
                        long
                    }
                };
                let (cmd, launch_env) = command_line(cpid);
                Some(ProcessInfo {
                    pid,
                    parent_pid: Some(bsd.pbi_ppid),
                    name,
                    exe: exe_path(cpid),
                    cmd,
                    launch_env,
                    cwd: cwd(cpid),
                    memory_bytes: resident_memory(cpid),
                    start_time: Some(bsd.pbi_start_tvsec),
                    owned_by_current_user: bsd.pbi_uid == self.uid,
                    accessible: true,
                    has_tty: Some(bsd.pbi_flags & PROC_FLAG_CONTROLT != 0),
                })
            }
            Err(libc::ESRCH) => None,
            Err(_) => {
                if !self.is_alive(pid) {
                    return None;
                }
                let exe = exe_path(cpid);
                let name = exe
                    .as_ref()
                    .and_then(|p| p.file_name())
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "(system)".to_string());
                Some(ProcessInfo {
                    pid,
                    name,
                    exe,
                    accessible: false,
                    ..Default::default()
                })
            }
        }
    }

    fn inbound_connections(&self, pid: u32, ports: &[u16]) -> Option<u32> {
        let cpid = pid as c_int;
        let mut fds: Vec<libc::proc_fdinfo> = Vec::with_capacity(256);
        if !list_fds(cpid, &mut fds) {
            return None;
        }
        let mut count = 0;
        for fd in fds.iter() {
            if fd.proc_fdtype != libc::PROX_FDTYPE_SOCKET as u32 {
                continue;
            }
            let Some(info) = socket_info(cpid, fd.proc_fd) else {
                continue;
            };
            if let Some((TSI_S_ESTABLISHED, port, _)) = tcp_socket(&info) {
                if ports.contains(&port) {
                    count += 1;
                }
            }
        }
        Some(count)
    }

    fn process_table(&self) -> Vec<ProcessBrief> {
        all_pids()
            .into_iter()
            .filter_map(|pid| {
                let bsd = bsd_info(pid).ok()?;
                let long = c_chars_to_string(&bsd.pbi_name);
                Some(ProcessBrief {
                    pid: pid as u32,
                    parent_pid: Some(bsd.pbi_ppid),
                    name: if long.is_empty() {
                        c_chars_to_string(&bsd.pbi_comm)
                    } else {
                        long
                    },
                    start_time: Some(bsd.pbi_start_tvsec),
                    owned_by_current_user: bsd.pbi_uid == self.uid,
                })
            })
            .collect()
    }

    fn ancestor(&self, pid: u32) -> Option<Ancestor> {
        let cpid = pid as c_int;
        if let Ok(bsd) = bsd_info(cpid) {
            return Some(Ancestor {
                pid,
                parent_pid: Some(bsd.pbi_ppid),
                name: c_chars_to_string(&bsd.pbi_comm),
                exe: exe_path(cpid),
                start_time: Some(bsd.pbi_start_tvsec),
            });
        }
        let short = short_info(cpid)?;
        Some(Ancestor {
            pid,
            parent_pid: Some(short.pbsi_ppid),
            name: c_chars_to_string(&short.pbsi_comm),
            exe: exe_path(cpid),
            start_time: None,
        })
    }

    fn is_alive(&self, pid: u32) -> bool {
        // SAFETY: signal 0 performs only an existence/permission check.
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        if rc != 0 {
            return last_errno() == libc::EPERM;
        }
        // A zombie has already exited and holds no sockets.
        !matches!(bsd_info(pid as c_int), Ok(info) if info.pbi_status == SZOMB)
    }

    fn is_elevated(&self) -> bool {
        // SAFETY: geteuid has no preconditions and cannot fail.
        unsafe { libc::geteuid() == 0 }
    }

    fn signal(&self, pid: u32, signal: Signal) -> SignalOutcome {
        if pid == 0 || pid > i32::MAX as u32 {
            // kill(0, …) would signal our own process group; never do that.
            return SignalOutcome::PermissionDenied;
        }
        let sig = match signal {
            Signal::Graceful => libc::SIGTERM,
            Signal::Force => libc::SIGKILL,
        };
        // SAFETY: pid is a positive PID (checked above), so this targets a
        // single process; the signal is a valid constant.
        let rc = unsafe { libc::kill(pid as libc::pid_t, sig) };
        if rc == 0 {
            return SignalOutcome::Sent;
        }
        match last_errno() {
            libc::ESRCH => SignalOutcome::NotFound,
            _ => SignalOutcome::PermissionDenied,
        }
    }
}
