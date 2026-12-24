//! Windows readers over Win32 (no PowerShell or child process per tick): CPU from
//! `GetSystemTimes`, memory from `GlobalMemoryStatusEx`, interfaces from `GetIfTable2`,
//! routes from `GetIpForwardTable2`, sockets from `GetExtendedTcpTable`/`UdpTable`,
//! services from the Service Control Manager and settings from the registry. The pure
//! rules live in [`super::winutil`].
use super::MetricsSampler;
use super::inv::reach::NetInfo;
use super::net::NetSample;
use super::proc::CpuSample;
use super::tcp::{Conn, summarize};
use super::winutil::{
    IF_TYPE_LOOPBACK, filetime, from_wide, if_flags, if_kind, ip_from_v6, ipv4_from_dw,
    port_from_dw, product_name, swap_from_commit, tcp_state_name, wide,
};
use noc_domain::inv::{IfAddr, Listen, Mount};
use noc_domain::model::{Metrics, TopProc};
use std::collections::{BTreeMap, HashMap};
use std::mem::{size_of, zeroed};
use std::net::IpAddr;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, INVALID_HANDLE_VALUE};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
    GetAdaptersAddresses, GetExtendedTcpTable, GetExtendedUdpTable, GetIfTable2,
    GetIpForwardTable2, IP_ADAPTER_ADDRESSES_LH, MIB_IF_TABLE2, MIB_IPFORWARD_TABLE2,
    MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID, MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID,
    TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6,
};
use windows_sys::Win32::Storage::FileSystem::{
    GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_SZ, RRF_RT_REG_DWORD, RRF_RT_REG_SZ, RegCloseKey,
    RegEnumValueW, RegGetValueW, RegOpenKeyExW,
};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, ENUM_SERVICE_STATUS_PROCESSW, EnumServicesStatusExW, OpenSCManagerW,
    OpenServiceW, QUERY_SERVICE_CONFIGW, QueryServiceConfigW, SC_ENUM_PROCESS_INFO,
    SC_MANAGER_CONNECT, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_QUERY_CONFIG, SERVICE_STATE_ALL,
    SERVICE_WIN32,
};
use windows_sys::Win32::System::SystemInformation::{
    ComputerNameDnsHostname, GetComputerNameExW, GetTickCount64, GlobalMemoryStatusEx,
    MEMORYSTATUSEX,
};
use windows_sys::Win32::System::Threading::{
    GetSystemTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
};

const SLOW_EVERY_MS: i64 = 10_000;
const NO_ERROR: u32 = 0;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const ERROR_MORE_DATA: u32 = 234;
const ERROR_BUFFER_OVERFLOW: u32 = 111;
const DRIVE_FIXED: u32 = 3;
const DRIVE_REMOTE: u32 = 4;
/// `IfOperStatusUp`.
const OPER_UP: i32 = 1;

fn cpu() -> CpuSample {
    // SAFETY: three out-params of the right type.
    unsafe {
        let (mut idle, mut kernel, mut user): (FILETIME, FILETIME, FILETIME) =
            (zeroed(), zeroed(), zeroed());
        if GetSystemTimes(&mut idle, &mut kernel, &mut user) == 0 {
            return CpuSample::default();
        }
        let ft = |f: FILETIME| filetime(f.dwLowDateTime, f.dwHighDateTime);
        // Kernel time includes idle time.
        CpuSample {
            idle: ft(idle),
            total: ft(kernel) + ft(user),
        }
    }
}

/// Physical memory in bytes.
pub fn mem_total() -> u64 {
    let mut m = Metrics::default();
    memory(&mut m);
    m.mem_total
}

/// The processes with the largest working sets. The user is not resolved; protected
/// processes that cannot be opened are left out.
fn top_procs() -> Vec<TopProc> {
    let all = process_names()
        .into_iter()
        .filter(|(pid, _)| *pid != 0)
        .filter_map(|(pid, name)| {
            // SAFETY: the handle is closed below; `cb` is the size of the zeroed struct.
            let rss = unsafe {
                let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
                if h.is_null() {
                    return None;
                }
                let mut c: PROCESS_MEMORY_COUNTERS = zeroed();
                c.cb = size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
                let ok = K32GetProcessMemoryInfo(h, &mut c, c.cb) != 0;
                CloseHandle(h);
                ok.then_some(c.WorkingSetSize as u64)?
            };
            Some(TopProc {
                pid: pid as i32,
                name,
                rss,
                ..Default::default()
            })
        })
        .collect();
    super::topproc::top(all, super::topproc::TOP_N)
}

fn memory(m: &mut Metrics) {
    // SAFETY: dwLength set as the API requires.
    let st = unsafe {
        let mut st: MEMORYSTATUSEX = zeroed();
        st.dwLength = size_of::<MEMORYSTATUSEX>() as u32;
        if GlobalMemoryStatusEx(&mut st) == 0 {
            return;
        }
        st
    };
    m.mem_total = st.ullTotalPhys;
    m.mem_used = st.ullTotalPhys.saturating_sub(st.ullAvailPhys);
    (m.swap_total, m.swap_used) = swap_from_commit(
        st.ullTotalPhys,
        st.ullAvailPhys,
        st.ullTotalPageFile,
        st.ullAvailPageFile,
    );
}

/// (total, free-to-caller) bytes of a volume root like `C:\`.
fn disk_space(root: &str) -> Option<(u64, u64)> {
    let w = wide(root);
    let (mut avail, mut total, mut free) = (0u64, 0u64, 0u64);
    // SAFETY: NUL-terminated path, plain out-params.
    (unsafe { GetDiskFreeSpaceExW(w.as_ptr(), &mut avail, &mut total, &mut free) } != 0)
        .then_some((total, avail))
}

/// The system drive (`%SystemDrive%`, normally `C:`).
fn system_root() -> String {
    let d = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    format!("{}\\", d.trim_end_matches('\\'))
}

/// Interfaces from `GetIfTable2`: byte counters, up state, kind and the index → alias map.
/// Loopback and NDIS filter pseudo-interfaces (which repeat their NIC's counters) are
/// skipped.
fn if_table() -> (
    BTreeMap<String, NetSample>,
    BTreeMap<String, bool>,
    HashMap<u32, String>,
) {
    let (mut out, mut up, mut names) = (BTreeMap::new(), BTreeMap::new(), HashMap::new());
    let mut t: *mut MIB_IF_TABLE2 = null_mut();
    // SAFETY: the API allocates the table; it is freed with FreeMibTable below.
    unsafe {
        if GetIfTable2(&mut t) != NO_ERROR || t.is_null() {
            return (out, up, names);
        }
        let rows = std::slice::from_raw_parts((*t).Table.as_ptr(), (*t).NumEntries as usize);
        for r in rows {
            let (hardware, filter) = if_flags(r.InterfaceAndOperStatusFlags._bitfield);
            if r.Type == IF_TYPE_LOOPBACK || filter {
                continue;
            }
            let alias = from_wide(&r.Alias);
            if alias.is_empty() {
                continue;
            }
            names.insert(r.InterfaceIndex, alias.clone());
            let kind = if_kind(r.Type, hardware, &alias, &from_wide(&r.Description));
            // Hidden software adapters (WAN miniports, kernel debug, ...) never carry
            // traffic: leave them out unless they are up.
            if !hardware && r.OperStatus != OPER_UP && kind == "virtual" {
                continue;
            }
            up.insert(alias.clone(), r.OperStatus == OPER_UP);
            out.insert(
                alias,
                NetSample {
                    rx: r.InOctets,
                    tx: r.OutOctets,
                    kind,
                },
            );
        }
        FreeMibTable(t.cast());
    }
    (out, up, names)
}

/// Default IPv4 route with the lowest metric → (gateway, interface index).
fn default_route() -> Option<(String, u32)> {
    let mut t: *mut MIB_IPFORWARD_TABLE2 = null_mut();
    // SAFETY: the API allocates the table; freed below. Only IPv4 rows are read, so the
    // Ipv4 member of the SOCKADDR_INET union is the valid one.
    unsafe {
        if GetIpForwardTable2(AF_INET, &mut t) != NO_ERROR || t.is_null() {
            return None;
        }
        let rows = std::slice::from_raw_parts((*t).Table.as_ptr(), (*t).NumEntries as usize);
        let best = rows
            .iter()
            .filter(|r| r.DestinationPrefix.PrefixLength == 0 && !r.Loopback)
            .min_by_key(|r| r.Metric)
            .map(|r| {
                let gw = ipv4_from_dw(r.NextHop.Ipv4.sin_addr.S_un.S_addr);
                (gw.to_string(), r.InterfaceIndex)
            });
        FreeMibTable(t.cast());
        best
    }
}

/// Fill `buf` from an IP Helper "size then data" call.
fn sized(mut call: impl FnMut(*mut u8, &mut u32) -> u32) -> Option<Vec<u8>> {
    let mut size = 0u32;
    let mut buf: Vec<u8> = Vec::new();
    for _ in 0..4 {
        let r = call(
            if buf.is_empty() {
                null_mut()
            } else {
                buf.as_mut_ptr()
            },
            &mut size,
        );
        match r {
            NO_ERROR if !buf.is_empty() => return Some(buf),
            NO_ERROR | ERROR_INSUFFICIENT_BUFFER | ERROR_MORE_DATA | ERROR_BUFFER_OVERFLOW => {
                // Room for a few sockets opened since the size query.
                buf = vec![0u8; size as usize + 4096];
                size = buf.len() as u32;
            }
            _ => return None,
        }
    }
    None
}

/// Rows of a `MIB_*TABLE_OWNER_PID` buffer (a u32 count, then the rows aligned like the
/// table struct).
///
/// # Safety
/// `buf` must hold a table of `T` rows as written by the IP Helper API.
unsafe fn rows<T: Copy>(buf: &[u8]) -> Vec<T> {
    if buf.len() < 4 {
        return Vec::new();
    }
    let n = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    // The row array starts at the row type's alignment after the count.
    let off = std::mem::align_of::<T>().max(4);
    let max = buf.len().saturating_sub(off) / size_of::<T>();
    (0..n.min(max))
        .map(|i| {
            // SAFETY: in bounds per `max`; read_unaligned as Vec<u8> carries no alignment.
            unsafe { std::ptr::read_unaligned(buf.as_ptr().add(off + i * size_of::<T>()).cast()) }
        })
        .collect()
}

/// One TCP socket: (state, local ip, local port, remote ip, pid).
type TcpRow = (u32, IpAddr, u16, IpAddr, u32);

fn tcp_rows() -> Vec<TcpRow> {
    let mut out = Vec::new();
    // SAFETY: buffers sized by the API; rows read per the table layout.
    unsafe {
        if let Some(b) = sized(|p, n| {
            GetExtendedTcpTable(
                p.cast(),
                n,
                0,
                u32::from(AF_INET),
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        }) {
            for r in rows::<MIB_TCPROW_OWNER_PID>(&b) {
                out.push((
                    r.dwState,
                    IpAddr::V4(ipv4_from_dw(r.dwLocalAddr)),
                    port_from_dw(r.dwLocalPort),
                    IpAddr::V4(ipv4_from_dw(r.dwRemoteAddr)),
                    r.dwOwningPid,
                ));
            }
        }
        if let Some(b) = sized(|p, n| {
            GetExtendedTcpTable(
                p.cast(),
                n,
                0,
                u32::from(AF_INET6),
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        }) {
            for r in rows::<MIB_TCP6ROW_OWNER_PID>(&b) {
                out.push((
                    r.dwState,
                    ip_from_v6(r.ucLocalAddr),
                    port_from_dw(r.dwLocalPort),
                    ip_from_v6(r.ucRemoteAddr),
                    r.dwOwningPid,
                ));
            }
        }
    }
    out
}

/// TCP summary input for [`summarize`].
fn conns() -> Vec<Conn> {
    tcp_rows()
        .into_iter()
        .map(|(st, _, lport, remote, _)| Conn {
            state: tcp_state_name(st).to_string(),
            local_port: lport,
            remote: (!remote.is_unspecified()).then_some(remote),
        })
        .collect()
}

/// pid → executable name.
fn process_names() -> HashMap<u32, String> {
    let mut out = HashMap::new();
    // SAFETY: snapshot handle closed below; dwSize set as required.
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return out;
        }
        let mut e: PROCESSENTRY32W = zeroed();
        e.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut ok = Process32FirstW(snap, &mut e);
        while ok != 0 {
            let name = from_wide(&e.szExeFile);
            out.insert(e.th32ProcessID, name.trim_end_matches(".exe").to_string());
            ok = Process32NextW(snap, &mut e);
        }
        CloseHandle(snap);
    }
    out
}

/// Listening TCP sockets and bound UDP sockets below the ephemeral range (49152), with
/// their process.
pub fn listeners() -> Vec<Listen> {
    const UDP_EPHEMERAL: u16 = 49152;
    let names = process_names();
    let prog = |pid: u32| match pid {
        0 => String::new(),
        4 => "System".to_string(),
        p => names.get(&p).cloned().unwrap_or_default(),
    };
    let mut socks = Vec::new();
    let mut push = |proto: &str, addr: IpAddr, port: u16, pid: u32| {
        socks.push((
            Listen {
                proto: proto.into(),
                port,
                addr: addr.to_string(),
                prog: prog(pid),
                pid: pid as i32,
            },
            0u64,
        ));
    };
    for (st, ip, port, _, pid) in tcp_rows() {
        if st == 2 {
            push("tcp", ip, port, pid);
        }
    }
    // SAFETY: as in tcp_rows.
    unsafe {
        if let Some(b) = sized(|p, n| {
            GetExtendedUdpTable(p.cast(), n, 0, u32::from(AF_INET), UDP_TABLE_OWNER_PID, 0)
        }) {
            for r in rows::<MIB_UDPROW_OWNER_PID>(&b) {
                let port = port_from_dw(r.dwLocalPort);
                if port != 0 && port < UDP_EPHEMERAL {
                    push(
                        "udp",
                        IpAddr::V4(ipv4_from_dw(r.dwLocalAddr)),
                        port,
                        r.dwOwningPid,
                    );
                }
            }
        }
        if let Some(b) = sized(|p, n| {
            GetExtendedUdpTable(p.cast(), n, 0, u32::from(AF_INET6), UDP_TABLE_OWNER_PID, 0)
        }) {
            for r in rows::<MIB_UDP6ROW_OWNER_PID>(&b) {
                let port = port_from_dw(r.dwLocalPort);
                if port != 0 && port < UDP_EPHEMERAL {
                    push("udp", ip_from_v6(r.ucLocalAddr), port, r.dwOwningPid);
                }
            }
        }
    }
    super::inv::ports::attach(socks, &HashMap::new())
}

/// Gateway plus the unicast addresses of every up, non-loopback adapter (`a.b.c.d/len`;
/// link-local IPv6 left out like on Linux).
pub fn netinfo() -> NetInfo {
    let gateway = default_route().map(|r| r.0).unwrap_or_default();
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let Some(buf) = sized(|p, n| {
        // SAFETY: `p` is null or a buffer of `*n` bytes.
        unsafe { GetAdaptersAddresses(u32::from(AF_UNSPEC), flags, null(), p.cast(), n) }
    }) else {
        return NetInfo {
            gateway,
            addrs: Vec::new(),
        };
    };
    // The buffer comes from the system allocator (16-byte aligned on x64), and every
    // read below is unaligned-safe anyway.
    let (mut v4, mut v6) = (Vec::new(), Vec::new());
    let mut p = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    // SAFETY: the list was written into `buf` by the API and stays alive here.
    unsafe {
        while !p.is_null() {
            let a: IP_ADAPTER_ADDRESSES_LH = std::ptr::read_unaligned(p);
            if a.IfType != IF_TYPE_LOOPBACK && a.OperStatus == OPER_UP {
                let name = pwstr(a.FriendlyName);
                let mut u = a.FirstUnicastAddress;
                while !u.is_null() {
                    let ua = std::ptr::read_unaligned(u);
                    let sa = ua.Address.lpSockaddr;
                    if !sa.is_null() {
                        let fam = std::ptr::read_unaligned(sa.cast::<u16>());
                        let plen = ua.OnLinkPrefixLength;
                        if fam == AF_INET {
                            let s: SOCKADDR_IN = std::ptr::read_unaligned(sa.cast());
                            let ip = ipv4_from_dw(s.sin_addr.S_un.S_addr);
                            if !ip.is_link_local() {
                                v4.push(IfAddr {
                                    iface: name.clone(),
                                    addr: format!("{ip}/{plen}"),
                                });
                            }
                        } else if fam == AF_INET6 {
                            let s: SOCKADDR_IN6 = std::ptr::read_unaligned(sa.cast());
                            let ip = std::net::Ipv6Addr::from(s.sin6_addr.u.Byte);
                            if (ip.segments()[0] & 0xffc0) != 0xfe80 && !ip.is_loopback() {
                                v6.push(IfAddr {
                                    iface: name.clone(),
                                    addr: format!("{ip}/{plen}"),
                                });
                            }
                        }
                    }
                    u = ua.Next;
                }
            }
            p = a.Next;
        }
    }
    v4.extend(v6);
    NetInfo { gateway, addrs: v4 }
}

/// NUL-terminated wide string pointer → String.
///
/// # Safety
/// `p` is null or points at a NUL-terminated UTF-16 string.
unsafe fn pwstr(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut n = 0;
    // SAFETY: NUL-terminated per the contract.
    unsafe {
        while *p.add(n) != 0 {
            n += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
    }
}

/// Fixed and network drives (`C:\`, `D:\`, mapped shares) with usage.
pub fn drives() -> Vec<Mount> {
    let mut out = Vec::new();
    // SAFETY: plain query.
    let mask = unsafe { GetLogicalDrives() };
    for i in 0..26u32 {
        if mask & (1 << i) == 0 {
            continue;
        }
        let root = format!("{}:\\", char::from(b'A' + i as u8));
        let w = wide(&root);
        // SAFETY: NUL-terminated path.
        let ty = unsafe { GetDriveTypeW(w.as_ptr()) };
        if ty != DRIVE_FIXED && ty != DRIVE_REMOTE {
            continue;
        }
        let mut fs = [0u16; 64];
        let mut label = [0u16; 261];
        // SAFETY: buffers and their sizes in u16 units.
        let ok = unsafe {
            GetVolumeInformationW(
                w.as_ptr(),
                label.as_mut_ptr(),
                label.len() as u32,
                null_mut(),
                null_mut(),
                null_mut(),
                fs.as_mut_ptr(),
                fs.len() as u32,
            )
        } != 0;
        let Some((total, avail)) = disk_space(&root) else {
            continue;
        };
        if total == 0 {
            continue;
        }
        let fs = if ok { from_wide(&fs) } else { String::new() };
        out.push(Mount {
            path: root.trim_end_matches('\\').to_string(),
            dev: from_wide(&label),
            fs: if fs.is_empty() && ty == DRIVE_REMOTE {
                "smb".into()
            } else {
                fs
            },
            total,
            used: total.saturating_sub(avail),
            net: ty == DRIVE_REMOTE,
        });
    }
    out
}

/// One Win32 service as read from the SCM.
#[derive(Clone, Debug)]
pub struct Service {
    pub name: String,
    pub display: String,
    pub state: u32,
    /// `SERVICE_AUTO_START` (2), `DEMAND` (3), `DISABLED` (4); 0 when not read.
    pub start_type: u32,
    pub exit_code: u32,
    pub specific_exit: u32,
}

/// All Win32 services. The start type (an extra call per service) is read only for
/// stopped ones, which is where it decides failed vs. not started.
pub fn services() -> Result<Vec<Service>, String> {
    // SAFETY: handles closed before return; the enum buffer is sized by the API and
    // read as an array of ENUM_SERVICE_STATUS_PROCESSW whose strings point into it.
    unsafe {
        let scm = OpenSCManagerW(
            null(),
            null(),
            SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE,
        );
        if scm.is_null() {
            return Err(format!(
                "OpenSCManager: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut out = Vec::new();
        let mut buf: Vec<u64> = vec![0; 32 * 1024];
        let mut resume = 0u32;
        loop {
            let (mut needed, mut count) = (0u32, 0u32);
            let ok = EnumServicesStatusExW(
                scm,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_STATE_ALL,
                buf.as_mut_ptr().cast(),
                (buf.len() * 8) as u32,
                &mut needed,
                &mut count,
                &mut resume,
                null(),
            );
            let more = ok == 0
                && std::io::Error::last_os_error().raw_os_error() == Some(ERROR_MORE_DATA as i32);
            if ok == 0 && !more {
                let e = std::io::Error::last_os_error();
                CloseServiceHandle(scm);
                return Err(format!("EnumServicesStatusEx: {e}"));
            }
            let list = std::slice::from_raw_parts(
                buf.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>(),
                count as usize,
            );
            for e in list {
                let st = e.ServiceStatusProcess;
                out.push(Service {
                    name: pwstr(e.lpServiceName),
                    display: pwstr(e.lpDisplayName),
                    state: st.dwCurrentState,
                    start_type: 0,
                    exit_code: st.dwWin32ExitCode,
                    specific_exit: st.dwServiceSpecificExitCode,
                });
            }
            if !more {
                break;
            }
            if needed as usize > buf.len() * 8 {
                buf = vec![0; (needed as usize).div_ceil(8) + 1024];
            }
        }
        for s in out.iter_mut().filter(|s| s.state == 1) {
            s.start_type = start_type(scm, &s.name).unwrap_or(0);
        }
        CloseServiceHandle(scm);
        Ok(out)
    }
}

/// # Safety
/// `scm` is an open SCM handle.
unsafe fn start_type(
    scm: windows_sys::Win32::System::Services::SC_HANDLE,
    name: &str,
) -> Option<u32> {
    let w = wide(name);
    // SAFETY: open handle closed below; the config buffer is 8 KiB, the documented max.
    unsafe {
        let h = OpenServiceW(scm, w.as_ptr(), SERVICE_QUERY_CONFIG);
        if h.is_null() {
            return None;
        }
        let mut buf: Vec<u64> = vec![0; 1024];
        let mut needed = 0u32;
        let ok = QueryServiceConfigW(h, buf.as_mut_ptr().cast(), 8192, &mut needed);
        let r = (ok != 0).then(|| (*buf.as_ptr().cast::<QUERY_SERVICE_CONFIGW>()).dwStartType);
        CloseServiceHandle(h);
        r
    }
}

/// `HKLM\<key>` DWORD value.
pub fn reg_dword(key: &str, value: &str) -> Option<u32> {
    let (k, v) = (wide(key), wide(value));
    let mut d = 0u32;
    let mut len = 4u32;
    // SAFETY: a DWORD out-param of `len` bytes.
    let r = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            k.as_ptr(),
            v.as_ptr(),
            RRF_RT_REG_DWORD,
            null_mut(),
            (&raw mut d).cast(),
            &mut len,
        )
    };
    (r == NO_ERROR).then_some(d)
}

/// `HKLM\<key>` string value.
pub fn reg_string(key: &str, value: &str) -> Option<String> {
    let (k, v) = (wide(key), wide(value));
    let mut buf = vec![0u16; 512];
    let mut len = (buf.len() * 2) as u32;
    // SAFETY: buffer of `len` bytes.
    let r = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            k.as_ptr(),
            v.as_ptr(),
            RRF_RT_REG_SZ,
            null_mut(),
            buf.as_mut_ptr().cast(),
            &mut len,
        )
    };
    (r == NO_ERROR).then(|| from_wide(&buf))
}

/// Whether `HKLM\<key>` exists.
pub fn reg_key_exists(key: &str) -> bool {
    let k = wide(key);
    let mut h: HKEY = null_mut();
    // SAFETY: out handle closed on success.
    unsafe {
        if RegOpenKeyExW(HKEY_LOCAL_MACHINE, k.as_ptr(), 0, KEY_READ, &mut h) != NO_ERROR {
            return false;
        }
        RegCloseKey(h);
    }
    true
}

/// All string values under `HKLM\<key>`; `None` when the key cannot be opened.
pub fn reg_string_values(key: &str) -> Option<Vec<String>> {
    let k = wide(key);
    let mut h: HKEY = null_mut();
    let mut out = Vec::new();
    // SAFETY: handle closed below; name and data buffers passed with their sizes.
    unsafe {
        if RegOpenKeyExW(HKEY_LOCAL_MACHINE, k.as_ptr(), 0, KEY_READ, &mut h) != NO_ERROR {
            return None;
        }
        let mut name = vec![0u16; 16384];
        let mut data = vec![0u16; 8192];
        for i in 0.. {
            let mut nlen = name.len() as u32;
            let mut dlen = (data.len() * 2) as u32;
            let mut ty = 0u32;
            let r = RegEnumValueW(
                h,
                i,
                name.as_mut_ptr(),
                &mut nlen,
                null(),
                &mut ty,
                data.as_mut_ptr().cast(),
                &mut dlen,
            );
            if r == ERROR_MORE_DATA {
                continue; // a rule longer than 16 KiB: skip it
            }
            if r != NO_ERROR {
                break;
            }
            if ty == REG_SZ {
                out.push(from_wide(&data[..(dlen as usize / 2).min(data.len())]));
            }
        }
        RegCloseKey(h);
    }
    Some(out)
}

/// The DNS host name (`GetComputerNameExW`), else `%COMPUTERNAME%`.
pub fn dns_hostname() -> String {
    let mut buf = [0u16; 256];
    let mut n = buf.len() as u32;
    // SAFETY: buffer and its size in u16 units.
    if unsafe { GetComputerNameExW(ComputerNameDnsHostname, buf.as_mut_ptr(), &mut n) } != 0 {
        from_wide(&buf[..n as usize])
    } else {
        std::env::var("COMPUTERNAME").unwrap_or_default()
    }
}

const CURRENT_VERSION: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";

/// (hostname, os, kernel) for the host state: the DNS host name, the product name and
/// `NT <major>.<minor>.<build>.<ubr>`.
pub fn host_facts() -> (String, String, String) {
    let host = dns_hostname();
    let build: u32 = reg_string(CURRENT_VERSION, "CurrentBuildNumber")
        .and_then(|b| b.trim().parse().ok())
        .unwrap_or(0);
    let os = product_name(
        &reg_string(CURRENT_VERSION, "ProductName").unwrap_or_default(),
        build,
        &reg_string(CURRENT_VERSION, "DisplayVersion").unwrap_or_default(),
    );
    let major = reg_dword(CURRENT_VERSION, "CurrentMajorVersionNumber").unwrap_or(10);
    let minor = reg_dword(CURRENT_VERSION, "CurrentMinorVersionNumber").unwrap_or(0);
    let ubr = reg_dword(CURRENT_VERSION, "UBR").unwrap_or(0);
    (host, os, format!("NT {major}.{minor}.{build}.{ubr}"))
}

fn slow() -> Metrics {
    let mut m = Metrics::default();
    if let Some((_, idx)) = default_route() {
        m.def_iface = if_table().2.remove(&idx).unwrap_or_default();
    }
    summarize(&conns(), &mut m);
    m
}

pub fn sample(s: &mut MetricsSampler, now_ms: i64) -> Metrics {
    let mut m = Metrics {
        ts: now_ms,
        ..Metrics::default()
    };
    let c = cpu();
    m.cpu = super::proc::cpu_percent(s.prev_cpu, c);
    s.prev_cpu = c;
    m.cores = std::thread::available_parallelism().map_or(1, |n| n.get() as i32);
    memory(&mut m);
    // SAFETY: plain query. Windows has no load average; load1/5/15 stay 0.
    m.uptime = unsafe { GetTickCount64() } as f64 / 1000.0;
    if let Some((total, avail)) = disk_space(&system_root()) {
        m.disk_total = total;
        m.disk_used = total.saturating_sub(avail);
    }
    let (cur, up, _) = if_table();
    s.update_net(now_ms, cur, |n| up.get(n).copied().unwrap_or(false), &mut m);
    s.slow_fields(now_ms, SLOW_EVERY_MS, &mut m, slow);
    m.top_procs = s.top.update(now_ms, &m, |_| top_procs());
    m
}
