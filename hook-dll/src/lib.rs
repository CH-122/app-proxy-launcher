mod fake_ip;
mod socks5;

use dashmap::{DashMap, DashSet};
use once_cell::sync::{Lazy, OnceCell};
use retour::{Function, GenericDetour, HookableWith};
use std::ffi::{CStr, OsString};
use std::mem::{size_of, transmute, zeroed};
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::os::windows::ffi::OsStringExt;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use windows_sys::core::{GUID, PCSTR, PCWSTR, PSTR, PWSTR};
use windows_sys::Win32::Foundation::{
    CloseHandle, DuplicateHandle, GetLastError, SetLastError, BOOL, DUPLICATE_SAME_ACCESS, FALSE,
    HANDLE, HINSTANCE, INVALID_HANDLE_VALUE, TRUE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Networking::WinSock::{
    closesocket, connect, freeaddrinfo, getaddrinfo, getsockopt, ioctlsocket, select, socket,
    FreeAddrInfoExW, FreeAddrInfoW, GetAddrInfoExW, GetAddrInfoW, WSACleanup, WSAConnect,
    WSAGetLastError, WSAGetOverlappedResult, WSAIoctl, WSASetLastError, WSAStartup, ADDRINFOA,
    ADDRINFOEXW, ADDRINFOW, AF_INET, AF_INET6, AF_UNSPEC, FD_SET, IN6_ADDR, IN_ADDR, IN_ADDR_0,
    INVALID_SOCKET, IPPROTO_TCP, IPPROTO_UDP, LPLOOKUPSERVICE_COMPLETION_ROUTINE,
    LPWSAOVERLAPPED_COMPLETION_ROUTINE, QOS, SIO_GET_EXTENSION_FUNCTION_POINTER, SOCKADDR,
    SOCKADDR_IN, SOCKADDR_IN6, SOCKET, SOCKET_ERROR, SOCK_DGRAM, SOCK_STREAM, SOL_SOCKET,
    SO_ERROR, SO_TYPE, TIMEVAL, WSABUF, WSADATA, WSAECONNREFUSED, WSAEWOULDBLOCK,
    WSAHOST_NOT_FOUND, WSA_IO_PENDING, WSA_NOT_ENOUGH_MEMORY,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::System::Environment::{GetEnvironmentVariableW, SetEnvironmentVariableW};
use windows_sys::Win32::System::IO::{
    CreateIoCompletionPort, PostQueuedCompletionStatus, OVERLAPPED,
};
use windows_sys::Win32::System::LibraryLoader::{
    DisableThreadLibraryCalls, GetModuleFileNameW, GetModuleHandleW, GetProcAddress,
};
use windows_sys::Win32::System::Memory::{
    VirtualAllocEx, VirtualFreeEx, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE,
};
use windows_sys::Win32::System::SystemServices::{DLL_PROCESS_ATTACH, DLL_PROCESS_DETACH};
use windows_sys::Win32::System::Threading::{
    CreateProcessA, CreateProcessAsUserW, CreateProcessW, CreateRemoteThread, CreateThread,
    GetCurrentProcess, IsWow64Process, ResumeThread, SetEvent, WaitForSingleObject,
    CREATE_SUSPENDED, PROCESS_CREATION_FLAGS, PROCESS_INFORMATION, STARTUPINFOA, STARTUPINFOW,
};
use windows_sys::Win32::System::Diagnostics::Debug::WriteProcessMemory;

const FIONBIO: i32 = 0x8004_667E_u32 as i32;
const AI_NUMERICHOST: i32 = 0x0000_0004;

/// `{25a207b9-ddf3-4660-8ee9-76e58c74063e}`
const WSAID_CONNECTEX: GUID = GUID {
    data1: 0x25a2_07b9,
    data2: 0xddf3,
    data3: 0x4660,
    data4: [0x8e, 0xe9, 0x76, 0xe5, 0x8c, 0x74, 0x06, 0x3e],
};

static OUR_HMODULE: AtomicUsize = AtomicUsize::new(0);
static ORIG_CONNECT_EX: AtomicUsize = AtomicUsize::new(0);
static HOOK_CONNECT_EX: OnceCell<GenericDetour<FnConnectEx>> = OnceCell::new();
static CONNECT_EX_INIT_LOCK: Lazy<Mutex<()>> = Lazy::new(|| Mutex::new(()));
static NONBLOCKING_SOCKETS: Lazy<DashSet<usize>> = Lazy::new(DashSet::new);
static FAKE_ADDRINFO_W_PTRS: Lazy<DashSet<usize>> = Lazy::new(DashSet::new);
static FAKE_ADDRINFO_A_PTRS: Lazy<DashSet<usize>> = Lazy::new(DashSet::new);
static FAKE_ADDRINFO_EX_W_PTRS: Lazy<DashSet<usize>> = Lazy::new(DashSet::new);
/// Maps `socket -> (iocp_handle, completion_key)` so `detour_connect_ex` can post
/// IOCP completions identically to Windows Winsock.
static SOCKET_IOCP: Lazy<DashMap<usize, (usize, usize)>> = Lazy::new(DashMap::new);
/// Maps suspended child `hThread` handles to duplicated `hProcess` handles so
/// caller-suspended processes (e.g. Chromium sandbox children) are injected right
/// when the parent calls `ResumeThread`, after sandbox initialization completes.
static PENDING_INJECT_THREADS: Lazy<DashMap<usize, usize>> = Lazy::new(DashMap::new);

static PROXY_ADDR: Lazy<SocketAddrV4> = Lazy::new(|| {
    read_config_var("MY_PROXY_ADDR")
        .and_then(|s| s.trim().parse::<SocketAddrV4>().ok())
        .unwrap_or_else(|| SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 7897))
});

static LOG_SOCKET: Lazy<Option<(UdpSocket, SocketAddrV4)>> = Lazy::new(|| {
    let addr_str = read_config_var("MY_PROXY_LOG_ADDR")?;
    let addr: SocketAddrV4 = addr_str.trim().parse().ok()?;
    let sock = UdpSocket::bind("127.0.0.1:0").ok()?;
    let _ = sock.set_nonblocking(true);
    Some((sock, addr))
});

fn emit_log(level: &str, source: &str, msg: &str) {
    if let Some((ref sock, addr)) = *LOG_SOCKET {
        let line = format!("{level}|{source}|{msg}\n");
        let _ = sock.send_to(line.as_bytes(), addr);
    }
}

fn format_target_label(ip: Ipv4Addr, port: u16, domain: Option<&str>) -> String {
    match domain {
        Some(d) => format!("{d}:{port} (FakeIP {ip})"),
        None => format!("{ip}:{port}"),
    }
}

#[repr(C)]
struct FakeAddrInfoW {
    info: ADDRINFOW,
    addr: SOCKADDR_IN,
}

#[repr(C)]
struct FakeAddrInfoA {
    info: ADDRINFOA,
    addr: SOCKADDR_IN,
}

#[repr(C)]
struct FakeAddrInfoExW {
    info: ADDRINFOEXW,
    addr: SOCKADDR_IN,
}

type FnConnect = unsafe extern "system" fn(SOCKET, *const SOCKADDR, i32) -> i32;
type FnWSAConnect = unsafe extern "system" fn(
    SOCKET,
    *const SOCKADDR,
    i32,
    *const WSABUF,
    *mut WSABUF,
    *const QOS,
    *const QOS,
) -> i32;
type FnIoctlsocket = unsafe extern "system" fn(SOCKET, i32, *mut u32) -> i32;
type FnClosesocket = unsafe extern "system" fn(SOCKET) -> i32;
type FnGetAddrInfoW = unsafe extern "system" fn(
    PCWSTR,
    PCWSTR,
    *const ADDRINFOW,
    *mut *mut ADDRINFOW,
) -> i32;
type FnGetaddrinfo = unsafe extern "system" fn(
    PCSTR,
    PCSTR,
    *const ADDRINFOA,
    *mut *mut ADDRINFOA,
) -> i32;
type FnFreeAddrInfoW = unsafe extern "system" fn(*const ADDRINFOW);
type FnFreeaddrinfo = unsafe extern "system" fn(*const ADDRINFOA);
type FnGetAddrInfoExW = unsafe extern "system" fn(
    PCWSTR,
    PCWSTR,
    u32,
    *const GUID,
    *const ADDRINFOEXW,
    *mut *mut ADDRINFOEXW,
    *const TIMEVAL,
    *const OVERLAPPED,
    LPLOOKUPSERVICE_COMPLETION_ROUTINE,
    *mut HANDLE,
) -> i32;
type FnFreeAddrInfoExW = unsafe extern "system" fn(*const ADDRINFOEXW);
type FnCreateProcessW = unsafe extern "system" fn(
    PCWSTR,
    PWSTR,
    *const SECURITY_ATTRIBUTES,
    *const SECURITY_ATTRIBUTES,
    BOOL,
    PROCESS_CREATION_FLAGS,
    *const core::ffi::c_void,
    PCWSTR,
    *const STARTUPINFOW,
    *mut PROCESS_INFORMATION,
) -> BOOL;
type FnCreateProcessA = unsafe extern "system" fn(
    PCSTR,
    PSTR,
    *const SECURITY_ATTRIBUTES,
    *const SECURITY_ATTRIBUTES,
    BOOL,
    PROCESS_CREATION_FLAGS,
    *const core::ffi::c_void,
    PCSTR,
    *const STARTUPINFOA,
    *mut PROCESS_INFORMATION,
) -> BOOL;
type FnCreateProcessAsUserW = unsafe extern "system" fn(
    HANDLE,
    PCWSTR,
    PWSTR,
    *const SECURITY_ATTRIBUTES,
    *const SECURITY_ATTRIBUTES,
    BOOL,
    PROCESS_CREATION_FLAGS,
    *const core::ffi::c_void,
    PCWSTR,
    *const STARTUPINFOW,
    *mut PROCESS_INFORMATION,
) -> BOOL;
type FnResumeThread = unsafe extern "system" fn(HANDLE) -> u32;
type FnCreateIoCompletionPort =
    unsafe extern "system" fn(HANDLE, HANDLE, usize, u32) -> HANDLE;
type FnWSAIoctl = unsafe extern "system" fn(
    SOCKET,
    u32,
    *const core::ffi::c_void,
    u32,
    *mut core::ffi::c_void,
    u32,
    *mut u32,
    *mut OVERLAPPED,
    LPWSAOVERLAPPED_COMPLETION_ROUTINE,
) -> i32;
type FnConnectEx = unsafe extern "system" fn(
    SOCKET,
    *const SOCKADDR,
    i32,
    *const core::ffi::c_void,
    u32,
    *mut u32,
    *mut OVERLAPPED,
) -> BOOL;

static HOOK_CONNECT: OnceCell<GenericDetour<FnConnect>> = OnceCell::new();
static HOOK_WSA_CONNECT: OnceCell<GenericDetour<FnWSAConnect>> = OnceCell::new();
static HOOK_IOCTLSOCKET: OnceCell<GenericDetour<FnIoctlsocket>> = OnceCell::new();
static HOOK_CLOSESOCKET: OnceCell<GenericDetour<FnClosesocket>> = OnceCell::new();
static HOOK_WSA_IOCTL: OnceCell<GenericDetour<FnWSAIoctl>> = OnceCell::new();
static HOOK_CREATE_IO_COMPLETION_PORT: OnceCell<GenericDetour<FnCreateIoCompletionPort>> =
    OnceCell::new();
static HOOK_GET_ADDR_INFO_W: OnceCell<GenericDetour<FnGetAddrInfoW>> = OnceCell::new();
static HOOK_GETADDRINFO: OnceCell<GenericDetour<FnGetaddrinfo>> = OnceCell::new();
static HOOK_FREE_ADDR_INFO_W: OnceCell<GenericDetour<FnFreeAddrInfoW>> = OnceCell::new();
static HOOK_FREEADDRINFO: OnceCell<GenericDetour<FnFreeaddrinfo>> = OnceCell::new();
static HOOK_GET_ADDR_INFO_EX_W: OnceCell<GenericDetour<FnGetAddrInfoExW>> = OnceCell::new();
static HOOK_FREE_ADDR_INFO_EX_W: OnceCell<GenericDetour<FnFreeAddrInfoExW>> = OnceCell::new();
static HOOK_CREATE_PROCESS_W: OnceCell<GenericDetour<FnCreateProcessW>> = OnceCell::new();
static HOOK_CREATE_PROCESS_A: OnceCell<GenericDetour<FnCreateProcessA>> = OnceCell::new();
static HOOK_CREATE_PROCESS_AS_USER_W: OnceCell<GenericDetour<FnCreateProcessAsUserW>> =
    OnceCell::new();
static HOOK_RESUME_THREAD: OnceCell<GenericDetour<FnResumeThread>> = OnceCell::new();

fn read_env_var(name: &str) -> Option<String> {
    let mut wide_name: Vec<u16> = name.encode_utf16().collect();
    wide_name.push(0);
    let mut buf = vec![0u16; 2048];
    let len = unsafe { GetEnvironmentVariableW(wide_name.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
    if len == 0 || len as usize >= buf.len() {
        return None;
    }
    Some(OsString::from_wide(&buf[..len as usize]).to_string_lossy().into_owned())
}

fn set_env_var(name: &str, value: &str) {
    let mut wide_name: Vec<u16> = name.encode_utf16().collect();
    wide_name.push(0);
    let mut wide_val: Vec<u16> = value.encode_utf16().collect();
    wide_val.push(0);
    unsafe {
        SetEnvironmentVariableW(wide_name.as_ptr(), wide_val.as_ptr());
    }
}

fn read_runtime_config_var(name: &str) -> Option<String> {
    let path = std::env::temp_dir().join("appproxy_launcher_runtime.ini");
    let content = std::fs::read_to_string(path).ok()?;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            if k.trim().eq_ignore_ascii_case(name) {
                let val = v.trim();
                if !val.is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

fn read_config_var(name: &str) -> Option<String> {
    if let Some(val) = read_env_var(name) {
        return Some(val);
    }
    if let Some(val) = read_runtime_config_var(name) {
        set_env_var(name, &val);
        return Some(val);
    }
    None
}

fn get_our_dll_path_wide() -> Option<Vec<u16>> {
    let hmod = OUR_HMODULE.load(Ordering::Acquire) as HINSTANCE;
    if !hmod.is_null() {
        let mut buf = vec![0u16; 4096];
        let len = unsafe { GetModuleFileNameW(hmod, buf.as_mut_ptr(), buf.len() as u32) };
        if len > 0 && (len as usize) < buf.len() {
            buf.truncate(len as usize);
            buf.push(0);
            return Some(buf);
        }
    }
    if let Some(env_path) = read_env_var("MY_PROXY_DLL_PATH") {
        let mut wide: Vec<u16> = env_path.encode_utf16().collect();
        wide.push(0);
        return Some(wide);
    }
    None
}

unsafe fn pcwstr_to_string(ptr: PCWSTR) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let mut len = 0usize;
    while *ptr.add(len) != 0 {
        len += 1;
        if len > 4096 {
            break;
        }
    }
    let slice = std::slice::from_raw_parts(ptr, len);
    Some(String::from_utf16_lossy(slice))
}

unsafe fn pcstr_to_string(ptr: PCSTR) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    Some(CStr::from_ptr(ptr as *const i8).to_string_lossy().into_owned())
}

fn is_bypassed_ipv4(ip: Ipv4Addr, port: u16) -> bool {
    port == 0
        || ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
}

unsafe fn is_tcp_stream_socket(s: SOCKET) -> bool {
    let mut sock_type: i32 = 0;
    let mut opt_len: i32 = size_of::<i32>() as i32;
    let rc = getsockopt(
        s,
        SOL_SOCKET,
        SO_TYPE,
        &mut sock_type as *mut i32 as *mut u8,
        &mut opt_len,
    );
    rc == 0 && sock_type == SOCK_STREAM
}

unsafe fn wait_connect_complete(s: SOCKET) -> Result<(), i32> {
    let mut write_fds = FD_SET {
        fd_count: 1,
        fd_array: [0; 64],
    };
    write_fds.fd_array[0] = s;
    let mut except_fds = FD_SET {
        fd_count: 1,
        fd_array: [0; 64],
    };
    except_fds.fd_array[0] = s;
    let tv = TIMEVAL {
        tv_sec: 10,
        tv_usec: 0,
    };
    let ready = select(0, null_mut(), &mut write_fds, &mut except_fds, &tv);
    if ready <= 0 {
        return Err(WSAECONNREFUSED);
    }
    let mut so_err: i32 = 0;
    let mut opt_len: i32 = size_of::<i32>() as i32;
    if getsockopt(
        s,
        SOL_SOCKET,
        SO_ERROR,
        &mut so_err as *mut i32 as *mut u8,
        &mut opt_len,
    ) != 0
        || so_err != 0
    {
        return Err(if so_err != 0 { so_err } else { WSAECONNREFUSED });
    }
    Ok(())
}

enum ParsedTarget {
    Ipv4(Ipv4Addr, u16),
    Ipv4MappedV6(Ipv4Addr, u16),
}

unsafe fn extract_target_addr(name: *const SOCKADDR, namelen: i32) -> Option<ParsedTarget> {
    if name.is_null() || namelen < size_of::<SOCKADDR_IN>() as i32 {
        return None;
    }
    let family = (*name).sa_family;
    if family == AF_INET {
        let sa_in = &*(name as *const SOCKADDR_IN);
        let ip = Ipv4Addr::from(u32::from_be(sa_in.sin_addr.S_un.S_addr));
        let port = u16::from_be(sa_in.sin_port);
        if is_bypassed_ipv4(ip, port) {
            return None;
        }
        return Some(ParsedTarget::Ipv4(ip, port));
    }
    if family == AF_INET6 && namelen >= size_of::<SOCKADDR_IN6>() as i32 {
        let sa_in6 = &*(name as *const SOCKADDR_IN6);
        let bytes = sa_in6.sin6_addr.u.Byte;
        let is_v4_mapped = bytes[..10] == [0u8; 10] && bytes[10] == 0xFF && bytes[11] == 0xFF;
        if is_v4_mapped {
            let ip = Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]);
            let port = u16::from_be(sa_in6.sin6_port);
            if is_bypassed_ipv4(ip, port) {
                return None;
            }
            return Some(ParsedTarget::Ipv4MappedV6(ip, port));
        }
    }
    None
}

#[repr(C)]
union ProxySockAddr {
    v4: SOCKADDR_IN,
    v6: SOCKADDR_IN6,
}

unsafe fn build_proxy_sockaddr(is_v6_mapped: bool) -> (ProxySockAddr, i32) {
    let proxy = *PROXY_ADDR;
    let proxy_octets = proxy.ip().octets();
    if is_v6_mapped {
        let mut proxy_sa6: SOCKADDR_IN6 = zeroed();
        proxy_sa6.sin6_family = AF_INET6;
        proxy_sa6.sin6_port = proxy.port().to_be();
        let mut mapped = [0u8; 16];
        mapped[10] = 0xFF;
        mapped[11] = 0xFF;
        mapped[12..16].copy_from_slice(&proxy_octets);
        proxy_sa6.sin6_addr = IN6_ADDR {
            u: windows_sys::Win32::Networking::WinSock::IN6_ADDR_0 { Byte: mapped },
        };
        (
            ProxySockAddr { v6: proxy_sa6 },
            size_of::<SOCKADDR_IN6>() as i32,
        )
    } else {
        let proxy_sa = SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: proxy.port().to_be(),
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes(proxy_octets),
                },
            },
            sin_zero: [0; 8],
        };
        (ProxySockAddr { v4: proxy_sa }, size_of::<SOCKADDR_IN>() as i32)
    }
}

unsafe fn connect_and_handshake(s: SOCKET, target: ParsedTarget) -> Result<(), i32> {
    let (target_ip, target_port, is_v6_mapped) = match target {
        ParsedTarget::Ipv4(ip, port) => (ip, port, false),
        ParsedTarget::Ipv4MappedV6(ip, port) => (ip, port, true),
    };

    let was_nonblocking = NONBLOCKING_SOCKETS.contains(&(s as usize));
    if was_nonblocking {
        let mut blocking: u32 = 0;
        if let Some(hook) = HOOK_IOCTLSOCKET.get() {
            let _ = hook.call(s, FIONBIO, &mut blocking);
        }
    }

    let result = (|| -> Result<(), i32> {
        let connect_hook = HOOK_CONNECT.get().ok_or(WSAECONNREFUSED)?;
        let (proxy_sa, proxy_sa_len) = build_proxy_sockaddr(is_v6_mapped);
        let rc = connect_hook.call(s, &proxy_sa as *const ProxySockAddr as *const SOCKADDR, proxy_sa_len);

        if rc == SOCKET_ERROR {
            let err = WSAGetLastError();
            if err == WSAEWOULDBLOCK {
                wait_connect_complete(s)?;
            } else {
                return Err(err);
            }
        }

        let domain = fake_ip::lookup_domain(target_ip);
        let label = format_target_label(target_ip, target_port, domain.as_deref());
        match socks5::perform_socks5_handshake(s, target_ip, target_port, domain.as_deref()) {
            Ok(()) => {
                emit_log(
                    "info",
                    "socks5",
                    &format!("PID {} connect -> {label}", std::process::id()),
                );
                Ok(())
            }
            Err(err) => {
                emit_log(
                    "error",
                    "socks5",
                    &format!(
                        "PID {} connect -> {label} 握手失败 (WSA {err})",
                        std::process::id()
                    ),
                );
                Err(err)
            }
        }
    })();

    if was_nonblocking {
        let mut nonblocking: u32 = 1;
        if let Some(hook) = HOOK_IOCTLSOCKET.get() {
            let _ = hook.call(s, FIONBIO, &mut nonblocking);
        }
    }

    result
}

unsafe extern "system" fn detour_connect(
    s: SOCKET,
    name: *const SOCKADDR,
    namelen: i32,
) -> i32 {
    if is_tcp_stream_socket(s) {
        if let Some(target) = extract_target_addr(name, namelen) {
            return match connect_and_handshake(s, target) {
                Ok(()) => 0,
                Err(err) => {
                    WSASetLastError(if err != 0 { err } else { WSAECONNREFUSED });
                    SOCKET_ERROR
                }
            };
        }
    }
    HOOK_CONNECT.get().unwrap().call(s, name, namelen)
}

unsafe extern "system" fn detour_wsa_connect(
    s: SOCKET,
    name: *const SOCKADDR,
    namelen: i32,
    lp_caller_data: *const WSABUF,
    lp_callee_data: *mut WSABUF,
    lp_sqos: *const QOS,
    lp_gqos: *const QOS,
) -> i32 {
    if is_tcp_stream_socket(s) {
        if let Some(target) = extract_target_addr(name, namelen) {
            return match connect_and_handshake(s, target) {
                Ok(()) => 0,
                Err(err) => {
                    WSASetLastError(if err != 0 { err } else { WSAECONNREFUSED });
                    SOCKET_ERROR
                }
            };
        }
    }
    HOOK_WSA_CONNECT.get().unwrap().call(
        s,
        name,
        namelen,
        lp_caller_data,
        lp_callee_data,
        lp_sqos,
        lp_gqos,
    )
}

unsafe extern "system" fn detour_ioctlsocket(s: SOCKET, cmd: i32, argp: *mut u32) -> i32 {
    let rc = HOOK_IOCTLSOCKET.get().unwrap().call(s, cmd, argp);
    if rc == 0 && cmd == FIONBIO && !argp.is_null() {
        if *argp != 0 {
            NONBLOCKING_SOCKETS.insert(s as usize);
        } else {
            NONBLOCKING_SOCKETS.remove(&(s as usize));
        }
    }
    rc
}

unsafe extern "system" fn detour_closesocket(s: SOCKET) -> i32 {
    NONBLOCKING_SOCKETS.remove(&(s as usize));
    SOCKET_IOCP.remove(&(s as usize));
    HOOK_CLOSESOCKET.get().unwrap().call(s)
}

unsafe extern "system" fn detour_create_io_completion_port(
    file_handle: HANDLE,
    existing_completion_port: HANDLE,
    completion_key: usize,
    number_of_concurrent_threads: u32,
) -> HANDLE {
    let ret = HOOK_CREATE_IO_COMPLETION_PORT.get().unwrap().call(
        file_handle,
        existing_completion_port,
        completion_key,
        number_of_concurrent_threads,
    );
    if !ret.is_null() && !file_handle.is_null() && file_handle != INVALID_HANDLE_VALUE {
        SOCKET_IOCP.insert(file_handle as usize, (ret as usize, completion_key));
    }
    ret
}

fn guids_equal(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

unsafe fn install_connect_ex_detour(target_addr: usize) -> bool {
    let Ok(_guard) = CONNECT_EX_INIT_LOCK.lock() else {
        return HOOK_CONNECT_EX.get().is_some();
    };
    if HOOK_CONNECT_EX.get().is_some() {
        return true;
    }
    let detour_addr = detour_connect_ex as *const () as usize;
    if target_addr == 0 || target_addr == detour_addr {
        return false;
    }
    let target_fn: FnConnectEx = transmute(target_addr);
    match GenericDetour::new(target_fn, detour_connect_ex) {
        Ok(d) => {
            if d.enable().is_ok() {
                let _ = HOOK_CONNECT_EX.set(d);
                true
            } else {
                false
            }
        }
        Err(_) => false,
    }
}

unsafe fn call_orig_connect_ex(
    s: SOCKET,
    name: *const SOCKADDR,
    namelen: i32,
    lp_send_buffer: *const core::ffi::c_void,
    dw_send_data_length: u32,
    lpdw_bytes_sent: *mut u32,
    lp_overlapped: *mut OVERLAPPED,
) -> BOOL {
    if let Some(hook) = HOOK_CONNECT_EX.get() {
        return hook.call(
            s,
            name,
            namelen,
            lp_send_buffer,
            dw_send_data_length,
            lpdw_bytes_sent,
            lp_overlapped,
        );
    }
    let orig_addr = ORIG_CONNECT_EX.load(Ordering::Acquire);
    if orig_addr != 0 {
        let orig_fn: FnConnectEx = transmute(orig_addr);
        return orig_fn(
            s,
            name,
            namelen,
            lp_send_buffer,
            dw_send_data_length,
            lpdw_bytes_sent,
            lp_overlapped,
        );
    }
    WSASetLastError(WSAECONNREFUSED);
    FALSE
}

unsafe extern "system" fn deferred_hook_connect_ex(_: *mut core::ffi::c_void) -> u32 {
    if HOOK_CONNECT_EX.get().is_some() {
        return 0;
    }
    let mut wsa: WSADATA = zeroed();
    if WSAStartup(0x0202, &mut wsa) != 0 {
        return 0;
    }
    let s = socket(AF_INET as i32, SOCK_STREAM, IPPROTO_TCP);
    if s != INVALID_SOCKET {
        let mut connect_ex_ptr: usize = 0;
        let mut bytes_ret: u32 = 0;
        let guid = WSAID_CONNECTEX;
        let rc = if let Some(wsa_ioctl_hook) = HOOK_WSA_IOCTL.get() {
            wsa_ioctl_hook.call(
                s,
                SIO_GET_EXTENSION_FUNCTION_POINTER,
                &guid as *const GUID as *const core::ffi::c_void,
                size_of::<GUID>() as u32,
                &mut connect_ex_ptr as *mut usize as *mut core::ffi::c_void,
                size_of::<usize>() as u32,
                &mut bytes_ret,
                null_mut(),
                None,
            )
        } else {
            SOCKET_ERROR
        };
        if let Some(close_hook) = HOOK_CLOSESOCKET.get() {
            let _ = close_hook.call(s);
        } else {
            let _ = closesocket(s);
        }
        let _ = WSACleanup();
        if rc == 0 && connect_ex_ptr != 0 {
            let _ = install_connect_ex_detour(connect_ex_ptr);
        }
    } else {
        let _ = WSACleanup();
    }
    0
}

unsafe extern "system" fn detour_wsa_ioctl(
    s: SOCKET,
    dw_io_control_code: u32,
    lpv_in_buffer: *const core::ffi::c_void,
    cb_in_buffer: u32,
    lpv_out_buffer: *mut core::ffi::c_void,
    cb_out_buffer: u32,
    lpcb_bytes_returned: *mut u32,
    lp_overlapped: *mut OVERLAPPED,
    lp_completion_routine: LPWSAOVERLAPPED_COMPLETION_ROUTINE,
) -> i32 {
    let rc = HOOK_WSA_IOCTL.get().unwrap().call(
        s,
        dw_io_control_code,
        lpv_in_buffer,
        cb_in_buffer,
        lpv_out_buffer,
        cb_out_buffer,
        lpcb_bytes_returned,
        lp_overlapped,
        lp_completion_routine,
    );

    if rc == 0
        && dw_io_control_code == SIO_GET_EXTENSION_FUNCTION_POINTER
        && !lpv_in_buffer.is_null()
        && !lpv_out_buffer.is_null()
        && cb_in_buffer as usize >= size_of::<GUID>()
        && cb_out_buffer as usize >= size_of::<usize>()
    {
        let requested_guid = &*(lpv_in_buffer as *const GUID);
        if guids_equal(requested_guid, &WSAID_CONNECTEX) {
            let out_ptr = lpv_out_buffer as *mut usize;
            let orig_ptr = *out_ptr;
            let detour_addr = detour_connect_ex as *const () as usize;
            if orig_ptr != 0 && orig_ptr != detour_addr {
                if !install_connect_ex_detour(orig_ptr) {
                    ORIG_CONNECT_EX.store(orig_ptr, Ordering::Release);
                    *out_ptr = detour_addr;
                }
            }
        }
    }

    rc
}

unsafe extern "system" fn detour_connect_ex(
    s: SOCKET,
    name: *const SOCKADDR,
    namelen: i32,
    lp_send_buffer: *const core::ffi::c_void,
    dw_send_data_length: u32,
    lpdw_bytes_sent: *mut u32,
    lp_overlapped: *mut OVERLAPPED,
) -> BOOL {
    if lp_overlapped.is_null() || !is_tcp_stream_socket(s) {
        return call_orig_connect_ex(
            s,
            name,
            namelen,
            lp_send_buffer,
            dw_send_data_length,
            lpdw_bytes_sent,
            lp_overlapped,
        );
    }

    let Some(target) = extract_target_addr(name, namelen) else {
        return call_orig_connect_ex(
            s,
            name,
            namelen,
            lp_send_buffer,
            dw_send_data_length,
            lpdw_bytes_sent,
            lp_overlapped,
        );
    };

    let (target_ip, target_port, is_v6_mapped) = match target {
        ParsedTarget::Ipv4(ip, port) => (ip, port, false),
        ParsedTarget::Ipv4MappedV6(ip, port) => (ip, port, true),
    };

    let result: Result<u32, i32> = (|| {
        let evt = socks5::EventGuard::new()?;
        let mut temp_ov: OVERLAPPED = zeroed();
        temp_ov.hEvent = evt.ov_event();

        let (proxy_sa, proxy_sa_len) = build_proxy_sockaddr(is_v6_mapped);
        let ok = call_orig_connect_ex(
            s,
            &proxy_sa as *const ProxySockAddr as *const SOCKADDR,
            proxy_sa_len,
            null(),
            0,
            null_mut(),
            &mut temp_ov,
        );
        if ok == FALSE {
            let err = WSAGetLastError();
            if err != WSA_IO_PENDING {
                return Err(err);
            }
            if WaitForSingleObject(evt.raw(), 10_000) != WAIT_OBJECT_0 {
                return Err(WSAECONNREFUSED);
            }
            let mut transferred: u32 = 0;
            let mut flags: u32 = 0;
            if WSAGetOverlappedResult(s, &temp_ov, &mut transferred, FALSE, &mut flags) == FALSE {
                return Err(WSAGetLastError());
            }
        }

        let domain = fake_ip::lookup_domain(target_ip);
        let label = format_target_label(target_ip, target_port, domain.as_deref());
        match socks5::perform_socks5_handshake_overlapped(
            s,
            target_ip,
            target_port,
            domain.as_deref(),
        ) {
            Ok(()) => {
                emit_log(
                    "info",
                    "connectex",
                    &format!("PID {} ConnectEx -> {label}", std::process::id()),
                );
            }
            Err(err) => {
                emit_log(
                    "error",
                    "connectex",
                    &format!(
                        "PID {} ConnectEx -> {label} 握手失败 (WSA {err})",
                        std::process::id()
                    ),
                );
                return Err(err);
            }
        }

        let mut sent_len = 0u32;
        if !lp_send_buffer.is_null() && dw_send_data_length > 0 {
            let slice =
                std::slice::from_raw_parts(lp_send_buffer as *const u8, dw_send_data_length as usize);
            socks5::send_all_overlapped(s, slice)?;
            sent_len = dw_send_data_length;
        }
        Ok(sent_len)
    })();

    match result {
        Ok(bytes_sent) => {
            (*lp_overlapped).Internal = 0;
            (*lp_overlapped).InternalHigh = bytes_sent as usize;
            if let Some(iocp_entry) = SOCKET_IOCP.get(&(s as usize)) {
                let (iocp, key) = *iocp_entry;
                drop(iocp_entry);
                let _ = PostQueuedCompletionStatus(iocp as HANDLE, bytes_sent, key, lp_overlapped);
                WSASetLastError(WSA_IO_PENDING);
                FALSE
            } else {
                let caller_evt = ((*lp_overlapped).hEvent as usize & !1usize) as HANDLE;
                if !caller_evt.is_null() {
                    let _ = SetEvent(caller_evt);
                }
                if !lpdw_bytes_sent.is_null() {
                    *lpdw_bytes_sent = bytes_sent;
                }
                TRUE
            }
        }
        Err(err) => {
            emit_log(
                "error",
                "connectex",
                &format!(
                    "PID {} 连接本地代理失败 ({target_ip}:{target_port}, WSA {err})",
                    std::process::id()
                ),
            );
            WSASetLastError(if err != 0 { err } else { WSAECONNREFUSED });
            FALSE
        }
    }
}

unsafe fn build_fake_addrinfo_w(
    ip: Ipv4Addr,
    port: u16,
    hints: *const ADDRINFOW,
) -> *mut ADDRINFOW {
    let (socktype, protocol) = if !hints.is_null() {
        let h = &*hints;
        let st = if h.ai_socktype != 0 { h.ai_socktype } else { SOCK_STREAM };
        let pr = if h.ai_protocol != 0 {
            h.ai_protocol
        } else if st == SOCK_DGRAM {
            IPPROTO_UDP
        } else {
            IPPROTO_TCP
        };
        (st, pr)
    } else {
        (SOCK_STREAM, IPPROTO_TCP)
    };

    let mut boxed = Box::new(FakeAddrInfoW {
        info: zeroed(),
        addr: SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: port.to_be(),
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes(ip.octets()),
                },
            },
            sin_zero: [0; 8],
        },
    });
    boxed.info.ai_family = AF_INET as i32;
    boxed.info.ai_socktype = socktype;
    boxed.info.ai_protocol = protocol;
    boxed.info.ai_addrlen = size_of::<SOCKADDR_IN>();
    boxed.info.ai_addr = (&mut boxed.addr as *mut SOCKADDR_IN) as *mut SOCKADDR;

    let raw = Box::into_raw(boxed);
    let info_ptr = &mut (*raw).info as *mut ADDRINFOW;
    FAKE_ADDRINFO_W_PTRS.insert(info_ptr as usize);
    info_ptr
}

unsafe fn build_fake_addrinfo_a(
    ip: Ipv4Addr,
    port: u16,
    hints: *const ADDRINFOA,
) -> *mut ADDRINFOA {
    let (socktype, protocol) = if !hints.is_null() {
        let h = &*hints;
        let st = if h.ai_socktype != 0 { h.ai_socktype } else { SOCK_STREAM };
        let pr = if h.ai_protocol != 0 {
            h.ai_protocol
        } else if st == SOCK_DGRAM {
            IPPROTO_UDP
        } else {
            IPPROTO_TCP
        };
        (st, pr)
    } else {
        (SOCK_STREAM, IPPROTO_TCP)
    };

    let mut boxed = Box::new(FakeAddrInfoA {
        info: zeroed(),
        addr: SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: port.to_be(),
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes(ip.octets()),
                },
            },
            sin_zero: [0; 8],
        },
    });
    boxed.info.ai_family = AF_INET as i32;
    boxed.info.ai_socktype = socktype;
    boxed.info.ai_protocol = protocol;
    boxed.info.ai_addrlen = size_of::<SOCKADDR_IN>();
    boxed.info.ai_addr = (&mut boxed.addr as *mut SOCKADDR_IN) as *mut SOCKADDR;

    let raw = Box::into_raw(boxed);
    let info_ptr = &mut (*raw).info as *mut ADDRINFOA;
    FAKE_ADDRINFO_A_PTRS.insert(info_ptr as usize);
    info_ptr
}

unsafe extern "system" fn detour_get_addr_info_w(
    p_node_name: PCWSTR,
    p_service_name: PCWSTR,
    p_hints: *const ADDRINFOW,
    pp_result: *mut *mut ADDRINFOW,
) -> i32 {
    if !pp_result.is_null() {
        let numeric_only = !p_hints.is_null() && ((*p_hints).ai_flags & AI_NUMERICHOST) != 0;
        if !numeric_only {
            if let Some(host) = pcwstr_to_string(p_node_name) {
                if fake_ip::should_intercept_host(&host) {
                    let req_family = if !p_hints.is_null() {
                        (*p_hints).ai_family
                    } else {
                        AF_UNSPEC as i32
                    };
                    if req_family == AF_INET6 as i32 {
                        *pp_result = null_mut();
                        return WSAHOST_NOT_FOUND;
                    }
                    if req_family == AF_UNSPEC as i32 || req_family == AF_INET as i32 {
                        let service = pcwstr_to_string(p_service_name);
                        let port = fake_ip::parse_service_port(service.as_deref());
                        let ip = fake_ip::get_or_alloc_fake_ip(&host);
                        let info_ptr = build_fake_addrinfo_w(ip, port, p_hints);
                        if info_ptr.is_null() {
                            return WSA_NOT_ENOUGH_MEMORY;
                        }
                        *pp_result = info_ptr;
                        return 0;
                    }
                }
            }
        }
    }
    HOOK_GET_ADDR_INFO_W
        .get()
        .unwrap()
        .call(p_node_name, p_service_name, p_hints, pp_result)
}

unsafe extern "system" fn detour_getaddrinfo(
    p_node_name: PCSTR,
    p_service_name: PCSTR,
    p_hints: *const ADDRINFOA,
    pp_result: *mut *mut ADDRINFOA,
) -> i32 {
    if !pp_result.is_null() {
        let numeric_only = !p_hints.is_null() && ((*p_hints).ai_flags & AI_NUMERICHOST) != 0;
        if !numeric_only {
            if let Some(host) = pcstr_to_string(p_node_name) {
                if fake_ip::should_intercept_host(&host) {
                    let req_family = if !p_hints.is_null() {
                        (*p_hints).ai_family
                    } else {
                        AF_UNSPEC as i32
                    };
                    if req_family == AF_INET6 as i32 {
                        *pp_result = null_mut();
                        return WSAHOST_NOT_FOUND;
                    }
                    if req_family == AF_UNSPEC as i32 || req_family == AF_INET as i32 {
                        let service = pcstr_to_string(p_service_name);
                        let port = fake_ip::parse_service_port(service.as_deref());
                        let ip = fake_ip::get_or_alloc_fake_ip(&host);
                        let info_ptr = build_fake_addrinfo_a(ip, port, p_hints);
                        if info_ptr.is_null() {
                            return WSA_NOT_ENOUGH_MEMORY;
                        }
                        *pp_result = info_ptr;
                        return 0;
                    }
                }
            }
        }
    }
    HOOK_GETADDRINFO
        .get()
        .unwrap()
        .call(p_node_name, p_service_name, p_hints, pp_result)
}

unsafe extern "system" fn detour_free_addr_info_w(p_addr_info: *const ADDRINFOW) {
    if !p_addr_info.is_null() && FAKE_ADDRINFO_W_PTRS.remove(&(p_addr_info as usize)).is_some() {
        let _ = Box::from_raw(p_addr_info as *mut FakeAddrInfoW);
        return;
    }
    HOOK_FREE_ADDR_INFO_W.get().unwrap().call(p_addr_info);
}

unsafe extern "system" fn detour_freeaddrinfo(p_addr_info: *const ADDRINFOA) {
    if !p_addr_info.is_null() && FAKE_ADDRINFO_A_PTRS.remove(&(p_addr_info as usize)).is_some() {
        let _ = Box::from_raw(p_addr_info as *mut FakeAddrInfoA);
        return;
    }
    HOOK_FREEADDRINFO.get().unwrap().call(p_addr_info);
}

unsafe fn build_fake_addrinfo_ex_w(
    ip: Ipv4Addr,
    port: u16,
    hints: *const ADDRINFOEXW,
) -> *mut ADDRINFOEXW {
    let (socktype, protocol) = if !hints.is_null() {
        let h = &*hints;
        let st = if h.ai_socktype != 0 { h.ai_socktype } else { SOCK_STREAM };
        let pr = if h.ai_protocol != 0 {
            h.ai_protocol
        } else if st == SOCK_DGRAM {
            IPPROTO_UDP
        } else {
            IPPROTO_TCP
        };
        (st, pr)
    } else {
        (SOCK_STREAM, IPPROTO_TCP)
    };

    let mut boxed = Box::new(FakeAddrInfoExW {
        info: zeroed(),
        addr: SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: port.to_be(),
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes(ip.octets()),
                },
            },
            sin_zero: [0; 8],
        },
    });
    boxed.info.ai_family = AF_INET as i32;
    boxed.info.ai_socktype = socktype;
    boxed.info.ai_protocol = protocol;
    boxed.info.ai_addrlen = size_of::<SOCKADDR_IN>();
    boxed.info.ai_addr = (&mut boxed.addr as *mut SOCKADDR_IN) as *mut SOCKADDR;

    let raw = Box::into_raw(boxed);
    let info_ptr = &mut (*raw).info as *mut ADDRINFOEXW;
    FAKE_ADDRINFO_EX_W_PTRS.insert(info_ptr as usize);
    info_ptr
}

unsafe extern "system" fn detour_get_addr_info_ex_w(
    p_name: PCWSTR,
    p_service_name: PCWSTR,
    dw_name_space: u32,
    lp_nsp_id: *const GUID,
    hints: *const ADDRINFOEXW,
    pp_result: *mut *mut ADDRINFOEXW,
    timeout: *const TIMEVAL,
    lp_overlapped: *const OVERLAPPED,
    lp_completion_routine: LPLOOKUPSERVICE_COMPLETION_ROUTINE,
    lp_handle: *mut HANDLE,
) -> i32 {
    if !pp_result.is_null() {
        let numeric_only = !hints.is_null() && ((*hints).ai_flags & AI_NUMERICHOST) != 0;
        if !numeric_only {
            if let Some(host) = pcwstr_to_string(p_name) {
                if fake_ip::should_intercept_host(&host) {
                    let req_family = if !hints.is_null() {
                        (*hints).ai_family
                    } else {
                        AF_UNSPEC as i32
                    };
                    if req_family == AF_INET6 as i32 {
                        *pp_result = null_mut();
                        return WSAHOST_NOT_FOUND;
                    }
                    if req_family == AF_UNSPEC as i32 || req_family == AF_INET as i32 {
                        let service = pcwstr_to_string(p_service_name);
                        let port = fake_ip::parse_service_port(service.as_deref());
                        let ip = fake_ip::get_or_alloc_fake_ip(&host);
                        let info_ptr = build_fake_addrinfo_ex_w(ip, port, hints);
                        if info_ptr.is_null() {
                            return WSA_NOT_ENOUGH_MEMORY;
                        }
                        *pp_result = info_ptr;
                        if !lp_handle.is_null() {
                            *lp_handle = null_mut();
                        }
                        return 0;
                    }
                }
            }
        }
    }
    HOOK_GET_ADDR_INFO_EX_W.get().unwrap().call(
        p_name,
        p_service_name,
        dw_name_space,
        lp_nsp_id,
        hints,
        pp_result,
        timeout,
        lp_overlapped,
        lp_completion_routine,
        lp_handle,
    )
}

unsafe extern "system" fn detour_free_addr_info_ex_w(p_addr_info_ex: *const ADDRINFOEXW) {
    if !p_addr_info_ex.is_null()
        && FAKE_ADDRINFO_EX_W_PTRS
            .remove(&(p_addr_info_ex as usize))
            .is_some()
    {
        let _ = Box::from_raw(p_addr_info_ex as *mut FakeAddrInfoExW);
        return;
    }
    HOOK_FREE_ADDR_INFO_EX_W.get().unwrap().call(p_addr_info_ex);
}

unsafe fn inject_same_arch_child(process_handle: HANDLE) {
    let mut self_wow64: BOOL = FALSE;
    let mut child_wow64: BOOL = FALSE;
    if IsWow64Process(GetCurrentProcess(), &mut self_wow64) == FALSE
        || IsWow64Process(process_handle, &mut child_wow64) == FALSE
    {
        return;
    }
    if self_wow64 != child_wow64 {
        // Cross-arch child processes are outside inline same-bitness injection.
        emit_log(
            "warn",
            "process",
            &format!(
                "PID {} 创建跨架构子进程，跳过内联注入",
                std::process::id()
            ),
        );
        return;
    }

    let Some(dll_wide) = get_our_dll_path_wide() else {
        return;
    };
    let byte_len = dll_wide.len() * size_of::<u16>();

    let remote_mem = VirtualAllocEx(
        process_handle,
        null(),
        byte_len,
        MEM_COMMIT | MEM_RESERVE,
        PAGE_READWRITE,
    );
    if remote_mem.is_null() {
        return;
    }

    let mut written: usize = 0;
    let ok = WriteProcessMemory(
        process_handle,
        remote_mem,
        dll_wide.as_ptr() as *const core::ffi::c_void,
        byte_len,
        &mut written,
    );
    if ok != FALSE {
        let mut k32_name: Vec<u16> = "kernel32.dll".encode_utf16().collect();
        k32_name.push(0);
        let k32 = GetModuleHandleW(k32_name.as_ptr());
        if !k32.is_null() {
            if let Some(load_lib) = GetProcAddress(k32, b"LoadLibraryW\0".as_ptr()) {
                type ThreadRoutine = unsafe extern "system" fn(*mut core::ffi::c_void) -> u32;
                let routine: ThreadRoutine = transmute(load_lib);
                let thread = CreateRemoteThread(
                    process_handle,
                    null(),
                    0,
                    Some(routine),
                    remote_mem,
                    0,
                    null_mut(),
                );
                if !thread.is_null() {
                    WaitForSingleObject(thread, 2000);
                    CloseHandle(thread);
                }
            }
        }
    }

    VirtualFreeEx(process_handle, remote_mem, 0, MEM_RELEASE);
}

fn extract_exe_basename_lower(app_name: Option<&str>, cmdline: &str) -> Option<String> {
    let raw = if let Some(app) = app_name.map(str::trim).filter(|s| !s.is_empty()) {
        app
    } else {
        let trimmed = cmdline.trim_start();
        if trimmed.is_empty() {
            return None;
        }
        if let Some(rest) = trimmed.strip_prefix('"') {
            match rest.find('"') {
                Some(end) => &rest[..end],
                None => rest,
            }
        } else {
            let lower = trimmed.to_ascii_lowercase();
            let bytes = lower.as_bytes();
            let mut search_start = 0usize;
            let mut exe_end = None;
            while let Some(rel) = lower[search_start..].find(".exe") {
                let end = search_start + rel + 4;
                if end == bytes.len() || bytes[end].is_ascii_whitespace() {
                    exe_end = Some(end);
                    break;
                }
                search_start = search_start + rel + 1;
            }
            match exe_end {
                Some(end) => &trimmed[..end],
                None => trimmed.split_whitespace().next().unwrap_or(""),
            }
        }
    };
    let clean = raw.trim_matches('"').trim();
    if clean.is_empty() {
        return None;
    }
    let base = clean.rsplit(['\\', '/']).next().unwrap_or(clean);
    if base.is_empty() {
        None
    } else {
        Some(base.to_ascii_lowercase())
    }
}

static CURRENT_EXE_NAME_LOWER: Lazy<Option<String>> = Lazy::new(|| {
    let mut buf = vec![0u16; 4096];
    let len = unsafe { GetModuleFileNameW(null_mut(), buf.as_mut_ptr(), buf.len() as u32) };
    if len == 0 || (len as usize) >= buf.len() {
        return None;
    }
    let full = String::from_utf16_lossy(&buf[..len as usize]);
    let base = full.rsplit(['\\', '/']).next().unwrap_or(&full).trim();
    if base.is_empty() {
        None
    } else {
        Some(base.to_ascii_lowercase())
    }
});

fn is_detached_external_exe(exe_name_lower: &str) -> bool {
    matches!(
        exe_name_lower,
        "msedge.exe"
            | "edge.exe"
            | "chrome.exe"
            | "chromium.exe"
            | "firefox.exe"
            | "brave.exe"
            | "opera.exe"
            | "vivaldi.exe"
            | "arc.exe"
            | "iexplore.exe"
            | "qqbrowser.exe"
            | "360chrome.exe"
            | "360chromex.exe"
            | "360se.exe"
            | "sogouexplorer.exe"
            | "2345explorer.exe"
            | "ucbrowser.exe"
            | "liebao.exe"
            | "maxthon.exe"
            | "yandex.exe"
            | "whale.exe"
            | "waterfox.exe"
            | "librewolf.exe"
            | "floorp.exe"
            | "zen.exe"
            | "thorium.exe"
            | "centbrowser.exe"
            | "explorer.exe"
    )
}

fn should_skip_child_exe_name(exe_name_lower: &str) -> bool {
    matches!(
        exe_name_lower,
        "conhost.exe"
            | "openconsole.exe"
            | "werfault.exe"
            | "wermgr.exe"
            | "dllhost.exe"
            | "svchost.exe"
            | "consent.exe"
    )
}

/// Skips non-network Chromium/Electron sandboxed helper processes (GPU, renderer,
/// crashpad, audio, storage), Windows OS plumbing executables (e.g. conhost,
/// openconsole), and standalone external browsers / File Explorer when launched
/// from a different parent app, while still injecting same-app browser helpers
/// (e.g. `NetworkService` when the user explicitly proxies that browser),
/// embedded WebView2, `wavesrv`, terminal shells (`pwsh`, `bash`), and normal
/// child processes.
fn should_skip_child_process_for_parent(
    parent_exe_lower: Option<&str>,
    app_name: Option<&str>,
    cmdline: &str,
) -> bool {
    if let Some(exe_name) = extract_exe_basename_lower(app_name, cmdline) {
        if should_skip_child_exe_name(&exe_name) {
            return true;
        }
        if is_detached_external_exe(&exe_name) && parent_exe_lower != Some(exe_name.as_str()) {
            return true;
        }
    }
    let lower = cmdline.to_ascii_lowercase();
    const SKIP_FLAGS: [&str; 13] = [
        "--type=gpu-process",
        "--type=renderer",
        "--type=crashpad-handler",
        "--type=ppapi",
        "--type=zygote",
        "--type=broker",
        "--type=audio",
        "--utility-sub-type=audio.",
        "--utility-sub-type=storage.",
        "--utility-sub-type=video_capture.",
        "--utility-sub-type=data_decoder.",
        "--utility-sub-type=unzip.",
        "--utility-sub-type=patch.",
    ];
    SKIP_FLAGS.iter().any(|flag| lower.contains(flag))
}

fn should_skip_child_process(app_name: Option<&str>, cmdline: &str) -> bool {
    should_skip_child_process_for_parent(CURRENT_EXE_NAME_LOWER.as_deref(), app_name, cmdline)
}

unsafe fn handle_child_process(
    ok: BOOL,
    was_suspended: bool,
    lp_process_information: *mut PROCESS_INFORMATION,
) -> BOOL {
    if ok != FALSE && !lp_process_information.is_null() {
        let saved_err = GetLastError();
        let pi = &*lp_process_information;
        if was_suspended {
            // Caller created the child suspended (e.g. Chromium sandbox broker).
            // Defer injection until `ResumeThread` so the parent finishes sandbox setup first.
            if !pi.hProcess.is_null() && !pi.hThread.is_null() {
                let mut dup_proc: HANDLE = null_mut();
                if DuplicateHandle(
                    GetCurrentProcess(),
                    pi.hProcess,
                    GetCurrentProcess(),
                    &mut dup_proc,
                    0,
                    FALSE,
                    DUPLICATE_SAME_ACCESS,
                ) != FALSE
                {
                    PENDING_INJECT_THREADS.insert(pi.hThread as usize, dup_proc as usize);
                }
            }
        } else {
            if !pi.hProcess.is_null() {
                inject_same_arch_child(pi.hProcess);
            }
            if !pi.hThread.is_null() {
                if let Some(resume_hook) = HOOK_RESUME_THREAD.get() {
                    resume_hook.call(pi.hThread);
                } else {
                    ResumeThread(pi.hThread);
                }
            }
        }
        SetLastError(saved_err);
    }
    ok
}

unsafe extern "system" fn detour_resume_thread(h_thread: HANDLE) -> u32 {
    if !h_thread.is_null() {
        if let Some((_, dup_proc_addr)) = PENDING_INJECT_THREADS.remove(&(h_thread as usize)) {
            let saved_err = GetLastError();
            let dup_proc = dup_proc_addr as HANDLE;
            if !dup_proc.is_null() {
                inject_same_arch_child(dup_proc);
                CloseHandle(dup_proc);
            }
            SetLastError(saved_err);
        }
    }
    HOOK_RESUME_THREAD.get().unwrap().call(h_thread)
}

unsafe extern "system" fn detour_create_process_w(
    lp_application_name: PCWSTR,
    lp_command_line: PWSTR,
    lp_process_attributes: *const SECURITY_ATTRIBUTES,
    lp_thread_attributes: *const SECURITY_ATTRIBUTES,
    b_inherit_handles: BOOL,
    dw_creation_flags: PROCESS_CREATION_FLAGS,
    lp_environment: *const core::ffi::c_void,
    lp_current_directory: PCWSTR,
    lp_startup_info: *const STARTUPINFOW,
    lp_process_information: *mut PROCESS_INFORMATION,
) -> BOOL {
    let app_name = pcwstr_to_string(lp_application_name);
    let cmdline = pcwstr_to_string(lp_command_line as PCWSTR).unwrap_or_default();
    if should_skip_child_process(app_name.as_deref(), &cmdline) {
        return HOOK_CREATE_PROCESS_W.get().unwrap().call(
            lp_application_name,
            lp_command_line,
            lp_process_attributes,
            lp_thread_attributes,
            b_inherit_handles,
            dw_creation_flags,
            lp_environment,
            lp_current_directory,
            lp_startup_info,
            lp_process_information,
        );
    }

    let was_suspended = (dw_creation_flags & CREATE_SUSPENDED) != 0;
    let flags = if was_suspended {
        dw_creation_flags
    } else {
        dw_creation_flags | CREATE_SUSPENDED
    };
    let ok = HOOK_CREATE_PROCESS_W.get().unwrap().call(
        lp_application_name,
        lp_command_line,
        lp_process_attributes,
        lp_thread_attributes,
        b_inherit_handles,
        flags,
        lp_environment,
        lp_current_directory,
        lp_startup_info,
        lp_process_information,
    );
    handle_child_process(ok, was_suspended, lp_process_information)
}

unsafe extern "system" fn detour_create_process_a(
    lp_application_name: PCSTR,
    lp_command_line: PSTR,
    lp_process_attributes: *const SECURITY_ATTRIBUTES,
    lp_thread_attributes: *const SECURITY_ATTRIBUTES,
    b_inherit_handles: BOOL,
    dw_creation_flags: PROCESS_CREATION_FLAGS,
    lp_environment: *const core::ffi::c_void,
    lp_current_directory: PCSTR,
    lp_startup_info: *const STARTUPINFOA,
    lp_process_information: *mut PROCESS_INFORMATION,
) -> BOOL {
    let app_name = pcstr_to_string(lp_application_name);
    let cmdline = pcstr_to_string(lp_command_line as PCSTR).unwrap_or_default();
    if should_skip_child_process(app_name.as_deref(), &cmdline) {
        return HOOK_CREATE_PROCESS_A.get().unwrap().call(
            lp_application_name,
            lp_command_line,
            lp_process_attributes,
            lp_thread_attributes,
            b_inherit_handles,
            dw_creation_flags,
            lp_environment,
            lp_current_directory,
            lp_startup_info,
            lp_process_information,
        );
    }

    let was_suspended = (dw_creation_flags & CREATE_SUSPENDED) != 0;
    let flags = if was_suspended {
        dw_creation_flags
    } else {
        dw_creation_flags | CREATE_SUSPENDED
    };
    let ok = HOOK_CREATE_PROCESS_A.get().unwrap().call(
        lp_application_name,
        lp_command_line,
        lp_process_attributes,
        lp_thread_attributes,
        b_inherit_handles,
        flags,
        lp_environment,
        lp_current_directory,
        lp_startup_info,
        lp_process_information,
    );
    handle_child_process(ok, was_suspended, lp_process_information)
}

unsafe extern "system" fn detour_create_process_as_user_w(
    h_token: HANDLE,
    lp_application_name: PCWSTR,
    lp_command_line: PWSTR,
    lp_process_attributes: *const SECURITY_ATTRIBUTES,
    lp_thread_attributes: *const SECURITY_ATTRIBUTES,
    b_inherit_handles: BOOL,
    dw_creation_flags: PROCESS_CREATION_FLAGS,
    lp_environment: *const core::ffi::c_void,
    lp_current_directory: PCWSTR,
    lp_startup_info: *const STARTUPINFOW,
    lp_process_information: *mut PROCESS_INFORMATION,
) -> BOOL {
    let app_name = pcwstr_to_string(lp_application_name);
    let cmdline = pcwstr_to_string(lp_command_line as PCWSTR).unwrap_or_default();
    if should_skip_child_process(app_name.as_deref(), &cmdline) {
        return HOOK_CREATE_PROCESS_AS_USER_W.get().unwrap().call(
            h_token,
            lp_application_name,
            lp_command_line,
            lp_process_attributes,
            lp_thread_attributes,
            b_inherit_handles,
            dw_creation_flags,
            lp_environment,
            lp_current_directory,
            lp_startup_info,
            lp_process_information,
        );
    }

    let was_suspended = (dw_creation_flags & CREATE_SUSPENDED) != 0;
    let flags = if was_suspended {
        dw_creation_flags
    } else {
        dw_creation_flags | CREATE_SUSPENDED
    };
    let ok = HOOK_CREATE_PROCESS_AS_USER_W.get().unwrap().call(
        h_token,
        lp_application_name,
        lp_command_line,
        lp_process_attributes,
        lp_thread_attributes,
        b_inherit_handles,
        flags,
        lp_environment,
        lp_current_directory,
        lp_startup_info,
        lp_process_information,
    );
    handle_child_process(ok, was_suspended, lp_process_information)
}

unsafe fn install_one<T: Function + HookableWith<T>>(
    cell: &OnceCell<GenericDetour<T>>,
    target: T,
    detour: T,
) -> Result<(), retour::Error> {
    let d = GenericDetour::new(target, detour)?;
    d.enable()?;
    let _ = cell.set(d);
    Ok(())
}

unsafe fn install_hooks() -> Result<(), retour::Error> {
    install_one(&HOOK_IOCTLSOCKET, ioctlsocket, detour_ioctlsocket)?;
    install_one(&HOOK_CLOSESOCKET, closesocket, detour_closesocket)?;
    install_one(&HOOK_CONNECT, connect, detour_connect)?;
    install_one(&HOOK_WSA_CONNECT, WSAConnect, detour_wsa_connect)?;
    install_one(&HOOK_WSA_IOCTL, WSAIoctl, detour_wsa_ioctl)?;
    install_one(
        &HOOK_CREATE_IO_COMPLETION_PORT,
        CreateIoCompletionPort,
        detour_create_io_completion_port,
    )?;
    install_one(&HOOK_GET_ADDR_INFO_W, GetAddrInfoW, detour_get_addr_info_w)?;
    install_one(&HOOK_GETADDRINFO, getaddrinfo, detour_getaddrinfo)?;
    install_one(&HOOK_FREE_ADDR_INFO_W, FreeAddrInfoW, detour_free_addr_info_w)?;
    install_one(&HOOK_FREEADDRINFO, freeaddrinfo, detour_freeaddrinfo)?;
    install_one(
        &HOOK_GET_ADDR_INFO_EX_W,
        GetAddrInfoExW,
        detour_get_addr_info_ex_w,
    )?;
    install_one(
        &HOOK_FREE_ADDR_INFO_EX_W,
        FreeAddrInfoExW,
        detour_free_addr_info_ex_w,
    )?;
    install_one(&HOOK_RESUME_THREAD, ResumeThread, detour_resume_thread)?;
    install_one(&HOOK_CREATE_PROCESS_W, CreateProcessW, detour_create_process_w)?;
    install_one(&HOOK_CREATE_PROCESS_A, CreateProcessA, detour_create_process_a)?;
    install_one(
        &HOOK_CREATE_PROCESS_AS_USER_W,
        CreateProcessAsUserW,
        detour_create_process_as_user_w,
    )?;
    Ok(())
}

unsafe fn disable_one<T: Function>(cell: &OnceCell<GenericDetour<T>>) {
    if let Some(d) = cell.get() {
        let _ = d.disable();
    }
}

unsafe fn remove_hooks() {
    disable_one(&HOOK_CONNECT_EX);
    disable_one(&HOOK_CREATE_PROCESS_AS_USER_W);
    disable_one(&HOOK_CREATE_PROCESS_A);
    disable_one(&HOOK_CREATE_PROCESS_W);
    disable_one(&HOOK_RESUME_THREAD);
    disable_one(&HOOK_FREE_ADDR_INFO_EX_W);
    disable_one(&HOOK_GET_ADDR_INFO_EX_W);
    disable_one(&HOOK_FREEADDRINFO);
    disable_one(&HOOK_FREE_ADDR_INFO_W);
    disable_one(&HOOK_GETADDRINFO);
    disable_one(&HOOK_GET_ADDR_INFO_W);
    disable_one(&HOOK_CREATE_IO_COMPLETION_PORT);
    disable_one(&HOOK_WSA_IOCTL);
    disable_one(&HOOK_WSA_CONNECT);
    disable_one(&HOOK_CONNECT);
    disable_one(&HOOK_CLOSESOCKET);
    disable_one(&HOOK_IOCTLSOCKET);
}

#[no_mangle]
#[allow(non_snake_case)]
pub unsafe extern "system" fn DllMain(
    hinst_dll: HINSTANCE,
    fdw_reason: u32,
    _lpv_reserved: *const core::ffi::c_void,
) -> BOOL {
    match fdw_reason {
        DLL_PROCESS_ATTACH => {
            OUR_HMODULE.store(hinst_dll as usize, Ordering::Release);
            DisableThreadLibraryCalls(hinst_dll);
            let _ = &*PROXY_ADDR;
            let _ = read_config_var("MY_PROXY_LOG_ADDR");
            if install_hooks().is_err() {
                remove_hooks();
                return FALSE;
            }
            let mswsock_name: Vec<u16> = "mswsock.dll\0".encode_utf16().collect();
            if !GetModuleHandleW(mswsock_name.as_ptr()).is_null() {
                let h = CreateThread(
                    null(),
                    0,
                    Some(deferred_hook_connect_ex),
                    null(),
                    0,
                    null_mut(),
                );
                if !h.is_null() {
                    CloseHandle(h);
                }
            }
            TRUE
        }
        DLL_PROCESS_DETACH => {
            remove_hooks();
            TRUE
        }
        _ => TRUE,
    }
}

#[cfg(test)]
mod tests {
    use super::{should_skip_child_process, should_skip_child_process_for_parent};

    #[test]
    fn skips_chromium_sandbox_ui_helpers_but_keeps_network_service() {
        assert!(should_skip_child_process(
            None,
            r#""C:\App\Antigravity.exe" --type=gpu-process --gpu-preferences=..."#
        ));
        assert!(should_skip_child_process(
            None,
            r#""C:\App\Antigravity.exe" --type=renderer --user-data-dir=..."#
        ));
        assert!(should_skip_child_process(
            None,
            r#""C:\App\Antigravity.exe" --type=crashpad-handler /prefetch:7"#
        ));
        assert!(should_skip_child_process(
            None,
            r#""C:\App\Antigravity.exe" --type=broker --user-data-dir=..."#
        ));
        assert!(should_skip_child_process(
            None,
            r#""C:\App\Antigravity.exe" --type=utility --utility-sub-type=audio.mojom.AudioService"#
        ));
        assert!(!should_skip_child_process(
            None,
            r#""C:\App\Antigravity.exe" --type=utility --utility-sub-type=network.mojom.NetworkService"#
        ));
        assert!(!should_skip_child_process(
            None,
            r#""C:\Windows\System32\curl.exe" https://example.com"#
        ));
    }

    #[test]
    fn skips_os_plumbing_executables_and_keeps_wave_and_terminals() {
        assert!(should_skip_child_process(
            Some(r"C:\Windows\System32\conhost.exe"),
            r"\\?\C:\Windows\system32\conhost.exe 0x4"
        ));
        assert!(should_skip_child_process(
            None,
            r#""C:\Windows\System32\conhost.exe" --headless"#
        ));
        assert!(should_skip_child_process(
            None,
            r"C:/Program Files/WindowsApps/OpenConsole.exe --headless"
        ));
        assert!(!should_skip_child_process(
            Some(r"C:\Users\Administrator\AppData\Local\Programs\waveterm\resources\app.asar.unpacked\dist\bin\wavesrv.x64.exe"),
            r#""C:\Users\Administrator\AppData\Local\Programs\waveterm\resources\app.asar.unpacked\dist\bin\wavesrv.x64.exe" --port 8090"#
        ));
        assert!(!should_skip_child_process(
            None,
            r#""C:\Program Files\PowerShell\7\pwsh.exe" -NoLogo"#
        ));
        assert!(!should_skip_child_process(
            None,
            r#""C:\Program Files\Git\bin\bash.exe" --login -i"#
        ));
        assert!(!should_skip_child_process(
            None,
            r"C:\Program Files\PowerShell\7\pwsh.exe -Command conhost.exe"
        ));
    }

    #[test]
    fn skips_detached_external_browsers_and_explorer_from_other_parents() {
        assert!(should_skip_child_process_for_parent(
            Some("antigravity.exe"),
            Some(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
            r#""C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe" --single-argument http://172.16.5.54/"#
        ));
        assert!(should_skip_child_process_for_parent(
            Some("antigravity.exe"),
            None,
            r#""C:\Program Files\Google\Chrome\Application\chrome.exe" https://example.com"#
        ));
        assert!(should_skip_child_process_for_parent(
            Some("pwsh.exe"),
            None,
            r#""C:\Program Files\Mozilla Firefox\firefox.exe" https://example.com"#
        ));
        assert!(should_skip_child_process_for_parent(
            Some("antigravity.exe"),
            Some(r"C:\Windows\explorer.exe"),
            r#"C:\Windows\explorer.exe /select,"C:\temp\a.txt""#
        ));
        // When Edge itself is explicitly proxied, keep NetworkService and skip renderer helpers
        assert!(!should_skip_child_process_for_parent(
            Some("msedge.exe"),
            Some(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
            r#""C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe" --type=utility --utility-sub-type=network.mojom.NetworkService"#
        ));
        assert!(should_skip_child_process_for_parent(
            Some("msedge.exe"),
            Some(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
            r#""C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe" --type=renderer"#
        ));
        // Embedded WebView2 belongs to the host app and should still be injected
        assert!(!should_skip_child_process_for_parent(
            Some("antigravity.exe"),
            Some(r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\msedgewebview2.exe"),
            r#""C:\Program Files (x86)\Microsoft\EdgeWebView\Application\msedgewebview2.exe" --type=utility --utility-sub-type=network.mojom.NetworkService"#
        ));
    }
}
