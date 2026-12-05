use std::mem::zeroed;
use std::net::Ipv4Addr;
use std::ptr::null;
use windows_sys::Win32::Foundation::{CloseHandle, FALSE, HANDLE, TRUE, WAIT_OBJECT_0};
use windows_sys::Win32::Networking::WinSock::{
    recv, select, send, WSAGetLastError, WSAGetOverlappedResult, WSARecv, WSASend, FD_SET, SOCKET,
    SOCKET_ERROR, TIMEVAL, WSABUF, WSAECONNREFUSED, WSAEWOULDBLOCK, WSA_IO_PENDING,
};
use windows_sys::Win32::System::IO::OVERLAPPED;
use windows_sys::Win32::System::Threading::{CreateEventW, ResetEvent, WaitForSingleObject};

const SOCKS5_VERSION: u8 = 0x05;
const SOCKS5_AUTH_NONE: u8 = 0x00;
const SOCKS5_CMD_CONNECT: u8 = 0x01;
const SOCKS5_ATYP_IPV4: u8 = 0x01;
const SOCKS5_ATYP_DOMAIN: u8 = 0x03;
const SOCKS5_ATYP_IPV6: u8 = 0x04;
const SOCKS5_REP_SUCCEEDED: u8 = 0x00;

const IO_WAIT_TIMEOUT_SECS: i32 = 10;
const IO_WAIT_TIMEOUT_MS: u32 = 10_000;

/// RAII wrapper for a manual-reset Win32 Event used with internal `OVERLAPPED` I/O.
/// Exposes `ov_event()` with bit 0 set (`| 1`) so completions do not get posted
/// to any IOCP handle associated with the socket.
pub struct EventGuard(HANDLE);

impl EventGuard {
    pub unsafe fn new() -> Result<Self, i32> {
        let h = CreateEventW(null(), TRUE, FALSE, null());
        if h.is_null() {
            Err(WSAECONNREFUSED)
        } else {
            Ok(Self(h))
        }
    }

    pub fn raw(&self) -> HANDLE {
        self.0
    }

    pub fn ov_event(&self) -> HANDLE {
        ((self.0 as usize) | 1) as HANDLE
    }

    pub unsafe fn reset(&self) {
        let _ = ResetEvent(self.0);
    }
}

impl Drop for EventGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

pub fn build_greeting() -> [u8; 3] {
    [SOCKS5_VERSION, 0x01, SOCKS5_AUTH_NONE]
}

pub fn build_connect_request_ipv4(ip: Ipv4Addr, port: u16) -> Vec<u8> {
    let octets = ip.octets();
    let port_be = port.to_be_bytes();
    vec![
        SOCKS5_VERSION,
        SOCKS5_CMD_CONNECT,
        0x00,
        SOCKS5_ATYP_IPV4,
        octets[0],
        octets[1],
        octets[2],
        octets[3],
        port_be[0],
        port_be[1],
    ]
}

pub fn build_connect_request_domain(domain: &str, port: u16) -> Result<Vec<u8>, ()> {
    let bytes = domain.as_bytes();
    if bytes.is_empty() || bytes.len() > 255 {
        return Err(());
    }
    let port_be = port.to_be_bytes();
    let mut pkt = Vec::with_capacity(7 + bytes.len());
    pkt.push(SOCKS5_VERSION);
    pkt.push(SOCKS5_CMD_CONNECT);
    pkt.push(0x00);
    pkt.push(SOCKS5_ATYP_DOMAIN);
    pkt.push(bytes.len() as u8);
    pkt.extend_from_slice(bytes);
    pkt.push(port_be[0]);
    pkt.push(port_be[1]);
    Ok(pkt)
}

unsafe fn wait_socket_ready(sock: SOCKET, for_write: bool) -> Result<(), i32> {
    let mut fds = FD_SET {
        fd_count: 1,
        fd_array: [0; 64],
    };
    fds.fd_array[0] = sock;
    let tv = TIMEVAL {
        tv_sec: IO_WAIT_TIMEOUT_SECS,
        tv_usec: 0,
    };
    let ready = if for_write {
        select(0, std::ptr::null_mut(), &mut fds, std::ptr::null_mut(), &tv)
    } else {
        select(0, &mut fds, std::ptr::null_mut(), std::ptr::null_mut(), &tv)
    };
    if ready > 0 {
        Ok(())
    } else {
        Err(WSAECONNREFUSED)
    }
}

unsafe fn send_all(sock: SOCKET, mut data: &[u8]) -> Result<(), i32> {
    while !data.is_empty() {
        let sent = send(sock, data.as_ptr(), data.len() as i32, 0);
        if sent == SOCKET_ERROR {
            let err = WSAGetLastError();
            if err == WSAEWOULDBLOCK {
                wait_socket_ready(sock, true)?;
                continue;
            }
            return Err(err);
        }
        if sent <= 0 {
            return Err(WSAECONNREFUSED);
        }
        data = &data[sent as usize..];
    }
    Ok(())
}

unsafe fn recv_exact(sock: SOCKET, buf: &mut [u8]) -> Result<(), i32> {
    let mut offset = 0;
    while offset < buf.len() {
        let n = recv(
            sock,
            buf[offset..].as_mut_ptr(),
            (buf.len() - offset) as i32,
            0,
        );
        if n == SOCKET_ERROR {
            let err = WSAGetLastError();
            if err == WSAEWOULDBLOCK {
                wait_socket_ready(sock, false)?;
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(WSAECONNREFUSED);
        }
        offset += n as usize;
    }
    Ok(())
}

pub unsafe fn send_all_overlapped(sock: SOCKET, mut data: &[u8]) -> Result<(), i32> {
    let evt = EventGuard::new()?;
    while !data.is_empty() {
        evt.reset();
        let mut ov: OVERLAPPED = zeroed();
        ov.hEvent = evt.ov_event();
        let buf = WSABUF {
            len: data.len() as u32,
            buf: data.as_ptr() as *mut u8,
        };
        let mut sent: u32 = 0;
        let rc = WSASend(sock, &buf, 1, &mut sent, 0, &mut ov, None);
        if rc == SOCKET_ERROR {
            let err = WSAGetLastError();
            if err != WSA_IO_PENDING {
                return Err(err);
            }
            if WaitForSingleObject(evt.raw(), IO_WAIT_TIMEOUT_MS) != WAIT_OBJECT_0 {
                return Err(WSAECONNREFUSED);
            }
            let mut flags: u32 = 0;
            if WSAGetOverlappedResult(sock, &ov, &mut sent, FALSE, &mut flags) == FALSE {
                return Err(WSAGetLastError());
            }
        }
        if sent == 0 {
            return Err(WSAECONNREFUSED);
        }
        data = &data[sent as usize..];
    }
    Ok(())
}

unsafe fn recv_exact_overlapped(sock: SOCKET, buf: &mut [u8]) -> Result<(), i32> {
    let evt = EventGuard::new()?;
    let mut offset = 0;
    while offset < buf.len() {
        evt.reset();
        let mut ov: OVERLAPPED = zeroed();
        ov.hEvent = evt.ov_event();
        let wbuf = WSABUF {
            len: (buf.len() - offset) as u32,
            buf: buf[offset..].as_mut_ptr(),
        };
        let mut recvd: u32 = 0;
        let mut flags: u32 = 0;
        let rc = WSARecv(sock, &wbuf, 1, &mut recvd, &mut flags, &mut ov, None);
        if rc == SOCKET_ERROR {
            let err = WSAGetLastError();
            if err != WSA_IO_PENDING {
                return Err(err);
            }
            if WaitForSingleObject(evt.raw(), IO_WAIT_TIMEOUT_MS) != WAIT_OBJECT_0 {
                return Err(WSAECONNREFUSED);
            }
            let mut out_flags: u32 = 0;
            if WSAGetOverlappedResult(sock, &ov, &mut recvd, FALSE, &mut out_flags) == FALSE {
                return Err(WSAGetLastError());
            }
        }
        if recvd == 0 {
            return Err(WSAECONNREFUSED);
        }
        offset += recvd as usize;
    }
    Ok(())
}

unsafe fn perform_socks5_handshake_with(
    sock: SOCKET,
    target_ip: Ipv4Addr,
    target_port: u16,
    domain: Option<&str>,
    send_fn: unsafe fn(SOCKET, &[u8]) -> Result<(), i32>,
    recv_fn: unsafe fn(SOCKET, &mut [u8]) -> Result<(), i32>,
) -> Result<(), i32> {
    // 1. Greeting
    let greeting = build_greeting();
    send_fn(sock, &greeting)?;

    let mut method_reply = [0u8; 2];
    recv_fn(sock, &mut method_reply)?;
    if method_reply[0] != SOCKS5_VERSION || method_reply[1] != SOCKS5_AUTH_NONE {
        return Err(WSAECONNREFUSED);
    }

    // 2. CONNECT request (prefer remote domain resolution if Fake-IP mapped)
    let request = match domain {
        Some(d) => build_connect_request_domain(d, target_port)
            .unwrap_or_else(|_| build_connect_request_ipv4(target_ip, target_port)),
        None => build_connect_request_ipv4(target_ip, target_port),
    };
    send_fn(sock, &request)?;

    // 3. Reply header: [VER, REP, RSV, ATYP]
    let mut hdr = [0u8; 4];
    recv_fn(sock, &mut hdr)?;
    if hdr[0] != SOCKS5_VERSION || hdr[1] != SOCKS5_REP_SUCCEEDED {
        return Err(WSAECONNREFUSED);
    }

    // 4. Drain BND.ADDR + BND.PORT cleanly
    match hdr[3] {
        SOCKS5_ATYP_IPV4 => {
            let mut rest = [0u8; 6];
            recv_fn(sock, &mut rest)?;
        }
        SOCKS5_ATYP_IPV6 => {
            let mut rest = [0u8; 18];
            recv_fn(sock, &mut rest)?;
        }
        SOCKS5_ATYP_DOMAIN => {
            let mut len_buf = [0u8; 1];
            recv_fn(sock, &mut len_buf)?;
            let mut rest = vec![0u8; len_buf[0] as usize + 2];
            recv_fn(sock, &mut rest)?;
        }
        _ => return Err(WSAECONNREFUSED),
    }

    Ok(())
}

/// Performs RFC 1928 SOCKS5 no-auth handshake and drains the full reply packet
/// (`BND.ADDR` + `BND.PORT`) so upper-layer protocols (TLS/HTTP) see a clean stream.
pub unsafe fn perform_socks5_handshake(
    sock: SOCKET,
    target_ip: Ipv4Addr,
    target_port: u16,
    domain: Option<&str>,
) -> Result<(), i32> {
    perform_socks5_handshake_with(sock, target_ip, target_port, domain, send_all, recv_exact)
}

/// Overlapped I/O variant of `perform_socks5_handshake` for IOCP-bound `ConnectEx` sockets.
pub unsafe fn perform_socks5_handshake_overlapped(
    sock: SOCKET,
    target_ip: Ipv4Addr,
    target_port: u16,
    domain: Option<&str>,
) -> Result<(), i32> {
    perform_socks5_handshake_with(
        sock,
        target_ip,
        target_port,
        domain,
        send_all_overlapped,
        recv_exact_overlapped,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_valid_socks5_greeting() {
        assert_eq!(build_greeting(), [0x05, 0x01, 0x00]);
    }

    #[test]
    fn builds_valid_ipv4_connect_packet() {
        let pkt = build_connect_request_ipv4(Ipv4Addr::new(93, 184, 216, 34), 443);
        assert_eq!(
            pkt,
            vec![0x05, 0x01, 0x00, 0x01, 93, 184, 216, 34, 0x01, 0xBB]
        );
    }

    #[test]
    fn builds_valid_domain_connect_packet() {
        let pkt = build_connect_request_domain("example.com", 8080).unwrap();
        assert_eq!(pkt[0..5], [0x05, 0x01, 0x00, 0x03, 11]);
        assert_eq!(&pkt[5..16], b"example.com");
        assert_eq!(&pkt[16..18], &[0x1F, 0x90]);
    }

    #[test]
    fn rejects_empty_or_oversized_domain() {
        assert!(build_connect_request_domain("", 80).is_err());
        let long_domain = "a".repeat(256);
        assert!(build_connect_request_domain(&long_domain, 80).is_err());
    }
}
