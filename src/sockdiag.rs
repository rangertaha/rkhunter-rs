//! A minimal NETLINK_SOCK_DIAG client: dumps the local ports of TCP and
//! UDP sockets in every state, for comparison with /proc/net.

use std::collections::BTreeSet;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

const NETLINK_SOCK_DIAG: i32 = 4;
const SOCK_DIAG_BY_FAMILY: u16 = 20;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_DUMP: u16 = 0x300;
const HDR: usize = 16;

/// An inet_diag_req_v2 dump request for one family and protocol, all
/// states.
pub fn request(seq: u32, family: u8, protocol: u8) -> Vec<u8> {
    let mut b = Vec::with_capacity(HDR + 56);
    b.extend_from_slice(&((HDR + 56) as u32).to_ne_bytes());
    b.extend_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    b.extend_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    b.extend_from_slice(&seq.to_ne_bytes());
    b.extend_from_slice(&0u32.to_ne_bytes());
    b.extend_from_slice(&[family, protocol, 0, 0]);
    b.extend_from_slice(&u32::MAX.to_ne_bytes());
    b.resize(HDR + 56, 0);
    b
}

/// What one reply buffer holds: the local ports of its socket messages,
/// whether the dump is done, and an error code if the kernel sent one.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Chunk {
    pub ports: Vec<u16>,
    pub done: bool,
    pub error: i32,
}

/// Parses one recv() buffer of SOCK_DIAG_BY_FAMILY replies.
pub fn parse(buf: &[u8], seq: u32) -> Chunk {
    let mut c = Chunk::default();
    let mut off = 0;
    while off + HDR <= buf.len() {
        let len = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
        if len < HDR || off + len > buf.len() {
            c.error = -libc::EBADMSG;
            c.done = true;
            break;
        }
        let ty = u16::from_ne_bytes(buf[off + 4..off + 6].try_into().unwrap());
        let mseq = u32::from_ne_bytes(buf[off + 8..off + 12].try_into().unwrap());
        let payload = &buf[off + HDR..off + len];
        off += (len + 3) & !3;
        if mseq != seq {
            continue;
        }
        match ty {
            NLMSG_DONE => c.done = true,
            NLMSG_ERROR => {
                c.done = true;
                if payload.len() >= 4 {
                    c.error = i32::from_ne_bytes(payload[..4].try_into().unwrap());
                }
            }
            SOCK_DIAG_BY_FAMILY if payload.len() >= 6 => {
                // inet_diag_msg: family, state, timer, retrans, then the
                // socket id starting with the big-endian source port.
                c.ports.push(u16::from_be_bytes([payload[4], payload[5]]));
            }
            _ => {}
        }
    }
    c
}

/// Local ports of all sockets of a protocol (IPPROTO_TCP or IPPROTO_UDP)
/// over IPv4 and IPv6.
pub fn ports(protocol: u8) -> io::Result<BTreeSet<u16>> {
    // SAFETY: plain socket(2) call; the result is checked before use.
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            NETLINK_SOCK_DIAG,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd is a fresh descriptor owned by nothing else.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut out = BTreeSet::new();
    let mut buf = vec![0u8; 64 * 1024];
    for (seq, family) in [(1u32, libc::AF_INET as u8), (2, libc::AF_INET6 as u8)] {
        let req = request(seq, family, protocol);
        // SAFETY: an all-zero sockaddr_nl addresses the kernel.
        let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        sa.nl_family = libc::AF_NETLINK as u16;
        // SAFETY: req and sa outlive the call and the lengths match them.
        let n = unsafe {
            libc::sendto(
                fd.as_raw_fd(),
                req.as_ptr().cast(),
                req.len(),
                0,
                (&sa as *const libc::sockaddr_nl).cast(),
                std::mem::size_of::<libc::sockaddr_nl>() as u32,
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        loop {
            // SAFETY: buf is valid for buf.len() bytes.
            let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            if n == 0 {
                break;
            }
            let c = parse(&buf[..n as usize], seq);
            out.extend(c.ports);
            // An IPv6 dump fails with an error when IPv6 is disabled; the
            // IPv4 ports still count.
            if c.error < 0 && family == libc::AF_INET as u8 {
                return Err(io::Error::from_raw_os_error(-c.error));
            }
            if c.done {
                break;
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(ty: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&((HDR + payload.len()) as u32).to_ne_bytes());
        b.extend_from_slice(&ty.to_ne_bytes());
        b.extend_from_slice(&2u16.to_ne_bytes());
        b.extend_from_slice(&seq.to_ne_bytes());
        b.extend_from_slice(&0u32.to_ne_bytes());
        b.extend_from_slice(payload);
        while b.len() % 4 != 0 {
            b.push(0);
        }
        b
    }

    #[test]
    fn request_layout() {
        let r = request(7, 2, 6);
        assert_eq!(r.len(), 72);
        assert_eq!(&r[16..20], &[2, 6, 0, 0]);
        assert_eq!(&r[20..24], &[255; 4]);
    }

    #[test]
    fn parses_replies() {
        let mut sock = vec![2u8, 10, 0, 0, 0x1f, 0x90];
        sock.resize(72, 0);
        let mut buf = msg(SOCK_DIAG_BY_FAMILY, 1, &sock);
        buf.extend(msg(SOCK_DIAG_BY_FAMILY, 9, &sock));
        buf.extend(msg(NLMSG_DONE, 1, &[0, 0, 0, 0]));
        let c = parse(&buf, 1);
        assert_eq!(c.ports, [8080]);
        assert!(c.done);
        assert_eq!(c.error, 0);
        let e = parse(&msg(NLMSG_ERROR, 1, &(-13i32).to_ne_bytes()), 1);
        assert_eq!(e.error, -13);
        let bad = parse(&[40, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 1);
        assert!(bad.done && bad.error < 0);
    }

    #[test]
    fn live_dump() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let p = ports(libc::IPPROTO_TCP as u8).unwrap();
        assert!(p.contains(&port));
    }
}
