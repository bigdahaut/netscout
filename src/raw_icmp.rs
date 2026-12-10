use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::collections::HashMap;
use std::mem::MaybeUninit;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

/// Checks whether the OS grants raw ICMP socket access (e.g. via `cap_net_raw`).
pub fn is_raw_icmp_available() -> bool {
    Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4)).is_ok()
}

fn icmp_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += (rem as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn build_echo_request(ident: u16, seq: u16) -> [u8; 16] {
    let mut pkt = [0u8; 16];
    pkt[0] = 8; // ICMP Echo Request
    pkt[1] = 0; // Code 0
    pkt[4..6].copy_from_slice(&ident.to_be_bytes());
    pkt[6..8].copy_from_slice(&seq.to_be_bytes());
    pkt[8..16].copy_from_slice(b"NETSCOUT");
    let csum = icmp_checksum(&pkt);
    pkt[2..4].copy_from_slice(&csum.to_be_bytes());
    pkt
}

/// Blasts raw ICMP Echo Requests across all targets and collects replies in ~100-200ms.
pub async fn raw_icmp_sweep(
    targets: Vec<Ipv4Addr>,
    timeout_ms: u64,
    cancel: CancellationToken,
) -> HashMap<Ipv4Addr, u64> {
    tokio::task::spawn_blocking(move || {
        let mut results = HashMap::new();
        let Ok(sock) = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4)) else {
            return results;
        };
        if sock.set_nonblocking(true).is_err() {
            return results;
        }

        let ident = (std::process::id() & 0xFFFF) as u16;
        let mut sent_at: HashMap<Ipv4Addr, Instant> = HashMap::with_capacity(targets.len());

        for (idx, &ip) in targets.iter().enumerate() {
            if cancel.is_cancelled() {
                return results;
            }
            let pkt = build_echo_request(ident, idx as u16);
            let addr = SockAddr::from(SocketAddrV4::new(ip, 0));
            if sock.send_to(&pkt, &addr).is_ok() {
                sent_at.insert(ip, Instant::now());
            }
            // Light pacing every 32 packets avoids local kernel TX buffer drops
            if idx % 32 == 31 {
                std::thread::sleep(Duration::from_micros(300));
            }
        }

        let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(150));
        let mut buf = [MaybeUninit::<u8>::uninit(); 1500];

        while Instant::now() < deadline && !cancel.is_cancelled() {
            match sock.recv_from(&mut buf) {
                Ok((n, from)) if n >= 28 => {
                    let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, n) };
                    let ihl = ((bytes[0] & 0x0F) as usize) * 4;
                    if n >= ihl + 8 {
                        let icmp_type = bytes[ihl];
                        let icmp_code = bytes[ihl + 1];
                        let reply_ident = u16::from_be_bytes([bytes[ihl + 4], bytes[ihl + 5]]);

                        if icmp_type == 0 && icmp_code == 0 && reply_ident == ident {
                            if let Some(v4) = from.as_socket_ipv4() {
                                let src_ip = *v4.ip();
                                if let Some(t0) = sent_at.get(&src_ip) {
                                    results.entry(src_ip).or_insert_with(|| t0.elapsed().as_millis() as u64);
                                }
                            }
                        }
                    }
                }
                _ => std::thread::sleep(Duration::from_millis(5)),
            }
        }

        results
    })
    .await
    .unwrap_or_default()
}

/// Single raw ICMP ping used by the Device Inspector live sparkline.
pub async fn raw_ping_once(ip: Ipv4Addr, seq: u16, timeout_ms: u64) -> Option<f64> {
    tokio::task::spawn_blocking(move || {
        let sock = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4)).ok()?;
        sock.set_nonblocking(true).ok()?;

        let ident = ((std::process::id() ^ 0x5A5A) & 0xFFFF) as u16;
        let pkt = build_echo_request(ident, seq);
        let addr = SockAddr::from(SocketAddrV4::new(ip, 0));

        let t0 = Instant::now();
        sock.send_to(&pkt, &addr).ok()?;

        let deadline = t0 + Duration::from_millis(timeout_ms);
        let mut buf = [MaybeUninit::<u8>::uninit(); 1500];

        while Instant::now() < deadline {
            if let Ok((n, from)) = sock.recv_from(&mut buf) {
                let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, n) };
                if n >= 20 {
                    let ihl = ((bytes[0] & 0x0F) as usize) * 4;
                    if n >= ihl + 8
                        && bytes[ihl] == 0
                        && u16::from_be_bytes([bytes[ihl + 4], bytes[ihl + 5]]) == ident
                    {
                        if let Some(v4) = from.as_socket_ipv4() {
                            if *v4.ip() == ip {
                                return Some(t0.elapsed().as_secs_f64() * 1000.0);
                            }
                        }
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(3));
        }
        None
    })
    .await
    .ok()
    .flatten()
}