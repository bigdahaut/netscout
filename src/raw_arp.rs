use ipnetwork::Ipv4Network;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use tokio_util::sync::CancellationToken;

/// Performs a 2-pass Layer-2 ARP sweep on Linux when CAP_NET_RAW is available.
/// Catches firewalled LAN devices that drop ICMP and all TCP ports.
pub async fn raw_arp_sweep(
    targets: Vec<Ipv4Addr>,
    cancel: CancellationToken,
) -> HashMap<Ipv4Addr, String> {
    #[cfg(target_os = "linux")]
    {
        tokio::task::spawn_blocking(move || linux_arp_sweep(&targets, &cancel))
            .await
            .unwrap_or_default()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (targets, cancel);
        HashMap::new()
    }
}

#[cfg(target_os = "linux")]
fn find_matching_interface(sample_ip: Ipv4Addr) -> Option<(String, Ipv4Addr, [u8; 6])> {
    let ifaces = if_addrs::get_if_addrs().ok()?;
    for iface in ifaces {
        if iface.is_loopback() {
            continue;
        }
        if let if_addrs::IfAddr::V4(v4) = iface.addr {
            if let Ok(net) = Ipv4Network::with_netmask(v4.ip, v4.netmask) {
                if net.contains(sample_ip) {
                    if let Some(mac) = read_iface_mac_bytes(&iface.name) {
                        return Some((iface.name, v4.ip, mac));
                    }
                }
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn read_iface_mac_bytes(iface_name: &str) -> Option<[u8; 6]> {
    let path = format!("/sys/class/net/{}/address", iface_name);
    let raw = std::fs::read_to_string(path).ok()?;
    let bytes: Vec<u8> = raw
        .trim()
        .split(':')
        .filter_map(|h| u8::from_str_radix(h, 16).ok())
        .collect();
    if bytes.len() == 6 {
        Some([bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]])
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
fn build_arp_request(src_mac: [u8; 6], src_ip: Ipv4Addr, target_ip: Ipv4Addr) -> [u8; 42] {
    let mut pkt = [0u8; 42];
    // Ethernet header
    pkt[0..6].copy_from_slice(&[0xFF; 6]); // Broadcast
    pkt[6..12].copy_from_slice(&src_mac);
    pkt[12..14].copy_from_slice(&[0x08, 0x06]); // EtherType: ARP
    // ARP payload
    pkt[14..16].copy_from_slice(&[0x00, 0x01]); // HTYPE: Ethernet
    pkt[16..18].copy_from_slice(&[0x08, 0x00]); // PTYPE: IPv4
    pkt[18] = 6; // HLEN
    pkt[19] = 4; // PLEN
    pkt[20..22].copy_from_slice(&[0x00, 0x01]); // OPER: Request
    pkt[22..28].copy_from_slice(&src_mac);
    pkt[28..32].copy_from_slice(&src_ip.octets());
    pkt[32..38].copy_from_slice(&[0x00; 6]);
    pkt[38..42].copy_from_slice(&target_ip.octets());
    pkt
}

#[cfg(target_os = "linux")]
fn drain_arp_replies(fd: i32, results: &mut HashMap<Ipv4Addr, String>) {
    let mut buf = [0u8; 128];
    loop {
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
        if n < 42 {
            break;
        }
        if buf[12] == 0x08 && buf[13] == 0x06 && buf[20] == 0x00 && buf[21] == 0x02 {
            let sender_ip = Ipv4Addr::new(buf[28], buf[29], buf[30], buf[31]);
            let mac = format!(
                "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
                buf[22], buf[23], buf[24], buf[25], buf[26], buf[27]
            );
            if mac != "00:00:00:00:00:00" {
                results.insert(sender_ip, mac);
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn linux_arp_sweep(targets: &[Ipv4Addr], cancel: &CancellationToken) -> HashMap<Ipv4Addr, String> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::time::{Duration, Instant};

    let mut results = HashMap::new();
    let Some(&sample) = targets.first() else {
        return results;
    };
    let Some((iface_name, src_ip, src_mac)) = find_matching_interface(sample) else {
        return results;
    };

    let Ok(c_name) = std::ffi::CString::new(iface_name.as_str()) else {
        return results;
    };
    let ifindex = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    if ifindex == 0 {
        return results;
    }

    let raw_fd = unsafe {
        libc::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW,
            (libc::ETH_P_ARP as u16).to_be() as i32,
        )
    };
    if raw_fd < 0 {
        return results;
    }
    let owned_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let fd = owned_fd.as_raw_fd();

    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL, 0) };
    if flags >= 0 {
        unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
    }

    let mut bind_sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    bind_sll.sll_family = libc::AF_PACKET as u16;
    bind_sll.sll_protocol = (libc::ETH_P_ARP as u16).to_be();
    bind_sll.sll_ifindex = ifindex as i32;

    let bind_res = unsafe {
        libc::bind(
            fd,
            &bind_sll as *const libc::sockaddr_ll as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    if bind_res < 0 {
        return results;
    }

    let mut dst_sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    dst_sll.sll_family = libc::AF_PACKET as u16;
    dst_sll.sll_protocol = (libc::ETH_P_ARP as u16).to_be();
    dst_sll.sll_ifindex = ifindex as i32;
    dst_sll.sll_halen = 6;
    dst_sll.sll_addr[..6].copy_from_slice(&[0xFF; 6]);

    // 2 paced passes so Wi-Fi -> Router -> Ethernet hosts never drop packets
    for pass in 0..2 {
        for (idx, &ip) in targets.iter().enumerate() {
            if cancel.is_cancelled() {
                return results;
            }
            if ip == src_ip {
                continue;
            }
            let pkt = build_arp_request(src_mac, src_ip, ip);
            unsafe {
                libc::sendto(
                    fd,
                    pkt.as_ptr() as *const libc::c_void,
                    pkt.len(),
                    0,
                    &dst_sll as *const libc::sockaddr_ll as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
                );
            }
            if idx % 8 == 7 {
                drain_arp_replies(fd, &mut results);
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        drain_arp_replies(fd, &mut results);
        if pass == 0 && !cancel.is_cancelled() {
            std::thread::sleep(Duration::from_millis(150));
        }
    }

    // Listen for trailing replies (especially sleeping/bridged devices)
    let deadline = Instant::now() + Duration::from_millis(650);
    while Instant::now() < deadline && !cancel.is_cancelled() {
        drain_arp_replies(fd, &mut results);
        std::thread::sleep(Duration::from_millis(10));
    }

    results
}