use crate::models::NetworkInterface;
use crate::raw_icmp::{is_raw_icmp_available, raw_ping_once};
use ipnetwork::Ipv4Network;
use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::process::Command;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket as TokioUdpSocket};
use tokio::time::timeout;

pub fn detect_interfaces() -> Vec<NetworkInterface> {
    let mut results = Vec::new();
    if let Ok(ifaces) = if_addrs::get_if_addrs() {
        for iface in ifaces {
            if iface.is_loopback() {
                continue;
            }
            if let if_addrs::IfAddr::V4(v4) = iface.addr {
                if let Ok(net) = Ipv4Network::with_netmask(v4.ip, v4.netmask) {
                    results.push(NetworkInterface {
                        name: iface.name,
                        local_ip: v4.ip,
                        broadcast_ip: net.broadcast(),
                        cidr: format!("{}/{}", net.network(), net.prefix()),
                    });
                }
            }
        }
    }
    results
}

pub fn read_arp_table() -> HashMap<Ipv4Addr, String> {
    let mut map = HashMap::new();

    #[cfg(target_os = "linux")]
    if let Ok(content) = std::fs::read_to_string("/proc/net/arp") {
        for line in content.lines().skip(1) {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 4 {
                if let Ok(ip) = parts[0].parse::<Ipv4Addr>() {
                    let flags = parts[2];
                    let mac = normalize_mac(parts[3]);
                    if flags != "0x0" && mac != "00:00:00:00:00:00" && mac.len() == 17 {
                        map.insert(ip, mac);
                    }
                }
            }
        }
        return map;
    }

    if let Ok(output) = Command::new("arp").arg("-a").output() {
        let text = String::from_utf8_lossy(&output.stdout);
        for line in text.lines() {
            if let Some((ip, mac)) = parse_arp_line(line) {
                map.insert(ip, mac);
            }
        }
    }
    map
}

fn parse_arp_line(line: &str) -> Option<(Ipv4Addr, String)> {
    let mut found_ip = None;
    let mut found_mac = None;

    for token in line.split_whitespace() {
        let cleaned = token.trim_matches(|c| c == '(' || c == ')');
        if found_ip.is_none() {
            if let Ok(ip) = cleaned.parse::<Ipv4Addr>() {
                found_ip = Some(ip);
                continue;
            }
        }
        if found_mac.is_none() && (cleaned.contains(':') || cleaned.contains('-')) {
            let mac = normalize_mac(cleaned);
            if mac.len() == 17 && mac != "00:00:00:00:00:00" && mac != "FF:FF:FF:FF:FF:FF" {
                found_mac = Some(mac);
            }
        }
    }
    found_ip.zip(found_mac)
}

fn normalize_mac(raw: &str) -> String {
    let sep = if raw.contains(':') { ':' } else { '-' };
    let parts: Vec<String> = raw
        .split(sep)
        .filter(|s| !s.is_empty())
        .map(|oct| format!("{:0>2}", oct.to_uppercase()))
        .collect();
    if parts.len() == 6 {
        parts.join(":")
    } else {
        raw.to_uppercase()
    }
}

/// Finds local gateway / non-loopback DNS servers so we can query the router directly for DHCP hostnames.
pub fn discover_dns_servers(subnet_network: Ipv4Addr) -> Vec<Ipv4Addr> {
    let mut servers = Vec::new();

    #[cfg(target_os = "linux")]
    {
        if let Ok(route) = std::fs::read_to_string("/proc/net/route") {
            for line in route.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 3 && cols[1] == "00000000" {
                    if let Ok(val) = u32::from_str_radix(cols[2], 16) {
                        let gw = Ipv4Addr::from(val.to_ne_bytes());
                        if !gw.is_unspecified() && !servers.contains(&gw) {
                            servers.push(gw);
                        }
                    }
                }
            }
        }
        if let Ok(resolv) = std::fs::read_to_string("/etc/resolv.conf") {
            for line in resolv.lines() {
                let line = line.trim();
                if let Some(rest) = line.strip_prefix("nameserver") {
                    if let Ok(ip) = rest.trim().parse::<Ipv4Addr>() {
                        if !ip.is_loopback() && !servers.contains(&ip) {
                            servers.push(ip);
                        }
                    }
                }
            }
        }
    }

    let o = subnet_network.octets();
    let dot_one = Ipv4Addr::new(o[0], o[1], o[2], 1);
    if !servers.contains(&dot_one) {
        servers.push(dot_one);
    }
    servers
}

pub async fn reverse_dns(ip: Ipv4Addr) -> Option<String> {
    let ip_str = ip.to_string();
    let name = tokio::task::spawn_blocking(move || dns_lookup::lookup_addr(&IpAddr::V4(ip)).ok())
        .await
        .ok()
        .flatten()?;
    let trimmed = name.trim().trim_end_matches('.').to_string();
    (!trimmed.is_empty() && trimmed != ip_str).then_some(trimmed)
}

fn build_ptr_query(ip: Ipv4Addr, qclass: u16, rd: bool) -> Vec<u8> {
    let o = ip.octets();
    let name = format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0]);
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&[o[2], o[3]]); // Transaction ID
    pkt.extend_from_slice(&[if rd { 0x01 } else { 0x00 }, 0x00]); // Flags
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // QD=1
    for label in name.split('.') {
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0x00);
    pkt.extend_from_slice(&12u16.to_be_bytes()); // QTYPE = PTR
    pkt.extend_from_slice(&qclass.to_be_bytes());
    pkt
}

fn skip_dns_name(pkt: &[u8], mut pos: usize) -> Option<usize> {
    while pos < pkt.len() {
        let len = pkt[pos];
        if len == 0 {
            return Some(pos + 1);
        }
        if (len & 0xC0) == 0xC0 {
            return (pos + 1 < pkt.len()).then_some(pos + 2);
        }
        pos += 1 + (len as usize);
    }
    None
}

fn decode_dns_name(pkt: &[u8], start: usize) -> Option<String> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut jumps = 0;

    while pos < pkt.len() && jumps < 16 {
        let len = pkt[pos];
        if len == 0 {
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= pkt.len() {
                return None;
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (pkt[pos + 1] as usize);
            pos = ptr;
            jumps += 1;
            continue;
        }
        let l = len as usize;
        pos += 1;
        if pos + l > pkt.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&pkt[pos..pos + l]).to_string());
        pos += l;
    }

    (!labels.is_empty()).then(|| labels.join("."))
}

fn parse_ptr_response(pkt: &[u8]) -> Option<String> {
    if pkt.len() < 12 || (pkt[2] & 0x80) == 0 || (pkt[3] & 0x0F) != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    if ancount == 0 {
        return None;
    }

    let mut pos = 12;
    for _ in 0..qdcount {
        pos = skip_dns_name(pkt, pos)? + 4;
    }

    for _ in 0..ancount {
        pos = skip_dns_name(pkt, pos)?;
        if pos + 10 > pkt.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > pkt.len() {
            return None;
        }
        if rtype == 12 {
            if let Some(name) = decode_dns_name(pkt, pos) {
                let clean = name.trim().trim_end_matches('.').to_string();
                if !clean.is_empty() {
                    return Some(clean);
                }
            }
        }
        pos += rdlen;
    }
    None
}

async fn dns_ptr_direct(ip: Ipv4Addr, dns_server: Ipv4Addr) -> Option<String> {
    let sock = TokioUdpSocket::bind("0.0.0.0:0").await.ok()?;
    let pkt = build_ptr_query(ip, 0x0001, true);
    sock.send_to(&pkt, SocketAddr::new(IpAddr::V4(dns_server), 53)).await.ok()?;
    let mut buf = [0u8; 512];
    let (n, _) = timeout(Duration::from_millis(600), sock.recv_from(&mut buf)).await.ok()?.ok()?;
    let name = parse_ptr_response(&buf[..n])?;
    (name != ip.to_string()).then_some(name)
}

async fn mdns_ptr_query(ip: Ipv4Addr) -> Option<String> {
    let sock = TokioUdpSocket::bind("0.0.0.0:0").await.ok()?;
    // QCLASS 0x8001 sets the QU bit (RFC 6762) so responders reply directly via unicast
    let pkt = build_ptr_query(ip, 0x8001, false);
    let mcast = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251)), 5353);
    sock.send_to(&pkt, mcast).await.ok()?;
    let mut buf = [0u8; 512];
    let (n, _) = timeout(Duration::from_millis(500), sock.recv_from(&mut buf)).await.ok()?.ok()?;
    parse_ptr_response(&buf[..n])
}

async fn netbios_name_query(ip: Ipv4Addr) -> Option<String> {
    let sock = TokioUdpSocket::bind("0.0.0.0:0").await.ok()?;
    let mut pkt = vec![
        0x12, 0x34, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x20, b'C', b'K',
    ];
    pkt.extend(std::iter::repeat_n(b'A', 30));
    pkt.extend_from_slice(&[0x00, 0x00, 0x21, 0x00, 0x01]);

    sock.send_to(&pkt, SocketAddr::new(IpAddr::V4(ip), 137)).await.ok()?;
    let mut buf = [0u8; 512];
    let (n, _) = timeout(Duration::from_millis(450), sock.recv_from(&mut buf)).await.ok()?.ok()?;
    if n < 58 {
        return None;
    }
    let num_names = buf[56] as usize;
    let mut pos = 57;
    for _ in 0..num_names {
        if pos + 18 > n {
            break;
        }
        let suffix = buf[pos + 15];
        let flags = u16::from_be_bytes([buf[pos + 16], buf[pos + 17]]);
        if (flags & 0x8000) == 0 && (suffix == 0x00 || suffix == 0x20) {
            let name = String::from_utf8_lossy(&buf[pos..pos + 15]).trim().to_string();
            if !name.is_empty() && !name.starts_with("IS~") {
                return Some(name);
            }
        }
        pos += 18;
    }
    None
}

/// Resolves a LAN device's name via Router DNS PTR, OS reverse DNS, mDNS reverse PTR, and NetBIOS.
pub async fn resolve_device_name(ip: Ipv4Addr, dns_servers: &[Ipv4Addr]) -> Option<String> {
    let mut tasks = tokio::task::JoinSet::new();

    for &srv in dns_servers {
        tasks.spawn(async move { dns_ptr_direct(ip, srv).await });
    }
    tasks.spawn(async move { reverse_dns(ip).await });
    tasks.spawn(async move { mdns_ptr_query(ip).await });
    tasks.spawn(async move { netbios_name_query(ip).await });

    while let Some(res) = tasks.join_next().await {
        if let Ok(Some(name)) = res {
            if !name.is_empty() {
                return Some(name);
            }
        }
    }
    None
}

pub async fn fetch_ssh_banner(ip: Ipv4Addr) -> Option<String> {
    let addr = SocketAddr::new(IpAddr::V4(ip), 22);
    let mut stream = timeout(Duration::from_millis(800), TcpStream::connect(addr)).await.ok()?.ok()?;
    let mut buf = [0u8; 256];
    let n = timeout(Duration::from_millis(800), stream.read(&mut buf)).await.ok()?.ok()?;
    if n == 0 {
        return None;
    }
    let line = String::from_utf8_lossy(&buf[..n]).lines().next()?.trim().to_string();
    let cleaned = line
        .strip_prefix("SSH-2.0-")
        .or_else(|| line.strip_prefix("SSH-1.99-"))
        .unwrap_or(&line)
        .replace('_', " ");
    (!cleaned.is_empty()).then_some(cleaned)
}

pub async fn fetch_http_details(ip: Ipv4Addr, port: u16) -> (Option<String>, Option<String>) {
    let addr = SocketAddr::new(IpAddr::V4(ip), port);
    let Ok(Ok(mut stream)) = timeout(Duration::from_millis(900), TcpStream::connect(addr)).await else {
        return (None, None);
    };

    let req = format!(
        "GET / HTTP/1.0\r\nHost: {}\r\nUser-Agent: NetScout/1.0\r\nConnection: close\r\n\r\n",
        ip
    );
    if stream.write_all(req.as_bytes()).await.is_err() {
        return (None, None);
    }

    let mut buf = vec![0u8; 4096];
    let n = match timeout(Duration::from_millis(900), stream.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => n,
        _ => return (None, None),
    };

    let text = String::from_utf8_lossy(&buf[..n]);
    let mut server = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Server:").or_else(|| line.strip_prefix("server:")) {
            server = Some(rest.trim().to_string());
            break;
        }
    }

    let lower = text.to_lowercase();
    let title = if let (Some(start), Some(end)) = (lower.find("<title>"), lower.find("</title>")) {
        (end > start + 7).then(|| text[start + 7..end].trim().to_string())
    } else {
        None
    };
    (server, title)
}

pub fn send_wol_packet(mac_str: &str, subnet_broadcast: Option<Ipv4Addr>) -> Result<(), String> {
    let bytes: Vec<u8> = mac_str
        .split(|c| c == ':' || c == '-')
        .filter(|s| !s.is_empty())
        .map(|hex| u8::from_str_radix(hex, 16))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| format!("Invalid MAC format: {}", mac_str))?;

    if bytes.len() != 6 {
        return Err(format!("MAC must have 6 octets, got {}", bytes.len()));
    }

    let mut packet = Vec::with_capacity(102);
    packet.extend_from_slice(&[0xFF; 6]);
    for _ in 0..16 {
        packet.extend_from_slice(&bytes);
    }

    let sock = UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
    sock.set_broadcast(true).map_err(|e| e.to_string())?;
    sock.send_to(&packet, "255.255.255.255:9").map_err(|e| e.to_string())?;

    if let Some(bcast) = subnet_broadcast {
        let _ = sock.send_to(&packet, SocketAddr::new(IpAddr::V4(bcast), 9));
    }
    Ok(())
}

pub async fn measure_latency_ms(ip: Ipv4Addr, seq: u16, hint_port: Option<u16>) -> Option<f64> {
    if is_raw_icmp_available() {
        if let Some(ms) = raw_ping_once(ip, seq, 800).await {
            return Some(ms);
        }
    }

    let port = hint_port.unwrap_or(80);
    let addr = SocketAddr::new(IpAddr::V4(ip), port);
    let t0 = Instant::now();
    match timeout(Duration::from_millis(800), TcpStream::connect(addr)).await {
        Ok(Ok(_)) => Some(t0.elapsed().as_secs_f64() * 1000.0),
        Ok(Err(e)) if e.kind() == ErrorKind::ConnectionRefused => {
            Some(t0.elapsed().as_secs_f64() * 1000.0)
        }
        _ => None,
    }
}