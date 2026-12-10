use serde::Serialize;
use std::net::Ipv4Addr;

#[derive(Debug, Clone)]
pub struct NetworkInterface {
    pub name: String,
    pub local_ip: Ipv4Addr,
    pub broadcast_ip: Ipv4Addr,
    pub cidr: String,
}

#[derive(Debug, Clone)]
pub struct ScanConfig {
    pub cidr: String,
    pub deep_scan: bool,
    pub use_raw_icmp: bool,
    pub timeout_ms: u64,
    pub max_concurrency: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct PortInfo {
    pub port: u16,
    pub service: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiscoveredDevice {
    pub ip: Ipv4Addr,
    pub mac: Option<String>,
    pub vendor: Option<String>,
    pub hostname: Option<String>,
    pub mdns_name: Option<String>,
    pub mdns_services: Vec<String>,
    pub latency_ms: Option<u64>,
    pub open_ports: Vec<PortInfo>,
    pub http_server: Option<String>,
    pub http_title: Option<String>,
    pub system_info: Option<String>,
    pub device_guess: String,
}

#[derive(Debug, Clone)]
pub enum ScanEvent {
    Started { total_hosts: usize },
    Progress { scanned: usize, total: usize },
    DeviceFound(DiscoveredDevice),
    ArpEnriched { ip: Ipv4Addr, mac: String, vendor: Option<String> },
    MdnsEnriched { ip: Ipv4Addr, name: String, service: String },
    Finished { cancelled: bool, elapsed_ms: u128 },
    Error(String),
}

pub fn port_to_service(port: u16) -> &'static str {
    match port {
        21 => "FTP",
        22 => "SSH",
        23 => "Telnet",
        53 => "DNS",
        80 => "HTTP",
        135 => "RPC",
        139 => "NetBIOS",
        443 => "HTTPS",
        445 => "SMB",
        548 => "AFP",
        554 => "RTSP",
        631 => "IPP",
        1883 => "MQTT",
        3000 => "Web/Dev",
        3306 => "MySQL",
        3389 => "RDP",
        5000 => "UPnP/Web",
        5353 => "mDNS",
        5900 => "VNC",
        8000 => "HTTP-Alt",
        8080 => "HTTP-Proxy",
        8443 => "HTTPS-Alt",
        9100 => "Printer",
        62078 => "iOS-Sync",
        _ => "TCP",
    }
}

pub fn guess_device_type(
    ip: Ipv4Addr,
    ports: &[PortInfo],
    vendor: Option<&str>,
    server: Option<&str>,
    mdns_services: &[String],
) -> String {
    let has = |p: u16| ports.iter().any(|pi| pi.port == p);
    let vendor_l = vendor.unwrap_or("").to_lowercase();
    let server_l = server.unwrap_or("").to_lowercase();
    let has_mdns = |needle: &str| mdns_services.iter().any(|s| s.contains(needle));

    if has(62078) {
        return "iPhone / iPad".into();
    }
    if has_mdns("_googlecast") {
        return "Chromecast / Google TV".into();
    }
    if has_mdns("_airplay") {
        return "Apple TV / AirPlay".into();
    }
    if has(9100) || has(631) || has_mdns("_ipp") || has_mdns("_printer") {
        return "Network Printer".into();
    }
    if has(554) {
        return "IP Camera / Media".into();
    }
    if has(3389) || (has(445) && has(135)) {
        return "Windows PC".into();
    }
    if ip.octets()[3] == 1 && (has(53) || has(80) || has(443)) {
        return "Router / Gateway".into();
    }
    if vendor_l.contains("apple") || has(548) {
        return "Apple Device".into();
    }
    if vendor_l.contains("raspberry") {
        return "Raspberry Pi".into();
    }
    if vendor_l.contains("espressif") || has(1883) {
        return "IoT / Smart Device".into();
    }
    if has(22) || server_l.contains("nginx") || server_l.contains("apache") {
        return "Linux / Server".into();
    }
    "Network Host".into()
}