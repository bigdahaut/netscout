use crate::mdns::run_mdns_discovery;
use crate::models::{
    guess_device_type, port_to_service, DiscoveredDevice, PortInfo, ScanConfig, ScanEvent,
};
use crate::network::{
    discover_dns_servers, fetch_http_details, fetch_ssh_banner, read_arp_table,
    resolve_device_name,
};
use crate::oui::lookup_vendor;
use crate::raw_arp::raw_arp_sweep;
use crate::raw_icmp::{is_raw_icmp_available, raw_icmp_sweep};
use ipnetwork::Ipv4Network;
use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc::UnboundedSender, Semaphore};
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

const DISCOVERY_PORTS: &[u16] = &[80, 443, 22, 445, 135, 139, 53, 8080, 8008, 9100, 62078];
const DEEP_SCAN_PORTS: &[u16] = &[
    21, 22, 23, 53, 80, 135, 139, 443, 445, 548, 554, 631, 1883, 3000, 3306, 3389, 5000, 5353,
    5900, 8000, 8008, 8080, 8443, 9100, 62078,
];

pub async fn run_scan(
    config: ScanConfig,
    tx: UnboundedSender<ScanEvent>,
    cancel: CancellationToken,
) {
    let start_time = Instant::now();

    let net: Ipv4Network = match config.cidr.trim().parse() {
        Ok(n) => n,
        Err(e) => {
            let _ = tx.send(ScanEvent::Error(format!("Invalid CIDR '{}': {}", config.cidr, e)));
            return;
        }
    };

    let targets: Vec<Ipv4Addr> = if net.prefix() < 31 {
        net.iter()
            .filter(|ip| *ip != net.network() && *ip != net.broadcast())
            .collect()
    } else {
        net.iter().collect()
    };

    let total = targets.len();
    if total == 0 || total > 4096 {
        let _ = tx.send(ScanEvent::Error(
            "CIDR must contain between 1 and 4096 hosts (/20 or smaller).".into(),
        ));
        return;
    }

    let _ = tx.send(ScanEvent::Started { total_hosts: total });

    // 1. Start mDNS/Bonjour listener concurrently
    let mdns_cancel = cancel.child_token();
    let mdns_handle = tokio::spawn(run_mdns_discovery(tx.clone(), mdns_cancel.clone()));

    // 2. Stage 1A: Parallel Raw Layer-2 ARP Sweep + Raw ICMP Sweep (when CAP_NET_RAW is active)
    let raw_ok = config.use_raw_icmp && is_raw_icmp_available();
    let (arp_hits, icmp_hits) = if raw_ok {
        tokio::join!(
            raw_arp_sweep(targets.clone(), cancel.clone()),
            raw_icmp_sweep(targets.clone(), config.timeout_ms.max(450), cancel.clone())
        )
    } else {
        (HashMap::new(), HashMap::new())
    };

    let mut alive_hosts: HashMap<Ipv4Addr, Option<u64>> = HashMap::new();

    for (&ip, mac) in &arp_hits {
        let lat = icmp_hits.get(&ip).copied();
        let vendor = lookup_vendor(mac);
        let guess = guess_device_type(ip, &[], vendor.as_deref(), None, &[]);
        alive_hosts.insert(ip, lat);
        let _ = tx.send(ScanEvent::DeviceFound(DiscoveredDevice {
            ip,
            mac: Some(mac.clone()),
            vendor,
            hostname: None,
            mdns_name: None,
            mdns_services: Vec::new(),
            latency_ms: lat,
            open_ports: Vec::new(),
            http_server: None,
            http_title: None,
            system_info: None,
            device_guess: guess,
        }));
    }

    for (&ip, &lat) in &icmp_hits {
        if alive_hosts.contains_key(&ip) {
            continue;
        }
        alive_hosts.insert(ip, Some(lat));
        let _ = tx.send(ScanEvent::DeviceFound(DiscoveredDevice {
            ip,
            mac: None,
            vendor: None,
            hostname: None,
            mdns_name: None,
            mdns_services: Vec::new(),
            latency_ms: Some(lat),
            open_ports: Vec::new(),
            http_server: None,
            http_title: None,
            system_info: None,
            device_guess: guess_device_type(ip, &[], None, None, &[]),
        }));
    }

    // 3. Stage 1B: Bounded TCP/UDP Probe for any hosts missed by Raw ARP/ICMP (or unprivileged mode)
    let discovery_concurrency = config.max_concurrency.clamp(16, 32);
    let sem = Arc::new(Semaphore::new(discovery_concurrency));
    let scanned_counter = Arc::new(AtomicUsize::new(0));
    let mut tasks = JoinSet::new();
    let probe_timeout = Duration::from_millis(config.timeout_ms.max(600));

    for ip in targets.iter().copied() {
        if alive_hosts.contains_key(&ip) {
            let done = scanned_counter.fetch_add(1, Ordering::Relaxed) + 1;
            let _ = tx.send(ScanEvent::Progress { scanned: done, total });
            continue;
        }

        let sem = sem.clone();
        let tx = tx.clone();
        let cancel = cancel.clone();
        let counter = scanned_counter.clone();

        tasks.spawn(async move {
            let _permit = tokio::select! {
                _ = cancel.cancelled() => return None,
                res = sem.acquire_owned() => res.ok()?
            };
            if cancel.is_cancelled() {
                return None;
            }

            let res = quick_discover_host(ip, probe_timeout, &cancel).await;
            let done = counter.fetch_add(1, Ordering::Relaxed) + 1;
            let _ = tx.send(ScanEvent::Progress { scanned: done, total });

            if let Some(lat) = res {
                let _ = tx.send(ScanEvent::DeviceFound(DiscoveredDevice {
                    ip,
                    mac: None,
                    vendor: None,
                    hostname: None,
                    mdns_name: None,
                    mdns_services: Vec::new(),
                    latency_ms: lat,
                    open_ports: Vec::new(),
                    http_server: None,
                    http_title: None,
                    system_info: None,
                    device_guess: guess_device_type(ip, &[], None, None, &[]),
                }));
                Some((ip, lat))
            } else {
                None
            }
        });
    }

    while let Some(res) = tasks.join_next().await {
        if let Ok(Some((ip, lat))) = res {
            alive_hosts.entry(ip).or_insert(lat);
        }
    }

    // 4. Stage 1C: Harvest OS ARP Table as extra backup
    if !cancel.is_cancelled() {
        let arp_map = tokio::task::spawn_blocking(read_arp_table)
            .await
            .unwrap_or_default();

        for ip in &targets {
            if let Some(mac) = arp_map.get(ip) {
                let vendor = lookup_vendor(mac);
                if alive_hosts.contains_key(ip) {
                    let _ = tx.send(ScanEvent::ArpEnriched {
                        ip: *ip,
                        mac: mac.clone(),
                        vendor,
                    });
                } else {
                    alive_hosts.insert(*ip, None);
                    let guess = guess_device_type(*ip, &[], vendor.as_deref(), None, &[]);
                    let _ = tx.send(ScanEvent::DeviceFound(DiscoveredDevice {
                        ip: *ip,
                        mac: Some(mac.clone()),
                        vendor,
                        hostname: None,
                        mdns_name: None,
                        mdns_services: Vec::new(),
                        latency_ms: None,
                        open_ports: Vec::new(),
                        http_server: None,
                        http_title: None,
                        system_info: None,
                        device_guess: guess,
                    }));
                }
            }
        }
    }

    // 5. Stage 2: Deep Scan + Multi-Source Name Resolution on ALIVE hosts
    if !cancel.is_cancelled() && !alive_hosts.is_empty() {
        let dns_servers = Arc::new(discover_dns_servers(net.network()));
        let deep_sem = Arc::new(Semaphore::new(16));
        let socket_sem = Arc::new(Semaphore::new(192));
        let mut enrich_tasks = JoinSet::new();

        for (ip, lat) in alive_hosts {
            let deep_sem = deep_sem.clone();
            let socket_sem = socket_sem.clone();
            let dns_servers = dns_servers.clone();
            let tx = tx.clone();
            let cancel = cancel.clone();
            let deep = config.deep_scan;
            let timeout_dur = Duration::from_millis(config.timeout_ms.max(450));

            enrich_tasks.spawn(async move {
                let _permit = tokio::select! {
                    _ = cancel.cancelled() => return,
                    res = deep_sem.acquire_owned() => match res {
                        Ok(p) => p,
                        Err(_) => return,
                    }
                };
                if cancel.is_cancelled() {
                    return;
                }

                let (hostname, open_ports) = tokio::join!(
                    resolve_device_name(ip, &dns_servers),
                    scan_host_ports(ip, deep, timeout_dur, socket_sem, &cancel)
                );

                let mut http_server = None;
                let mut http_title = None;
                let mut system_info = None;

                if deep && !cancel.is_cancelled() {
                    if open_ports.iter().any(|p| p.port == 22) {
                        system_info = fetch_ssh_banner(ip).await;
                    }
                    for candidate in [80u16, 8080, 8000, 3000, 5000] {
                        if open_ports.iter().any(|p| p.port == candidate) {
                            let (srv, ttl) = fetch_http_details(ip, candidate).await;
                            if srv.is_some() || ttl.is_some() {
                                http_server = srv;
                                http_title = ttl;
                                break;
                            }
                        }
                    }
                }

                if system_info.is_none() {
                    system_info = http_server.clone();
                }

                let guess = guess_device_type(ip, &open_ports, None, http_server.as_deref(), &[]);
                let _ = tx.send(ScanEvent::DeviceFound(DiscoveredDevice {
                    ip,
                    mac: None,
                    vendor: None,
                    hostname,
                    mdns_name: None,
                    mdns_services: Vec::new(),
                    latency_ms: lat,
                    open_ports,
                    http_server,
                    http_title,
                    system_info,
                    device_guess: guess,
                }));
            });
        }

        while enrich_tasks.join_next().await.is_some() {}
    }

    if !cancel.is_cancelled() && start_time.elapsed() < Duration::from_millis(1200) {
        tokio::select! {
            _ = cancel.cancelled() => {}
            _ = tokio::time::sleep(Duration::from_millis(400)) => {}
        }
    }

    mdns_cancel.cancel();
    let _ = mdns_handle.await;

    let _ = tx.send(ScanEvent::Finished {
        cancelled: cancel.is_cancelled(),
        elapsed_ms: start_time.elapsed().as_millis(),
    });
}

async fn quick_discover_host(
    ip: Ipv4Addr,
    timeout_dur: Duration,
    cancel: &CancellationToken,
) -> Option<Option<u64>> {
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await {
        let _ = sock.send_to(&[0u8; 1], SocketAddr::new(IpAddr::V4(ip), 33434)).await;
    }

    let mut tasks = JoinSet::new();
    for &port in DISCOVERY_PORTS {
        let c = cancel.clone();
        tasks.spawn(async move {
            if c.is_cancelled() {
                return None;
            }
            let addr = SocketAddr::new(IpAddr::V4(ip), port);
            let t0 = Instant::now();
            match timeout(timeout_dur, TcpStream::connect(addr)).await {
                Ok(Ok(_)) => Some(t0.elapsed().as_millis() as u64),
                Ok(Err(e)) if e.kind() == ErrorKind::ConnectionRefused => {
                    Some(t0.elapsed().as_millis() as u64)
                }
                _ => None,
            }
        });
    }

    let mut best: Option<u64> = None;
    let mut alive = false;
    while let Some(res) = tasks.join_next().await {
        if let Ok(Some(lat)) = res {
            alive = true;
            best = Some(best.map_or(lat, |b| b.min(lat)));
        }
    }
    alive.then_some(best)
}

async fn scan_host_ports(
    ip: Ipv4Addr,
    deep: bool,
    timeout_dur: Duration,
    socket_sem: Arc<Semaphore>,
    cancel: &CancellationToken,
) -> Vec<PortInfo> {
    let ports_to_scan = if deep { DEEP_SCAN_PORTS } else { DISCOVERY_PORTS };
    let mut tasks = JoinSet::new();

    for &port in ports_to_scan {
        let sem = socket_sem.clone();
        let c = cancel.clone();
        tasks.spawn(async move {
            let _permit = tokio::select! {
                _ = c.cancelled() => return None,
                res = sem.acquire_owned() => res.ok()?
            };
            if c.is_cancelled() {
                return None;
            }
            let addr = SocketAddr::new(IpAddr::V4(ip), port);
            match timeout(timeout_dur, TcpStream::connect(addr)).await {
                Ok(Ok(_)) => Some(PortInfo {
                    port,
                    service: port_to_service(port).into(),
                }),
                _ => None,
            }
        });
    }

    let mut open_ports = Vec::new();
    while let Some(res) = tasks.join_next().await {
        if let Ok(Some(info)) = res {
            open_ports.push(info);
        }
    }
    open_ports.sort_by_key(|p| p.port);
    open_ports
}