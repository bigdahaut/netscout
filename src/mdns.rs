use crate::models::ScanEvent;
use mdns_sd::{ServiceDaemon, ServiceEvent};
use std::net::IpAddr;
use std::time::Duration;
use tokio::sync::mpsc::UnboundedSender;
use tokio_util::sync::CancellationToken;

const MDNS_SERVICE_TYPES: &[&str] = &[
    "_http._tcp.local.",
    "_airplay._tcp.local.",
    "_raop._tcp.local.",
    "_googlecast._tcp.local.",
    "_ipp._tcp.local.",
    "_printer._tcp.local.",
    "_ssh._tcp.local.",
    "_smb._tcp.local.",
    "_hap._tcp.local.",
    "_workstation._tcp.local.",
    "_companion-link._tcp.local.",
];

pub async fn run_mdns_discovery(tx: UnboundedSender<ScanEvent>, cancel: CancellationToken) {
    let _ = tokio::task::spawn_blocking(move || {
        let Ok(daemon) = ServiceDaemon::new() else {
            return;
        };

        let mut receivers = Vec::new();
        for &svc in MDNS_SERVICE_TYPES {
            if let Ok(rx) = daemon.browse(svc) {
                receivers.push((svc, rx));
            }
        }

        while !cancel.is_cancelled() {
            let mut had_event = false;
            for (svc_type, rx) in &receivers {
                while let Ok(event) = rx.try_recv() {
                    had_event = true;
                    if let ServiceEvent::ServiceResolved(info) = event {
                        let friendly_name = info.get_hostname().trim_end_matches('.').to_string();
                        let clean_svc = svc_type.trim_end_matches(".local.").to_string();

                        for addr in info.get_addresses() {
                            if let IpAddr::V4(v4) = addr {
                                let _ = tx.send(ScanEvent::MdnsEnriched {
                                    ip: *v4,
                                    name: friendly_name.clone(),
                                    service: clean_svc.clone(),
                                });
                            }
                        }
                    }
                }
            }
            if !had_event {
                std::thread::sleep(Duration::from_millis(60));
            }
        }

        let _ = daemon.shutdown();
    })
    .await;
}