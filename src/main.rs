#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod mdns;
mod models;
mod network;
mod oui;
mod raw_icmp;
mod scanner;
mod raw_arp;

use eframe::egui;
use egui::{Color32, RichText, Rounding, Stroke, Vec2};
use egui_extras::{Column, TableBuilder};
use egui_plot::{Line, Plot, PlotPoints};
use models::{guess_device_type, DiscoveredDevice, NetworkInterface, ScanConfig, ScanEvent};
use network::{detect_interfaces, measure_latency_ms, send_wol_packet};
use oui::lookup_vendor;
use raw_icmp::is_raw_icmp_available;
use std::collections::VecDeque;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use tokio::runtime::Runtime;
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};
use tokio_util::sync::CancellationToken;

#[derive(PartialEq, Clone, Copy)]
enum SortCol {
    Ip,
    Hostname,
    Latency,
    Ports,
}

#[derive(PartialEq, Clone, Copy)]
enum FilterMode {
    All,
    WithPorts,
    WebServers,
}

struct NetScoutApp {
    rt: Runtime,
    interfaces: Vec<NetworkInterface>,
    selected_iface: usize,
    cidr_input: String,
    deep_scan: bool,
    raw_available: bool,
    use_raw_icmp: bool,
    timeout_ms: u64,

    // Scan state
    scanning: bool,
    cancel_token: Option<CancellationToken>,
    tx: UnboundedSender<ScanEvent>,
    rx: UnboundedReceiver<ScanEvent>,
    scanned_count: usize,
    total_hosts: usize,
    status_text: String,
    error_banner: Option<String>,

    // Results & Table state
    devices: Vec<DiscoveredDevice>,
    selected_ip: Option<Ipv4Addr>,
    search_query: String,
    filter_mode: FilterMode,
    sort_col: SortCol,
    sort_asc: bool,

    // Inspector: WoL & Live Ping Sparkline
    wol_feedback: Option<(String, bool)>,
    ping_active: bool,
    ping_cancel: Option<CancellationToken>,
    ping_rx: UnboundedReceiver<Option<f64>>,
    ping_tx: UnboundedSender<Option<f64>>,
    ping_history: VecDeque<f64>,

    // Native OS Export dialog channel
    export_tx: UnboundedSender<Result<Option<(usize, PathBuf)>, String>>,
    export_rx: UnboundedReceiver<Result<Option<(usize, PathBuf)>, String>>,
    last_exported_path: Option<PathBuf>,
}

impl NetScoutApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        apply_modern_dark_theme(&cc.egui_ctx);

        let interfaces = detect_interfaces();
        let default_cidr = interfaces
            .first()
            .map(|i| i.cidr.clone())
            .unwrap_or_else(|| "192.168.1.0/24".into());

        let raw_available = is_raw_icmp_available();
        let (tx, rx) = unbounded_channel();
        let (ping_tx, ping_rx) = unbounded_channel();
        let (export_tx, export_rx) = unbounded_channel();
        let rt = Runtime::new().expect("Failed to create Tokio runtime");

        Self {
            rt,
            interfaces,
            selected_iface: 0,
            cidr_input: default_cidr,
            deep_scan: true,
            raw_available,
            use_raw_icmp: raw_available,
            timeout_ms: 450,
            scanning: false,
            cancel_token: None,
            tx,
            rx,
            scanned_count: 0,
            total_hosts: 0,
            status_text: "Ready to scan".into(),
            error_banner: None,
            devices: Vec::new(),
            selected_ip: None,
            search_query: String::new(),
            filter_mode: FilterMode::All,
            sort_col: SortCol::Ip,
            sort_asc: true,
            wol_feedback: None,
            ping_active: false,
            ping_cancel: None,
            ping_rx,
            ping_tx,
            ping_history: VecDeque::with_capacity(60),
            export_tx,
            export_rx,
            last_exported_path: None,
        }
    }

    fn select_device(&mut self, ip: Option<Ipv4Addr>, ctx: &egui::Context) {
        if self.selected_ip == ip {
            return;
        }
        self.stop_live_ping();
        self.wol_feedback = None;
        self.ping_history.clear();
        self.selected_ip = ip;
        if let Some(target_ip) = ip {
            self.start_live_ping(target_ip, ctx);
        }
    }

    fn start_live_ping(&mut self, ip: Ipv4Addr, ctx: &egui::Context) {
        self.stop_live_ping();
        let hint_port = self
            .devices
            .iter()
            .find(|d| d.ip == ip)
            .and_then(|d| d.open_ports.first().map(|p| p.port));

        let token = CancellationToken::new();
        self.ping_cancel = Some(token.clone());
        self.ping_active = true;

        let tx = self.ping_tx.clone();
        let ctx_clone = ctx.clone();

        self.rt.spawn(async move {
            let mut seq: u16 = 1;
            while !token.is_cancelled() {
                let sample = measure_latency_ms(ip, seq, hint_port).await;
                let _ = tx.send(sample);
                ctx_clone.request_repaint();
                seq = seq.wrapping_add(1);

                tokio::select! {
                    _ = token.cancelled() => break,
                    _ = tokio::time::sleep(std::time::Duration::from_secs(1)) => {}
                }
            }
        });
    }

    fn stop_live_ping(&mut self) {
        if let Some(token) = self.ping_cancel.take() {
            token.cancel();
        }
        self.ping_active = false;
    }

    fn start_scan(&mut self, ctx: &egui::Context) {
        self.select_device(None, ctx);
        self.devices.clear();
        self.error_banner = None;
        self.last_exported_path = None;
        self.scanned_count = 0;
        self.total_hosts = 0;
        self.scanning = true;
        self.status_text = format!("Scanning {}...", self.cidr_input);

        let token = CancellationToken::new();
        self.cancel_token = Some(token.clone());

        let config = ScanConfig {
            cidr: self.cidr_input.clone(),
            deep_scan: self.deep_scan,
            use_raw_icmp: self.use_raw_icmp,
            timeout_ms: self.timeout_ms,
            max_concurrency: 128,
        };

        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();

        self.rt.spawn(async move {
            let (inner_tx, mut inner_rx) = unbounded_channel();
            let scan_handle = tokio::spawn(scanner::run_scan(config, inner_tx, token));

            while let Some(ev) = inner_rx.recv().await {
                let _ = tx.send(ev);
                ctx_clone.request_repaint();
            }
            let _ = scan_handle.await;
            ctx_clone.request_repaint();
        });
    }

    fn stop_scan(&mut self) {
        if let Some(token) = &self.cancel_token {
            token.cancel();
            self.status_text = "Cancelling scan...".into();
        }
    }

    fn export_json(&self, ctx: &egui::Context) {
        let data = self.filtered_sorted_devices();
        let count = data.len();
        let json = match serde_json::to_string_pretty(&data) {
            Ok(j) => j,
            Err(e) => {
                let _ = self.export_tx.send(Err(format!("JSON serialization failed: {}", e)));
                return;
            }
        };

        let tx = self.export_tx.clone();
        let ctx_clone = ctx.clone();

        self.rt.spawn_blocking(move || {
            let default_dir = default_export_dir();
            let default_name = default_export_filename();

            let Some(dir) = rfd::FileDialog::new()
                .set_title("Choose Destination Folder for JSON Export")
                .set_directory(&default_dir)
                .pick_folder()
            else {
                let _ = tx.send(Ok(None));
                ctx_clone.request_repaint();
                return;
            };

            let path = dir.join(default_name);
            let res = match std::fs::write(&path, json) {
                Ok(_) => Ok(Some((count, path))),
                Err(e) => Err(format!("Failed to write {}: {}", path.display(), e)),
            };
            let _ = tx.send(res);
            ctx_clone.request_repaint();
        });
    }

    fn process_events(&mut self) {
        while let Ok(res) = self.export_rx.try_recv() {
            match res {
                Ok(Some((count, path))) => {
                    self.error_banner = None;
                    self.status_text = format!("Exported {} devices to {}", count, path.display());
                    self.last_exported_path = Some(path);
                }
                Ok(None) => {}
                Err(err) => {
                    self.error_banner = Some(err);
                    self.status_text = "Export failed".into();
                }
            }
        }

        while let Ok(sample) = self.ping_rx.try_recv() {
            if self.ping_history.len() >= 60 {
                self.ping_history.pop_front();
            }
            self.ping_history.push_back(sample.unwrap_or(0.0));
        }

        while let Ok(ev) = self.rx.try_recv() {
            match ev {
                ScanEvent::Started { total_hosts } => self.total_hosts = total_hosts,
                ScanEvent::Progress { scanned, total } => {
                    self.scanned_count = scanned;
                    self.total_hosts = total;
                }
                ScanEvent::DeviceFound(mut dev) => {
                    if let Some(existing) = self.devices.iter_mut().find(|d| d.ip == dev.ip) {
                        if dev.latency_ms.is_some() {
                            existing.latency_ms = dev.latency_ms;
                        }
                        if !dev.open_ports.is_empty() {
                            existing.open_ports = dev.open_ports;
                        }
                        if dev.hostname.is_some() {
                            existing.hostname = dev.hostname;
                        }
                        if dev.http_server.is_some() {
                            existing.http_server = dev.http_server;
                        }
                        if dev.http_title.is_some() {
                            existing.http_title = dev.http_title;
                        }
                        if dev.system_info.is_some() {
                            existing.system_info = dev.system_info;
                        }
                        if dev.mac.is_some() {
                            existing.mac = dev.mac;
                        }
                        if dev.vendor.is_some() {
                            existing.vendor = dev.vendor;
                        }
                        existing.device_guess = guess_device_type(
                            existing.ip,
                            &existing.open_ports,
                            existing.vendor.as_deref(),
                            existing.http_server.as_deref(),
                            &existing.mdns_services,
                        );
                        enrich_local_device(&self.interfaces, existing);
                    } else {
                        enrich_local_device(&self.interfaces, &mut dev);
                        self.devices.push(dev);
                    }
                }
                ScanEvent::ArpEnriched { ip, mac, vendor } => {
                    if let Some(dev) = self.devices.iter_mut().find(|d| d.ip == ip) {
                        dev.mac = Some(mac);
                        dev.vendor = vendor;
                        dev.device_guess = guess_device_type(
                            dev.ip,
                            &dev.open_ports,
                            dev.vendor.as_deref(),
                            dev.http_server.as_deref(),
                            &dev.mdns_services,
                        );
                        enrich_local_device(&self.interfaces, dev);
                    }
                }
                ScanEvent::MdnsEnriched { ip, name, service } => {
                    if let Some(dev) = self.devices.iter_mut().find(|d| d.ip == ip) {
                        if dev.mdns_name.is_none() && !name.is_empty() {
                            dev.mdns_name = Some(name);
                        }
                        if !dev.mdns_services.contains(&service) {
                            dev.mdns_services.push(service);
                        }
                        dev.device_guess = guess_device_type(
                            dev.ip,
                            &dev.open_ports,
                            dev.vendor.as_deref(),
                            dev.http_server.as_deref(),
                            &dev.mdns_services,
                        );
                        enrich_local_device(&self.interfaces, dev);
                    }
                }
                ScanEvent::Finished { cancelled, elapsed_ms } => {
                    self.scanning = false;
                    self.cancel_token = None;
                    let secs = elapsed_ms as f64 / 1000.0;
                    self.status_text = if cancelled {
                        format!("Cancelled after {:.2}s • {} devices", secs, self.devices.len())
                    } else {
                        format!("Scan complete in {:.2}s • {} devices", secs, self.devices.len())
                    };
                }
                ScanEvent::Error(msg) => {
                    self.scanning = false;
                    self.cancel_token = None;
                    self.error_banner = Some(msg);
                    self.status_text = "Scan failed".into();
                }
            }
        }
    }

    fn filtered_sorted_devices(&self) -> Vec<DiscoveredDevice> {
        let q = self.search_query.trim().to_lowercase();
        let exact_ip = q
            .parse::<Ipv4Addr>()
            .ok()
            .filter(|ip| self.devices.iter().any(|d| d.ip == *ip));

        let mut list: Vec<DiscoveredDevice> = self
            .devices
            .iter()
            .filter(|d| {
                let mode_ok = match self.filter_mode {
                    FilterMode::All => true,
                    FilterMode::WithPorts => !d.open_ports.is_empty(),
                    FilterMode::WebServers => d
                        .open_ports
                        .iter()
                        .any(|p| matches!(p.port, 80 | 443 | 8000 | 8080 | 8443)),
                };
                if !mode_ok {
                    return false;
                }
                if q.is_empty() {
                    return true;
                }
                if let Some(target_ip) = exact_ip {
                    return d.ip == target_ip;
                }
                d.ip.to_string().contains(&q)
                    || d.hostname.as_deref().unwrap_or("").to_lowercase().contains(&q)
                    || d.mdns_name.as_deref().unwrap_or("").to_lowercase().contains(&q)
                    || d.mac.as_deref().unwrap_or("").to_lowercase().contains(&q)
                    || d.vendor.as_deref().unwrap_or("").to_lowercase().contains(&q)
                    || d.device_guess.to_lowercase().contains(&q)
                    || d.open_ports
                        .iter()
                        .any(|p| p.port.to_string().contains(&q) || p.service.to_lowercase().contains(&q))
            })
            .cloned()
            .collect();

        list.sort_by(|a, b| {
            let ord = match self.sort_col {
                SortCol::Ip => a.ip.cmp(&b.ip),
                SortCol::Hostname => {
                    let ha = a.mdns_name.as_deref().or(a.hostname.as_deref()).unwrap_or("");
                    let hb = b.mdns_name.as_deref().or(b.hostname.as_deref()).unwrap_or("");
                    ha.cmp(hb)
                }
                SortCol::Latency => a.latency_ms.unwrap_or(u64::MAX).cmp(&b.latency_ms.unwrap_or(u64::MAX)),
                SortCol::Ports => a.open_ports.len().cmp(&b.open_ports.len()),
            };
            if self.sort_asc { ord } else { ord.reverse() }
        });
        list
    }
}

impl eframe::App for NetScoutApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.process_events();

        // 1. TOP TOOLBAR
        egui::TopBottomPanel::top("top_controls")
            .frame(egui::Frame::none().fill(Color32::from_rgb(20, 24, 33)).inner_margin(14.0))
            .show(ctx, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.heading(RichText::new("NetScout").color(Color32::WHITE).strong());
                    ui.add_space(10.0);

                    if !self.interfaces.is_empty() {
                        let iface = &self.interfaces[self.selected_iface];
                        let current_label = format!("{} — {} ({})", iface.name, iface.local_ip, iface.cidr);
                        egui::ComboBox::from_id_salt("iface_combo")
                            .selected_text(current_label)
                            .show_ui(ui, |ui| {
                                for (idx, iface) in self.interfaces.iter().enumerate() {
                                    let label = format!("{} — {} ({})", iface.name, iface.local_ip, iface.cidr);
                                    if ui.selectable_value(&mut self.selected_iface, idx, label).clicked() {
                                        self.cidr_input = iface.cidr.clone();
                                    }
                                }
                            });
                    }

                    ui.label("IP Range:")
                        .on_hover_text("CIDR notation, e.g. 192.168.1.0/24");
                    let cidr_valid = self.cidr_input.trim().parse::<ipnetwork::Ipv4Network>().is_ok();
                    ui.add_enabled(
                        !self.scanning,
                        egui::TextEdit::singleline(&mut self.cidr_input)
                            .desired_width(145.0)
                            .hint_text("192.168.1.0/24"),
                    )
                    .on_hover_text("CIDR notation, e.g. 192.168.1.0/24");

                    ui.add_enabled(
                        !self.scanning,
                        egui::Checkbox::new(&mut self.deep_scan, "Deep scan"),
                    );

                    ui.add_enabled(
                        !self.scanning && self.raw_available,
                        egui::Checkbox::new(&mut self.use_raw_icmp, "Fast Raw ICMP"),
                    )
                    .on_disabled_hover_text("Grant CAP_NET_RAW on Linux or run elevated to enable sub-100ms raw ICMP sweeps");

                    ui.add_space(6.0);
                    if self.scanning {
                        let stop_btn = egui::Button::new(RichText::new("Stop Scan").color(Color32::WHITE))
                            .fill(Color32::from_rgb(220, 38, 38))
                            .min_size(Vec2::new(110.0, 30.0));
                        if ui.add(stop_btn).clicked() {
                            self.stop_scan();
                        }
                    } else {
                        let scan_btn = egui::Button::new(RichText::new("Scan Network").color(Color32::WHITE))
                            .fill(Color32::from_rgb(37, 99, 235))
                            .min_size(Vec2::new(120.0, 30.0));
                        if ui.add_enabled(cidr_valid, scan_btn).clicked() {
                            self.start_scan(ctx);
                        }
                    }

                    if !self.devices.is_empty() && ui.button("Export JSON").clicked() {
                        self.export_json(ctx);
                    }
                });

                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    let progress = if self.total_hosts > 0 {
                        self.scanned_count as f32 / self.total_hosts as f32
                    } else {
                        0.0
                    };
                    if self.scanning {
                        ui.add(
                            egui::ProgressBar::new(progress)
                                .desired_width(220.0)
                                .text(format!("{}/{} hosts", self.scanned_count, self.total_hosts)),
                        );
                    }
                    ui.label(RichText::new(&self.status_text).color(Color32::from_rgb(156, 163, 175)));

                    if let Some(exported) = &self.last_exported_path {
                        if ui.small_button("Open Folder").clicked() {
                            if let Some(parent) = exported.parent() {
                                open_folder(parent);
                            }
                        }
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.add_space(6.0);
                        let mode_badge = if self.raw_available {
                            RichText::new("• Raw ICMP Ready").color(Color32::from_rgb(74, 222, 128))
                        } else {
                            RichText::new("• Unprivileged Mode").color(Color32::from_rgb(250, 204, 21))
                        };
                        ui.label(mode_badge.size(12.0));
                    });
                });

                if let Some(err) = &self.error_banner {
                    ui.add_space(6.0);
                    ui.label(RichText::new(format!("Error: {}", err)).color(Color32::from_rgb(248, 113, 113)));
                }
            });

        // 2. DEVICE INSPECTOR DRAWER (WoL + Live Ping Sparkline + mDNS/Ports)
        if let Some(sel_ip) = self.selected_ip {
            if let Some(dev) = self.devices.iter().find(|d| d.ip == sel_ip).cloned() {
                egui::SidePanel::right("inspector")
                    .resizable(true)
                    .default_width(330.0)
                    .frame(egui::Frame::none().fill(Color32::from_rgb(24, 29, 40)).inner_margin(16.0))
                    .show(ctx, |ui| {
                        ui.horizontal(|ui| {
                            ui.heading(RichText::new(dev.ip.to_string()).color(Color32::WHITE));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui.button("Close").clicked() {
                                    self.select_device(None, ctx);
                                }
                            });
                        });
                        ui.label(RichText::new(&dev.device_guess).color(Color32::from_rgb(96, 165, 250)));
                        ui.separator();

                        egui::Grid::new("inspector_grid").num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| {
                            ui.label("mDNS / Bonjour:");
                            ui.label(dev.mdns_name.as_deref().unwrap_or("—"));
                            ui.end_row();

                            ui.label("DNS Hostname:");
                            ui.label(dev.hostname.as_deref().unwrap_or("—"));
                            ui.end_row();

                            ui.label("MAC Address:");
                            ui.monospace(dev.mac.as_deref().unwrap_or("Unavailable"));
                            ui.end_row();

                            ui.label("Vendor:");
                            ui.label(dev.vendor.as_deref().unwrap_or("Unknown"));
                            ui.end_row();

                            if let Some(srv) = &dev.http_server {
                                ui.label("HTTP Server:");
                                ui.label(srv);
                                ui.end_row();
                            }
                            if let Some(title) = &dev.http_title {
                                ui.label("Page Title:");
                                ui.label(title);
                                ui.end_row();
                            }
                            if let Some(sys) = &dev.system_info {
                                ui.label("System Info:");
                                ui.label(sys);
                                ui.end_row();
                            }
                        });

                        ui.add_space(10.0);
                        if let Some(mac) = &dev.mac {
                            let bcast = self.interfaces.get(self.selected_iface).map(|i| i.broadcast_ip);
                            if ui
                                .add(
                                    egui::Button::new(RichText::new("Wake-on-LAN (Magic Packet)").color(Color32::WHITE))
                                        .fill(Color32::from_rgb(16, 185, 129)),
                                )
                                .clicked()
                            {
                                self.wol_feedback = match send_wol_packet(mac, bcast) {
                                    Ok(_) => Some((format!("Magic packet sent to {}", mac), true)),
                                    Err(e) => Some((e, false)),
                                };
                            }
                            if let Some((msg, ok)) = &self.wol_feedback {
                                let col = if *ok {
                                    Color32::from_rgb(74, 222, 128)
                                } else {
                                    Color32::from_rgb(248, 113, 113)
                                };
                                ui.label(RichText::new(msg).size(12.0).color(col));
                            }
                        }

                        ui.add_space(12.0);
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("Live Latency (ms)").strong());
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                let label = if self.ping_active { "Pause" } else { "Resume" };
                                if ui.small_button(label).clicked() {
                                    if self.ping_active {
                                        self.stop_live_ping();
                                    } else {
                                        self.start_live_ping(dev.ip, ctx);
                                    }
                                }
                                if let Some(&last) = self.ping_history.back() {
                                    let txt = if last > 0.0 { format!("{:.1} ms", last) } else { "Timeout".into() };
                                    ui.label(RichText::new(txt).color(Color32::from_rgb(56, 189, 248)));
                                }
                            });
                        });

                        let points: PlotPoints = self
                            .ping_history
                            .iter()
                            .enumerate()
                            .map(|(i, &y)| [i as f64, y])
                            .collect();
                        Plot::new("ping_sparkline")
                            .height(100.0)
                            .show_axes([false, true])
                            .show_grid([false, true])
                            .allow_drag(false)
                            .allow_zoom(false)
                            .allow_scroll(false)
                            .include_y(0.0)
                            .show(ui, |plot_ui| {
                                plot_ui.line(
                                    Line::new(points)
                                        .color(Color32::from_rgb(56, 189, 248))
                                        .width(2.0_f32),
                                );
                            });

                        ui.add_space(10.0);
                        ui.label(RichText::new("Open Ports").strong());
                        if dev.open_ports.is_empty() {
                            ui.label(RichText::new("No open TCP ports detected").weak());
                        } else {
                            ui.horizontal_wrapped(|ui| {
                                for p in &dev.open_ports {
                                    egui::Frame::none()
                                        .fill(Color32::from_rgb(30, 58, 138))
                                        .rounding(Rounding::same(6.0))
                                        .inner_margin(egui::Margin::symmetric(8.0, 4.0))
                                        .show(ui, |ui| {
                                            ui.label(
                                                RichText::new(format!("{} {}", p.port, p.service))
                                                    .size(12.0)
                                                    .color(Color32::WHITE),
                                            );
                                        });
                                }
                            });
                        }

                        if !dev.mdns_services.is_empty() {
                            ui.add_space(8.0);
                            ui.label(RichText::new("Advertised mDNS Services").strong());
                            ui.label(RichText::new(dev.mdns_services.join(", ")).size(12.0).weak());
                        }

                        if let Some(web_port) = dev.open_ports.iter().find(|p| matches!(p.port, 80 | 443 | 8080 | 8443)) {
                            ui.add_space(12.0);
                            let scheme = if matches!(web_port.port, 443 | 8443) { "https" } else { "http" };
                            ui.hyperlink_to("Open Web Interface ->", format!("{}://{}:{}", scheme, dev.ip, web_port.port));
                        }
                    });
            }
        }

        // 3. MAIN RESULTS TABLE
        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(Color32::from_rgb(15, 19, 26)).inner_margin(14.0))
            .show(ctx, |ui| {
                let count_all = self.devices.len();
                let count_ports = self.devices.iter().filter(|d| !d.open_ports.is_empty()).count();
                let count_web = self
                    .devices
                    .iter()
                    .filter(|d| {
                        d.open_ports
                            .iter()
                            .any(|p| matches!(p.port, 80 | 443 | 8000 | 8080 | 8443))
                    })
                    .count();

                // Responsive Search + Styled Filter Pills
                ui.horizontal_wrapped(|ui| {
                    let filter_reserved = if self.search_query.is_empty() { 340.0 } else { 395.0 };
                    let search_width = (ui.available_width() - filter_reserved).clamp(260.0, 540.0);

                    ui.add(
                        egui::TextEdit::singleline(&mut self.search_query)
                            .desired_width(search_width)
                            .min_size(Vec2::new(search_width, 28.0))
                            .hint_text("Search IP, name, MAC, vendor, or port..."),
                    );
                    if !self.search_query.is_empty() && ui.button("Clear").clicked() {
                        self.search_query.clear();
                    }

                    ui.add_space(6.0);
                    let mut filter_pill = |ui: &mut egui::Ui, mode: FilterMode, label: String, tip: &str| {
                        let active = self.filter_mode == mode;
                        let fill = if active {
                            Color32::from_rgb(37, 99, 235)
                        } else {
                            Color32::from_rgb(30, 36, 48)
                        };
                        let btn = egui::Button::new(RichText::new(label).color(Color32::WHITE).size(13.0))
                            .fill(fill)
                            .rounding(Rounding::same(6.0))
                            .min_size(Vec2::new(0.0, 28.0));
                        if ui.add(btn).on_hover_text(tip).clicked() {
                            self.filter_mode = mode;
                        }
                    };

                    filter_pill(
                        ui,
                        FilterMode::All,
                        format!("All ({})", count_all),
                        "Show all discovered devices",
                    );
                    filter_pill(
                        ui,
                        FilterMode::WithPorts,
                        format!("Open Ports ({})", count_ports),
                        "Show devices with open TCP services (SSH, SMB, HTTP, etc.)",
                    );
                    filter_pill(
                        ui,
                        FilterMode::WebServers,
                        format!("Web UIs ({})", count_web),
                        "Show devices with a browser admin/login page (HTTP/HTTPS)",
                    );
                });
                ui.add_space(10.0);

                let rows = self.filtered_sorted_devices();
                if rows.is_empty() && !self.scanning {
                    ui.centered_and_justified(|ui| {
                        ui.vertical_centered(|ui| {
                            ui.add_space(60.0);
                            if self.devices.is_empty() {
                                ui.label(
                                    RichText::new("No devices to display. Click 'Scan Network' to discover devices.")
                                        .size(15.0)
                                        .color(Color32::from_rgb(107, 114, 128)),
                                );
                            } else {
                                ui.label(
                                    RichText::new("No devices match the current search or filter.")
                                        .size(15.0)
                                        .color(Color32::from_rgb(156, 163, 175)),
                                );
                                ui.add_space(8.0);
                                if ui.button("Reset Filters").clicked() {
                                    self.filter_mode = FilterMode::All;
                                    self.search_query.clear();
                                }
                            }
                        });
                    });
                    return;
                }

                let mut clicked_ip: Option<Ipv4Addr> = None;

                ui.push_id(self.filter_mode as u8, |ui| {
                    TableBuilder::new(ui)
                        .striped(true)
                        .resizable(true)
                        .sense(egui::Sense::click())
                        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                        .column(Column::initial(125.0).at_least(100.0))
                        .column(Column::initial(185.0).at_least(120.0))
                        .column(Column::initial(135.0).at_least(110.0))
                        .column(Column::initial(205.0).at_least(110.0))
                        .column(Column::initial(70.0).at_least(60.0))
                        .column(Column::remainder().at_least(160.0))
                        .header(28.0, |mut header| {
                            let mut sort_btn = |ui: &mut egui::Ui, label: &str, col: SortCol| {
                                let arrow = if self.sort_col == col {
                                    if self.sort_asc { " (^)" } else { " (v)" }
                                } else {
                                    ""
                                };
                                if ui.button(RichText::new(format!("{}{}", label, arrow)).strong()).clicked() {
                                    if self.sort_col == col {
                                        self.sort_asc = !self.sort_asc;
                                    } else {
                                        self.sort_col = col;
                                        self.sort_asc = true;
                                    }
                                }
                            };
                            header.col(|ui| sort_btn(ui, "IP Address", SortCol::Ip));
                            header.col(|ui| sort_btn(ui, "Name (mDNS / DNS)", SortCol::Hostname));
                            header.col(|ui| { ui.strong("MAC Address"); });
                            header.col(|ui| { ui.strong("Vendor / Type"); });
                            header.col(|ui| sort_btn(ui, "Ping", SortCol::Latency));
                            header.col(|ui| sort_btn(ui, "Open Ports", SortCol::Ports));
                        })
                        .body(|body| {
                            body.rows(30.0, rows.len(), |mut row| {
                                let dev = &rows[row.index()];
                                row.set_selected(self.selected_ip == Some(dev.ip));

                                row.col(|ui| {
                                    ui.label(RichText::new(dev.ip.to_string()).strong().color(Color32::from_rgb(96, 165, 250)));
                                });
                                row.col(|ui| {
                                    let display_name = dev.mdns_name.as_deref().or(dev.hostname.as_deref()).unwrap_or("—");
                                    ui.label(display_name);
                                });
                                row.col(|ui| {
                                    ui.monospace(dev.mac.as_deref().unwrap_or("—"));
                                });
                                row.col(|ui| {
                                    let label = if dev.device_guess == "This Device (Local PC)" {
                                        match &dev.vendor {
                                            Some(v) => format!("{} (This PC)", v),
                                            None => "This Device (Local PC)".to_string(),
                                        }
                                    } else {
                                        dev.vendor.as_deref().unwrap_or(&dev.device_guess).to_string()
                                    };
                                    ui.label(label);
                                });
                                row.col(|ui| {
                                    ui.label(dev.latency_ms.map(|l| format!("{} ms", l)).unwrap_or_else(|| "—".into()));
                                });
                                row.col(|ui| {
                                    let summary = if dev.open_ports.is_empty() {
                                        "—".into()
                                    } else {
                                        dev.open_ports
                                            .iter()
                                            .take(5)
                                            .map(|p| format!("{} ({})", p.port, p.service))
                                            .collect::<Vec<_>>()
                                            .join(", ")
                                    };
                                    ui.label(summary);
                                });

                                if row.response().clicked() {
                                    clicked_ip = Some(dev.ip);
                                }
                            });
                        });
                });

                if let Some(ip) = clicked_ip {
                    self.select_device(Some(ip), ctx);
                }
            });
    }
}

fn default_export_dir() -> PathBuf {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let downloads = home.join("Downloads");
    if downloads.is_dir() { downloads } else { home }
}

fn default_export_filename() -> String {
    #[cfg(unix)]
    if let Ok(out) = std::process::Command::new("date")
        .arg("+%Y-%m-%d_%H-%M-%S")
        .output()
    {
        if out.status.success() {
            let ts = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !ts.is_empty() {
                return format!("netscout_scan_{}.json", ts);
            }
        }
    }

    #[cfg(target_os = "windows")]
    if let Ok(out) = std::process::Command::new("powershell")
        .args(["-NoProfile", "-Command", "Get-Date -Format 'yyyy-MM-dd_HH-mm-ss'"])
        .output()
    {
        if out.status.success() {
            let ts = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !ts.is_empty() {
                return format!("netscout_scan_{}.json", ts);
            }
        }
    }

    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("netscout_scan_{}.json", secs)
}

fn open_folder(dir: &Path) {
    #[cfg(target_os = "linux")]
    let _ = std::process::Command::new("xdg-open").arg(dir).spawn();
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open").arg(dir).spawn();
    #[cfg(target_os = "windows")]
    let _ = std::process::Command::new("explorer").arg(dir).spawn();
}

/// Enriches the host machine's own IP with its NIC MAC address, OUI vendor, and OS hostname.
fn enrich_local_device(interfaces: &[NetworkInterface], dev: &mut DiscoveredDevice) {
    if let Some(local_iface) = interfaces.iter().find(|i| i.local_ip == dev.ip) {
        if dev.mac.is_none() {
            dev.mac = read_local_interface_mac(&local_iface.name);
        }
        if dev.vendor.is_none() {
            if let Some(mac) = &dev.mac {
                dev.vendor = lookup_vendor(mac);
            }
        }
        if dev.hostname.is_none() {
            dev.hostname = read_local_hostname();
        }
        dev.device_guess = "This Device (Local PC)".to_string();
    }
}

fn read_local_interface_mac(iface_name: &str) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let path = format!("/sys/class/net/{}/address", iface_name);
        if let Ok(raw) = std::fs::read_to_string(path) {
            let mac = raw.trim().to_uppercase();
            if mac.len() == 17 && mac != "00:00:00:00:00:00" {
                return Some(mac);
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = iface_name;
    None
}

fn read_local_hostname() -> Option<String> {
    for path in ["/proc/sys/kernel/hostname", "/etc/hostname"] {
        if let Ok(name) = std::fs::read_to_string(path) {
            let trimmed = name.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    if let Ok(out) = std::process::Command::new("hostname").output() {
        let trimmed = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }
    None
}

fn apply_modern_dark_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.window_rounding = Rounding::same(10.0);
    visuals.widgets.inactive.rounding = Rounding::same(7.0);
    visuals.widgets.hovered.rounding = Rounding::same(7.0);
    visuals.widgets.active.rounding = Rounding::same(7.0);
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, Color32::from_rgb(45, 55, 72));
    visuals.selection.bg_fill = Color32::from_rgb(37, 99, 235);
    ctx.set_visuals(visuals);
}

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1140.0, 700.0])
            .with_min_inner_size([840.0, 520.0]),
        ..Default::default()
    };
    eframe::run_native(
        "NetScout — Local Network Discovery",
        options,
        Box::new(|cc| Ok(Box::new(NetScoutApp::new(cc)))),
    )
}