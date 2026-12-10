# NetScout

A fast, cross-platform local network discovery tool built in Rust (`tokio` + `eframe`).

## Features
- Auto-detects active network interfaces and IPv4 CIDR ranges
- Hybrid discovery: Raw ICMP sweep (when permitted), TCP/UDP probes, OS ARP harvesting, Router DNS PTR, mDNS/Bonjour, and NetBIOS
- Deep Scan: port detection, HTTP server/title inspection, SSH banner grabbing
- Embedded IEEE OUI MAC vendor lookup
- Real-time search, filter pills (`All`, `Open Ports`, `Web UIs`), numeric IP sorting
- Device Inspector with **Wake-on-LAN** and **Live Latency Sparkline**
- Export results to timestamped JSON

## Download & Install

Download the latest release for your OS from **[Releases](https://github.com/bigdahaut/netscout/releases/latest)**:

### Linux (`x86_64`)

```Bash
tar -xzf netscout-linux-x86_64.tar.gz
cd netscout-linux
./install.sh
netscout
```

(Optional) Grant raw ICMP capability so Fast Raw ICMP works without sudo:

```Bash
sudo setcap cap_net_raw+ep ~/.local/bin/netscout
```


### Windows (x86_64)

1. Download and unzip netscout-windows-x86_64.zip.
2. Double-click netscout.exe (or right-click → Run as administrator for Fast Raw ICMP).

### macOS (Apple Silicon & Intel Universal)

1. Open NetScout-macOS-universal.dmg and drag NetScout into Applications.
2. First launch: if Gatekeeper warns about an unsigned app, go to System Settings → Privacy & Security → Open Anyway (or run xattr -cr /Applications/NetScout.app).

# Build from Source (Rust)

cargo install --git https://github.com/bigdahaut/netscout

