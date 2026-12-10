use std::collections::HashMap;
use std::sync::OnceLock;

static OUI_MAP: OnceLock<HashMap<String, String>> = OnceLock::new();

fn parse_csv_fields(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();

    while let Some(c) = chars.next() {
        match c {
            '"' => {
                if in_quotes && chars.peek() == Some(&'"') {
                    current.push('"');
                    chars.next();
                } else {
                    in_quotes = !in_quotes;
                }
            }
            ',' if !in_quotes => {
                fields.push(current.trim().to_string());
                current.clear();
            }
            _ => current.push(c),
        }
    }
    fields.push(current.trim().to_string());
    fields
}

fn normalize_oui_prefix(raw: &str) -> Option<String> {
    let hex: String = raw
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if hex.len() >= 6 {
        Some(format!("{}:{}:{}", &hex[0..2], &hex[2..4], &hex[4..6]))
    } else {
        None
    }
}

fn seed_builtin_vendors(map: &mut HashMap<String, String>) {
    let builtins = [
        ("B8:27:EB", "Raspberry Pi Foundation"),
        ("DC:A6:32", "Raspberry Pi Trading Ltd"),
        ("E4:5F:01", "Raspberry Pi Trading Ltd"),
        ("2C:CF:67", "Raspberry Pi Ltd"),
        ("D8:3A:DD", "Raspberry Pi Trading Ltd"),
        ("24:0A:C4", "Espressif Inc."),
        ("30:AE:A4", "Espressif Inc."),
        ("7C:9E:BD", "Espressif Inc."),
        ("A4:CF:12", "Espressif Inc."),
        ("EC:FA:BC", "Espressif Inc."),
        ("00:50:56", "VMware, Inc."),
        ("00:0C:29", "VMware, Inc."),
        ("08:00:27", "Oracle VirtualBox"),
        ("52:54:00", "QEMU / KVM"),
        ("00:15:5D", "Microsoft Hyper-V"),
        ("FC:EC:DA", "Ubiquiti Inc"),
        ("74:83:C2", "Ubiquiti Inc"),
        ("18:E8:29", "Ubiquiti Inc"),
        ("24:5A:4C", "Ubiquiti Inc"),
        ("00:11:32", "Synology Incorporated"),
        ("50:C7:BF", "TP-Link Corporation"),
        ("98:DA:C4", "TP-Link Corporation"),
        ("B0:BE:76", "TP-Link Corporation"),
        ("18:D6:C7", "TP-Link Corporation"),
        ("00:17:F2", "Apple, Inc."),
        ("00:1A:79", "Apple, Inc."),
        ("3C:06:30", "Apple, Inc."),
        ("F0:18:98", "Apple, Inc."),
        ("AC:BC:32", "Apple, Inc."),
        ("00:1A:11", "Google, Inc."),
        ("3C:5A:B4", "Google, Inc."),
        ("54:60:09", "Google, Inc."),
        ("F4:F5:D8", "Google, Inc."),
        ("00:1B:21", "Intel Corporate"),
    ];
    for (prefix, vendor) in builtins {
        map.insert(prefix.to_string(), vendor.to_string());
    }
}

fn build_oui_db() -> HashMap<String, String> {
    let raw = include_str!("../assets/oui.csv");
    let mut map = HashMap::with_capacity(40_000);
    seed_builtin_vendors(&mut map);

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed.starts_with("Registry,")
            || trimmed.starts_with("PREFIX,")
        {
            continue;
        }

        if trimmed.contains(',') {
            let cols = parse_csv_fields(trimmed);
            // Official IEEE CSV: Registry,Assignment,Organization Name,...
            if cols.len() >= 3 {
                if let Some(prefix) = normalize_oui_prefix(&cols[1]) {
                    if !cols[2].is_empty() {
                        map.insert(prefix, cols[2].clone());
                    }
                }
            } else if cols.len() == 2 {
                // Stripped CSV: PREFIX,VENDOR
                if let Some(prefix) = normalize_oui_prefix(&cols[0]) {
                    if !cols[1].is_empty() {
                        map.insert(prefix, cols[1].clone());
                    }
                }
            }
        } else if let Some((left, right)) = trimmed.split_once(char::is_whitespace) {
            // Supports nmap-mac-prefixes ("B827EB Raspberry Pi")
            if let Some(prefix) = normalize_oui_prefix(left) {
                let vendor = right.trim();
                if !vendor.is_empty() {
                    map.insert(prefix, vendor.to_string());
                }
            }
        }
    }
    map
}

pub fn lookup_vendor(mac: &str) -> Option<String> {
    let prefix = normalize_oui_prefix(mac)?;
    let db = OUI_MAP.get_or_init(build_oui_db);
    db.get(&prefix).cloned()
}