//! Persistent key-value config store backed by `nvrammanager` (`icons` 128 KB partition).
//! Keeps stock `user-config` untouched so reverting to TP-Link 1.3.12 stays clean.
//! Canonical key names match the shared `archer-router-ui` frontend; legacy pre-0.23 keys
//! are migrated automatically on load.
use std::collections::BTreeMap;
use std::fs;
use std::process::Command;

pub const PART_NAME: &str = "icons";
pub const TMP_CFG: &str = "/tmp/ax10.cfg";
pub const MAGIC: &str = "AX10CFG1\n";

/// Profile keys saved across 4 switchable slots (`prof.0` .. `prof.3`).
pub const PROF_KEYS: &[&str] = &[
    "sys.mode", "ap.proto", "ap.gw", "ap.dns",
    "lan.ip", "lan.gw", "lan.dns", "dhcp.on", "lan.ipv6",
    "wan.proto", "wan.ip", "wan.gw", "wan.dns1", "wan.dns2", "wan.user", "wan.pass", "wan.ipv6",
    "wifi.on2", "wifi.on5", "wifi.ssid", "wifi.ssid5", "wifi.key", "wifi.sec",
    "wifi.chan2", "wifi.chan5", "wifi.width2", "wifi.width5", "wifi.txp2", "wifi.txp5",
    "wifi.country", "wifi.roam", "wifi.md", "wifi.usteer",
    "iot.on", "iot.ssid", "iot.key",
    "ext.band", "ext.ssid", "ext.key", "ext.sec",
    "dns.ap", "dns.mode", "dns.force", "dns.block",
];

pub struct Store {
    pub map: BTreeMap<String, String>,
    pub saved: bool,
}

impl Store {
    pub fn defaults() -> BTreeMap<String, String> {
        let mut m = BTreeMap::new();
        let d = |m: &mut BTreeMap<String, String>, k: &str, v: &str| {
            m.insert(k.to_string(), v.to_string());
        };
        d(&mut m, "sys.name", "ax10");
        d(&mut m, "sys.mode", "ap"); // ap | router | extender
        d(&mut m, "sys.tz", "UTC");
        d(&mut m, "ap.proto", "static"); // static | dhcp (defaults static so existing 192.168.0.1 AP stays reachable)
        d(&mut m, "ap.gw", "192.168.0.1");
        d(&mut m, "ap.dns", "192.168.0.1");
        d(&mut m, "led.on", "1");
        d(&mut m, "led.power", "auto");
        d(&mut m, "led.wlan2g", "auto");
        d(&mut m, "led.wlan5g", "auto");
        d(&mut m, "led.lan", "auto");
        d(&mut m, "led.wan", "auto");
        d(&mut m, "led.wps", "off");
        d(&mut m, "led.act_inv", "0");
        d(&mut m, "zram.size", "64");
        d(&mut m, "zram.algo", "lz4");
        d(&mut m, "ntp.on", "1");
        d(&mut m, "ntp.dhcp", "1");
        d(&mut m, "ntp.srv.0", "0.pool.ntp.org");
        d(&mut m, "ntp.srv.1", "1.pool.ntp.org");
        d(&mut m, "admin.user", "admin");
        d(&mut m, "lan.ip", "192.168.0.1/24");
        d(&mut m, "lan.gw", "192.168.0.1");
        d(&mut m, "lan.dns", "192.168.0.1");
        d(&mut m, "dhcp.on", "0");
        d(&mut m, "lan.ipv6", "1");
        d(&mut m, "wan.proto", "dhcp"); // dhcp | static | pppoe
        d(&mut m, "wan.ip", "");
        d(&mut m, "wan.gw", "");
        d(&mut m, "wan.dns1", "");
        d(&mut m, "wan.dns2", "");
        d(&mut m, "wan.user", "");
        d(&mut m, "wan.pass", "");
        d(&mut m, "wan.ipv6", "1");
        d(&mut m, "wifi.country", "IN");
        d(&mut m, "wifi.on2", "1");
        d(&mut m, "wifi.on5", "1");
        d(&mut m, "wifi.ssid", "AX10_2G");
        d(&mut m, "wifi.ssid5", "AX10_5G");
        d(&mut m, "wifi.key", "");
        d(&mut m, "wifi.sec", "wpa2");
        d(&mut m, "wifi.chan2", "0");
        d(&mut m, "wifi.chan5", "0");
        d(&mut m, "wifi.width2", "20");
        d(&mut m, "wifi.width5", "80");
        d(&mut m, "wifi.txp2", "0");
        d(&mut m, "wifi.txp5", "0");
        d(&mut m, "wifi.roam", "1");
        d(&mut m, "wifi.md", "4f50");
        d(&mut m, "wifi.usteer", "1");
        d(&mut m, "iot.on", "0");
        d(&mut m, "iot.ssid", "");
        d(&mut m, "iot.key", "");
        d(&mut m, "ext.band", "5");
        d(&mut m, "ext.ssid", "");
        d(&mut m, "ext.key", "");
        d(&mut m, "ext.sec", "wpa2");
        d(&mut m, "dns.mode", "cloudflare");
        d(&mut m, "dns.ap", "0");
        d(&mut m, "dns.force", "0");
        d(&mut m, "dns.block", "0");
        d(&mut m, "dns.list.0", "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt");
        d(&mut m, "dns.list.1", "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts");
        d(&mut m, "ddns.on", "0");
        d(&mut m, "ddns.url", "");
        d(&mut m, "ddns.int", "30");
        d(&mut m, "wg.on", "0");
        d(&mut m, "wg.port", "51820");
        d(&mut m, "wg.ip", "10.9.0.1/24");
        d(&mut m, "wg.host", "");
        d(&mut m, "wg.priv", "");
        d(&mut m, "wg.pub", "");
        d(&mut m, "wg.peers", "");
        d(&mut m, "ssh.on", "1");
        d(&mut m, "ssh.pwauth", "0");
        m
    }

    pub fn load() -> Self {
        let mut map = Self::defaults();
        let _ = Command::new("nvrammanager")
            .args(["-r", TMP_CFG, "-p", PART_NAME])
            .output();
        let mut saved = false;
        let mut loaded = BTreeMap::new();
        if let Ok(raw) = fs::read_to_string(TMP_CFG) {
            if let Some(body) = raw.strip_prefix(MAGIC) {
                saved = true;
                for line in body.lines() {
                    if let Some((k, v)) = line.split_once('=') {
                        loaded.insert(k.to_string(), unesc(v));
                    }
                }
            }
        }
        Self::migrate_loaded(&mut loaded);
        for (k, v) in loaded {
            map.insert(k, v);
        }
        Self { map, saved }
    }

    /// Migrate legacy pre-0.23 config keys into canonical `archer-router-ui` keys.
    fn migrate_loaded(loaded: &mut BTreeMap<String, String>) {
        let pairs = [
            ("dns.up", "dns.mode"),
            ("dns.adblock", "dns.block"),
            ("dns.intercept", "dns.force"),
            ("usteer.on", "wifi.usteer"),
            ("lan.dhcp", "dhcp.on"),
            ("wg.addr", "wg.ip"),
            ("wan.ppp_user", "wan.user"),
            ("wan.ppp_pass", "wan.pass"),
            ("wifi.2.on", "wifi.on2"),
            ("wifi.5.on", "wifi.on5"),
            ("wifi.2.ssid", "wifi.ssid"),
            ("wifi.5.ssid", "wifi.ssid5"),
            ("wifi.2.key", "wifi.key"),
        ];
        for (old, new) in pairs {
            if let Some(val) = loaded.remove(old) {
                loaded.entry(new.to_string()).or_insert(val);
            }
        }
        // Multiline legacy keys -> indexed lists
        let lists = [
            ("dns.urls", "dns.list", 4usize),
            ("dns.black", "dns.deny", 64),
            ("dns.white", "dns.allow", 64),
            ("ssh.keys", "ssh.key", 4),
        ];
        for (old, prefix, max) in lists {
            if let Some(val) = loaded.remove(old) {
                let has_new = loaded.keys().any(|k| k.starts_with(&format!("{prefix}.")));
                if !has_new {
                    for (i, line) in val.lines().map(str::trim).filter(|s| !s.is_empty()).take(max).enumerate() {
                        loaded.insert(format!("{prefix}.{i}"), line.to_string());
                    }
                }
            }
        }
        // Migrate old ddns.interval (seconds) -> ddns.int (minutes)
        if let Some(sec_s) = loaded.remove("ddns.interval") {
            if !loaded.contains_key("ddns.int") {
                if let Ok(sec) = sec_s.parse::<u64>() {
                    let mins = (sec / 60).clamp(5, 1440);
                    loaded.insert("ddns.int".to_string(), mins.to_string());
                }
            }
        }
        // Drop unused duplicate legacy Wi-Fi keys
        for k in ["wifi.5.key", "wifi.2.sec", "wifi.5.sec", "wifi.2.ch", "wifi.5.ch", "wifi.2.bw", "wifi.5.bw", "wifi.2.txpwr", "wifi.5.txpwr", "wifi.iot.on", "wifi.iot.ssid", "wifi.iot.key", "ntp.servers"] {
            loaded.remove(k);
        }
    }

    /// Return non-empty values for indexed keys (`<prefix>.0`, `<prefix>.1`, ...) in numeric order.
    pub fn list_values(&self, prefix: &str) -> Vec<String> {
        let dot = format!("{prefix}.");
        let mut items: Vec<(usize, &str)> = self
            .map
            .iter()
            .filter_map(|(k, v)| {
                let idx = k.strip_prefix(&dot)?.parse::<usize>().ok()?;
                let t = v.trim();
                (!t.is_empty()).then_some((idx, t))
            })
            .collect();
        items.sort_by_key(|(i, _)| *i);
        items.into_iter().map(|(_, v)| v.to_string()).collect()
    }

    /// Append a value to the next free slot of `<prefix>.N` if not already present (case-insensitive).
    pub fn push_list_unique(&mut self, prefix: &str, val: &str, max: usize) -> bool {
        let t = val.trim();
        if t.is_empty() {
            return false;
        }
        let existing = self.list_values(prefix);
        if existing.iter().any(|x| x.eq_ignore_ascii_case(t)) {
            return false;
        }
        for i in 0..max {
            let k = format!("{prefix}.{i}");
            if self.get(&k).trim().is_empty() {
                self.set(&k, t);
                return true;
            }
        }
        false
    }

    pub fn serialize(&self) -> String {
        let mut out = String::from(MAGIC);
        for (k, v) in &self.map {
            out.push_str(k);
            out.push('=');
            out.push_str(&esc(v));
            out.push('\n');
        }
        out
    }

    pub fn save(&mut self) -> Result<(), String> {
        let data = self.serialize();
        if data.len() > 120 * 1024 {
            return Err("config exceeds 120 KB partition limit".into());
        }
        fs::write(TMP_CFG, &data).map_err(|e| e.to_string())?;
        let st = Command::new("nvrammanager")
            .args(["-w", TMP_CFG, "-p", PART_NAME])
            .output();
        match st {
            Ok(o) if o.status.success() => {
                self.saved = true;
                Ok(())
            }
            Ok(o) => Err(format!(
                "nvrammanager write failed: {}",
                String::from_utf8_lossy(&o.stderr)
            )),
            Err(_) => {
                // nvrammanager unavailable on host/dev environments
                self.saved = false;
                Ok(())
            }
        }
    }

    pub fn get(&self, k: &str) -> &str {
        self.map.get(k).map(String::as_str).unwrap_or("")
    }

    pub fn set(&mut self, k: &str, v: &str) {
        self.map.insert(k.to_string(), v.to_string());
    }

    pub fn is_setup(&self) -> bool {
        !self.get("admin.hash").is_empty()
    }

    pub fn factory_reset(&mut self) -> Result<(), String> {
        self.map = Self::defaults();
        self.save()
    }

    pub fn save_profile(&mut self, slot: usize, name: &str) -> Result<(), String> {
        if slot >= 4 {
            return Err("slot must be 0..3".into());
        }
        let prefix = format!("prof.{slot}.");
        self.set(&format!("{prefix}name"), name);
        let mut snap = String::new();
        for &k in PROF_KEYS {
            if let Some(v) = self.map.get(k) {
                snap.push_str(k);
                snap.push('=');
                snap.push_str(&esc(v));
                snap.push('\n');
            }
        }
        self.set(&format!("{prefix}data"), &snap);
        self.save()
    }

    pub fn apply_profile(&mut self, slot: usize) -> Result<(), String> {
        if slot >= 4 {
            return Err("slot must be 0..3".into());
        }
        let snap = self.get(&format!("prof.{slot}.data")).to_string();
        if snap.is_empty() {
            return Err("profile slot is empty".into());
        }
        for line in snap.lines() {
            if let Some((k, v)) = line.split_once('=') {
                if PROF_KEYS.contains(&k) {
                    self.set(k, &unesc(v));
                }
            }
        }
        self.save()
    }

    pub fn delete_profile(&mut self, slot: usize) -> Result<(), String> {
        if slot >= 4 {
            return Err("slot must be 0..3".into());
        }
        self.map.remove(&format!("prof.{slot}.name"));
        self.map.remove(&format!("prof.{slot}.data"));
        self.save()
    }
}

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\").replace('\n', "\\n").replace('\r', "\\r")
}

pub(crate) fn unesc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c == '\\' {
            match it.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('\\') => out.push('\\'),
                Some(x) => { out.push('\\'); out.push(x); }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_migration_maps_keys_and_lists() {
        let mut loaded = BTreeMap::new();
        loaded.insert("dns.adblock".into(), "1".into());
        loaded.insert("dns.up".into(), "quad9".into());
        loaded.insert("dns.intercept".into(), "1".into());
        loaded.insert("usteer.on".into(), "0".into());
        loaded.insert("lan.dhcp".into(), "1".into());
        loaded.insert("wifi.2.ssid".into(), "Home".into());
        loaded.insert("wifi.5.ssid".into(), "Home_5G".into());
        loaded.insert("wifi.2.key".into(), "secret1234".into());
        loaded.insert("wan.ppp_user".into(), "u1".into());
        loaded.insert("wan.ppp_pass".into(), "p1".into());
        loaded.insert("ssh.keys".into(), "ssh-ed25519 AAAA test\nssh-ed25519 BBBB two".into());
        loaded.insert("ddns.interval".into(), "600".into());

        Store::migrate_loaded(&mut loaded);
        assert_eq!(loaded.get("dns.block").map(String::as_str), Some("1"));
        assert_eq!(loaded.get("dns.mode").map(String::as_str), Some("quad9"));
        assert_eq!(loaded.get("dns.force").map(String::as_str), Some("1"));
        assert_eq!(loaded.get("wifi.usteer").map(String::as_str), Some("0"));
        assert_eq!(loaded.get("dhcp.on").map(String::as_str), Some("1"));
        assert_eq!(loaded.get("wifi.ssid").map(String::as_str), Some("Home"));
        assert_eq!(loaded.get("wifi.ssid5").map(String::as_str), Some("Home_5G"));
        assert_eq!(loaded.get("wifi.key").map(String::as_str), Some("secret1234"));
        assert_eq!(loaded.get("wan.user").map(String::as_str), Some("u1"));
        assert_eq!(loaded.get("wan.pass").map(String::as_str), Some("p1"));
        assert_eq!(loaded.get("ssh.key.0").map(String::as_str), Some("ssh-ed25519 AAAA test"));
        assert_eq!(loaded.get("ssh.key.1").map(String::as_str), Some("ssh-ed25519 BBBB two"));
        assert_eq!(loaded.get("ddns.int").map(String::as_str), Some("10"));
        assert!(!loaded.contains_key("dns.adblock"));
        assert!(!loaded.contains_key("ssh.keys"));
    }
}
