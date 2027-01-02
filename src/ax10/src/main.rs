mod apply;
mod crypto;
mod json;
mod store;
mod sys;
mod usteer;

use crypto::{ct_eq, decrypt_backup, encrypt_backup, hash_password, hex, rand_bytes};
use json::flat;
use store::Store;
use sys::{conntrack_count, iface_mac, loadavg, meminfo_kb, net_bytes, pid_of, ports_info, procs_list, run, send_wol, uptime_secs, verify_bcmtag_image, wl_radio_info, zram_kb, zram_stats, LedCtrl, Stats};
use usteer::{build_nr_hex, freq_mhz, mac_colon, op_class, LocalNode, Usteer};

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const INDEX_HTML: &[u8] = include_bytes!("../../www/index.html");
const APP_JS_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/app.js.gz"));
const APP_CSS_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/app.css.gz"));
const ICON_SVG: &[u8] = include_bytes!("../../www/icon.svg");
const VERSION: &str = "0.23-ax10";

fn wg_running() -> bool {
    if std::path::Path::new("/sys/class/net/wg0").exists() {
        return true;
    }
    std::path::Path::new("/usr/bin/wireguard-go").exists() && pid_of("wireguard-go").is_some()
}

fn epoch_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn wg_status_json() -> String {
    if !wg_running() {
        return "null".into();
    }
    let out = run("/usr/bin/wg", &["show", "wg0", "dump"]);
    let now = epoch_now();
    let mut items = Vec::new();
    for line in out.lines().skip(1) {
        let p: Vec<&str> = line.split('\t').collect();
        if p.len() >= 7 {
            let key = p[0];
            let hs: u64 = p[4].parse().unwrap_or(0);
            let rx: u64 = p[5].parse().unwrap_or(0);
            let tx: u64 = p[6].parse().unwrap_or(0);
            let ago = if hs > 0 && now >= hs { now - hs } else { 0 };
            items.push(format!(
                "{{\"key\":{},\"ago\":{ago},\"rx\":{rx},\"tx\":{tx}}}",
                q(key)
            ));
        }
    }
    format!("[{}]", items.join(","))
}

fn wg_genkeypair() -> (String, String) {
    let privk = run("/usr/bin/wg", &["genkey"]).trim().to_string();
    let pubk = std::process::Command::new("/usr/bin/wg")
        .arg("pubkey")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .ok()
        .and_then(|mut c| {
            if let Some(mut si) = c.stdin.take() {
                let _ = si.write_all(privk.as_bytes());
            }
            c.wait_with_output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        })
        .unwrap_or_default();
    (privk, pubk)
}

fn ipv4_net_cidr(ip: &str, pfx: u32) -> String {
    let octs: Vec<u32> = ip.split('.').filter_map(|s| s.parse().ok()).collect();
    if octs.len() != 4 {
        return format!("{ip}/{pfx}");
    }
    let addr = (octs[0] << 24) | (octs[1] << 16) | (octs[2] << 8) | octs[3];
    let mask = if pfx == 0 { 0 } else { !0u32 << (32 - pfx.min(32)) };
    let net = addr & mask;
    format!(
        "{}.{}.{}.{}/{pfx}",
        (net >> 24) & 255,
        (net >> 16) & 255,
        (net >> 8) & 255,
        net & 255
    )
}

fn dns_log_counts() -> (u64, u64) {
    let Ok(lg) = fs::read_to_string("/tmp/dnsmasq.log") else { return (0, 0); };
    let mut total = 0u64;
    let mut blocked = 0u64;
    for line in lg.lines() {
        if line.contains(" query[") {
            total += 1;
        } else if line.contains("config ") && line.contains(" is 0.0.0.0") {
            blocked += 1;
        }
    }
    (total, blocked)
}

fn cron_count(st: &Store) -> usize {
    st.list_values("cron").len() + st.get("cron.jobs").lines().filter(|l| !l.trim().is_empty()).count()
}

struct App {
    store: Store,
    stats: Stats,
    usteer: Usteer,
    leds: LedCtrl,
    sessions: BTreeMap<String, Instant>,
    logs: VecDeque<String>,
    pending_fw: Option<Vec<u8>>,
    adblock_count: usize,
    dns_total: u64,
    dns_blocked: u64,
    last_adblock: Option<Instant>,
    last_ddns: Option<Instant>,
}

impl App {
    fn log(&mut self, msg: &str) {
        if self.logs.len() >= 200 {
            self.logs.pop_front();
        }
        // Match archer-router-ui format: positive Unix epoch if synced, else -(uptime + 1)
        let now = epoch_now();
        let ts: i64 = if now > 1_700_000_000 {
            now as i64
        } else {
            -((uptime_secs() as i64) + 1)
        };
        self.logs.push_back(format!("{ts} {msg}"));
    }

    fn save_and_log(&mut self, ctx: &str) -> Result<(), String> {
        let res = self.store.save();
        if let Err(ref e) = res {
            self.log(&format!("{ctx} save error: {e}"));
        }
        res
    }

    fn check_session(&mut self, tok: &str) -> bool {
        self.sessions.retain(|_, t| t.elapsed() < Duration::from_secs(7200));
        if let Some(t) = self.sessions.get_mut(tok) {
            *t = Instant::now();
            true
        } else {
            false
        }
    }

    fn verify_admin_pw(&self, pw: &str) -> bool {
        let salt = self.store.get("admin.salt");
        let want = self.store.get("admin.hash");
        !want.is_empty() && !pw.is_empty() && ct_eq(&hash_password(pw, salt), want)
    }

    fn config_json(&self) -> String {
        let mut s = String::from("{");
        let mut first = true;
        for (k, v) in &self.store.map {
            if k == "admin.hash" || k == "admin.salt" || k == "ssh.hostkey" || k.starts_with("prof.") {
                continue;
            }
            if !first { s.push(','); }
            first = false;
            s.push_str(&q(k));
            s.push(':');
            s.push_str(&q(v));
        }
        s.push('}');
        s
    }

    fn status_json(&self) -> String {
        let (mem_kb, free_kb) = meminfo_kb();
        let (zdisk_kb, zused_kb) = zram_kb();
        let ap_mode = self.store.get("sys.mode") == "ap";
        let wan_if = if ap_mode { "br-lan" } else { "eth0" };
        let (rx_tot, tx_tot) = net_bytes(wan_if);
        let all_ports = ports_info();
        let (wan_cable, wan_speed, wan_full) = all_ports
            .first()
            .map(|p| (p.1, p.2.max(0), p.3))
            .unwrap_or((false, 0, false));
        let mut pj = String::from("[");
        for (i, (label, up, spd, full)) in all_ports.iter().skip(1).enumerate() {
            if i > 0 { pj.push(','); }
            pj.push_str(&format!(
                "{{\"name\":{},\"up\":{},\"speed\":{},\"full\":{}}}",
                q(label),
                if *up { "true" } else { "false" },
                spd.max(&0),
                if *full { "true" } else { "false" },
            ));
        }
        pj.push(']');

        let lan_ip = self.store.get("lan.ip").split('/').next().unwrap_or("");
        let wan_ip = if ap_mode { lan_ip } else { "" };
        let wan_gw = self.store.get(if ap_mode { "ap.gw" } else { "wan.gw" });
        let wan_proto = self.store.get(if ap_mode { "ap.proto" } else { "wan.proto" });
        let dns_raw = if ap_mode { self.store.get("ap.dns") } else { self.store.get("lan.dns") };
        let dns_list: Vec<String> = dns_raw
            .split_whitespace()
            .filter(|s| !s.is_empty())
            .map(q)
            .collect();
        let wan_j = format!(
            "{{\"cable\":{},\"proto\":{},\"ip\":{},\"gw\":{},\"clash\":false,\"up\":{},\"rx\":{},\"tx\":{},\"ip6\":\"\",\"net6\":\"\",\"dns\":[{}],\"speed\":{},\"full\":{}}}",
            if wan_cable { "true" } else { "false" },
            q(wan_proto),
            q(wan_ip),
            q(wan_gw),
            uptime_secs() as u64,
            rx_tot,
            tx_tot,
            dns_list.join(","),
            if wan_cable { wan_speed } else { 0 },
            if wan_cable && wan_full { "true" } else { "false" },
        );

        let cpu_h: Vec<String> = self.stats.cpu_hist.iter().map(|x| x.to_string()).collect();
        let rate_h: Vec<String> = self
            .stats
            .rx_hist
            .iter()
            .zip(self.stats.tx_hist.iter())
            .map(|(r, t)| format!("[{r},{t}]"))
            .collect();
        let mut peers_j = String::from("[");
        for (i, p) in self.usteer.peers.iter().enumerate() {
            if i > 0 { peers_j.push(','); }
            peers_j.push_str(&format!(
                "{{\"name\":{},\"ssid\":{},\"bssid\":{},\"chan\":{},\"assoc\":{},\"load\":{},\"freq\":{},\"age\":{}}}",
                q(&p.name), q(&p.ssid), q(&mac_colon(&p.bssid)), p.channel, p.n_assoc, p.load, p.freq, p.seen.elapsed().as_secs()
            ));
        }
        peers_j.push(']');

        let wl1_on = std::path::Path::new("/sys/class/net/wl1").exists();
        let wl0_on = std::path::Path::new("/sys/class/net/wl0").exists();
        let radios_j = format!(
            "[{{\"dev\":\"wl1\",\"five\":false,\"on\":{},\"why\":\"\"}},{{\"dev\":\"wl0\",\"five\":true,\"on\":{},\"why\":\"\"}}]",
            if wl1_on { "true" } else { "false" },
            if wl0_on { "true" } else { "false" },
        );
        let zram_j = if zdisk_kb > 0 {
            format!("{{\"disk_kb\":{zdisk_kb},\"used_kb\":{zused_kb}}}")
        } else {
            "null".into()
        };
        let wg_j = wg_status_json();
        let cron_n = cron_count(&self.store);
        let epoch = epoch_now();
        let synced = epoch > 1_700_000_000;
        let dns_tls = pid_of("ax10-dot").is_some();
        let dns_j = format!(
            "{{\"tls\":{},\"total\":{},\"blocked\":{},\"names\":{}}}",
            if dns_tls { "true" } else { "false" },
            self.dns_total,
            self.dns_blocked,
            self.adblock_count,
        );
        let ddns_ok = self.last_ddns.is_some();

        format!(
            concat!(
                "{{\"version\":{},\"mode\":{},\"max_slots\":4,\"extender\":true,\"offload\":false,\"dns_ok\":{},",
                "\"uptime\":{},\"time\":{},\"synced\":{},\"crashed\":false,\"proven\":true,",
                "\"online\":{},\"saved\":{},\"firewall\":true,\"load\":{},\"wifi\":\"\",",
                "\"wan\":{},\"ports\":{},\"cpu\":{},\"cpu_hist\":[{}],\"rate_hist\":[{}],",
                "\"mem\":{},\"free\":{},\"zram\":{},\"conns\":{},",
                "\"dns\":{},\"ddns\":{{\"ok\":{},\"ran\":{}}},\"cron_n\":{},",
                "\"usteer\":{},\"radios\":{},\"wg\":{},\"vpn\":[],\"mgmt\":[]}}"
            ),
            q(VERSION),
            q(self.store.get("sys.mode")),
            if self.store.get("dns.block") == "1" && self.adblock_count > 0 { "true" } else { "false" },
            uptime_secs() as u64,
            epoch,
            if synced { "true" } else { "false" },
            if ap_mode || wan_cable { "true" } else { "false" },
            if self.store.saved { "true" } else { "false" },
            q(&loadavg()),
            wan_j,
            pj,
            self.stats.cpu_pct,
            cpu_h.join(","),
            rate_h.join(","),
            mem_kb,
            free_kb,
            zram_j,
            conntrack_count(),
            dns_j,
            if ddns_ok { "true" } else { "false" },
            if ddns_ok { "true" } else { "false" },
            cron_n,
            peers_j,
            radios_j,
            wg_j,
        )
    }

    fn profiles_json(&self) -> String {
        let mut s = String::from("[");
        for slot in 0..4 {
            if slot > 0 { s.push(','); }
            let name = self.store.get(&format!("prof.{slot}.name"));
            let data = self.store.get(&format!("prof.{slot}.data"));
            if !data.is_empty() {
                let mut mode = "";
                let mut ssid = "";
                let mut country = "";
                let mut roam = "";
                for line in data.lines() {
                    if let Some((k, v)) = line.split_once('=') {
                        match k {
                            "sys.mode" => mode = v,
                            "wifi.ssid" => ssid = v,
                            "wifi.country" => country = v,
                            "wifi.roam" => roam = v,
                            _ => {}
                        }
                    }
                }
                s.push_str(&format!(
                    "{{\"slot\":{slot},\"name\":{},\"mode\":{},\"ssid\":{},\"country\":{},\"roam\":{}}}",
                    q(name), q(mode), q(ssid), q(country), q(roam)
                ));
            } else {
                s.push_str("null");
            }
        }
        s.push(']');
        s
    }

    fn handle_api(&mut self, cmd: &str, body: &[u8], tok: &str) -> (u16, String, String) {
        // Public endpoints
        match cmd {
            "hello" => {
                let b = format!(
                    concat!(
                        "{{\"setup\":{},\"in\":{},\"name\":{},\"user\":{},\"version\":{},",
                        "\"max_slots\":4,\"fw_max\":15466496,",
                        "\"feat\":{{\"sqm\":true,\"wg\":true,\"pppoe\":true,\"ssh\":true,\"ipv6\":true,\"roam\":true,\"extender\":true}},",
                        "\"led_title\":\"Verified Archer AX10 v2.0/v2.8 LED Mapping\",",
                        "\"led_map\":[[\"power\",\"Power (GPIO 9)\"],[\"wl2.4g\",\"2.4 GHz Wi-Fi (GPIO 56)\"],[\"wl5g\",\"5 GHz Wi-Fi (GPIO 47)\"],[\"lan\",\"LAN / Ethernet (GPIO 21)\"],[\"internet:blue\",\"Internet blue (GPIO 57)\"],[\"internet:org\",\"Internet orange (GPIO 49)\"],[\"wps\",\"WPS (GPIO 51)\"]],",
                        "\"zram_cfg\":{{\"max\":128,\"algos\":[[\"lz4\",\"lz4 (recommended)\"],[\"lzo\",\"lzo\"]],\"note\":\"Default AX10 build enables 64 MB lz4 zram swap at boot. Changes apply immediately and persist across reboots.\"}}}}"
                    ),
                    if self.store.is_setup() { "true" } else { "false" },
                    if self.check_session(tok) { "true" } else { "false" },
                    q(self.store.get("sys.name")),
                    q(self.store.get("admin.user")),
                    q(VERSION),
                );
                return (200, "-".into(), b);
            }
            "setup" => {
                if self.store.is_setup() {
                    return (403, "-".into(), "{\"error\":\"already configured\"}".into());
                }
                let text = String::from_utf8_lossy(body);
                let Ok(map) = parse_obj(&text) else {
                    return (400, "-".into(), "{\"error\":\"bad json\"}".into());
                };
                let user = g(&map, "user");
                let pw = g(&map, "password");
                if pw.len() < 10 {
                    return (400, "-".into(), "{\"error\":\"password must be >= 10 chars\"}".into());
                }
                let salt = hex(&rand_bytes(16));
                let hash = hash_password(&pw, &salt);
                if !user.is_empty() { self.store.set("admin.user", &user); }
                self.store.set("admin.salt", &salt);
                self.store.set("admin.hash", &hash);
                for (k, sv) in &map {
                    match k.as_str() {
                        "ssid" => {
                            self.store.set("wifi.ssid", sv);
                            self.store.set("wifi.ssid5", &format!("{sv}_5G"));
                        }
                        "key" => self.store.set("wifi.key", sv),
                        "sys.mode" | "lan.ip" | "lan.gw" | "lan.dns"
                        | "wan.proto" | "wan.user" | "wan.pass"
                        | "wan.ip" | "wan.gw" | "wan.dns1" | "wan.dns2" => {
                            self.store.set(k, sv);
                        }
                        _ => {}
                    }
                }
                self.log("First-run setup completed");
                let _ = self.save_and_log("setup");
                apply::apply_all(&self.store);
                self.leds.invalidate();
                self.leds.apply(&self.store);
                let new_tok = hex(&rand_bytes(16));
                self.sessions.insert(new_tok.clone(), Instant::now());
                return (200, new_tok, "{\"ok\":true}".into());
            }
            "login" => {
                let text = String::from_utf8_lossy(body);
                let Ok(map) = parse_obj(&text) else {
                    return (400, "-".into(), "{\"error\":\"bad json\"}".into());
                };
                let u = g(&map, "user");
                let pw = g(&map, "password");
                if u == self.store.get("admin.user") && self.verify_admin_pw(&pw) {
                    let new_tok = hex(&rand_bytes(16));
                    self.sessions.insert(new_tok.clone(), Instant::now());
                    self.log("Web login ok");
                    return (200, new_tok, "{\"ok\":true}".into());
                }
                return (401, "-".into(), "{\"error\":\"invalid credentials\"}".into());
            }
            "logout" => {
                self.sessions.remove(tok);
                return (200, "!".into(), "{\"ok\":true}".into());
            }
            _ => {}
        }

        // Protected endpoints
        if !self.check_session(tok) {
            return (401, "-".into(), "{\"error\":\"unauthorized\"}".into());
        }

        let text = String::from_utf8_lossy(body);
        match cmd {
            "config" => (200, "-".into(), self.config_json()),
            "status" => (200, "-".into(), self.status_json()),
            "set" => {
                let Ok(map) = parse_obj(&text) else {
                    return (400, "-".into(), "{\"error\":\"bad json\"}".into());
                };
                for (k, sv) in &map {
                    if k.starts_with("admin.") || k.starts_with("prof.") || k == "ssh.hostkey" {
                        continue;
                    }
                    self.store.set(k, sv);
                }
                let res = self.save_and_log("set");
                self.log("Config saved & applied");
                apply::apply_all(&self.store);
                self.leds.invalidate();
                self.leds.apply(&self.store);
                match res {
                    Ok(()) => (200, "-".into(), "{\"ok\":true}".into()),
                    Err(e) => (200, "-".into(), format!("{{\"ok\":true,\"warn\":{}}}", q(&e))),
                }
            }
            "passwd" => {
                let Ok(map) = parse_obj(&text) else {
                    return (400, "-".into(), "{\"error\":\"bad json\"}".into());
                };
                let old = g(&map, "old");
                let npw = g(&map, "password");
                let nu = g(&map, "user");
                if !self.verify_admin_pw(&old) {
                    return (403, "-".into(), "{\"error\":\"current password wrong\"}".into());
                }
                if npw.len() < 10 {
                    return (400, "-".into(), "{\"error\":\"minimum 10 characters\"}".into());
                }
                let ns = hex(&rand_bytes(16));
                self.store.set("admin.salt", &ns);
                self.store.set("admin.hash", &hash_password(&npw, &ns));
                if !nu.is_empty() { self.store.set("admin.user", &nu); }
                let res = self.save_and_log("passwd");
                // Invalidate all existing sessions and issue a fresh token for this caller
                self.sessions.clear();
                let new_tok = hex(&rand_bytes(16));
                self.sessions.insert(new_tok.clone(), Instant::now());
                self.log("Admin credentials updated");
                match res {
                    Ok(()) => (200, new_tok, "{\"ok\":true}".into()),
                    Err(e) => (500, new_tok, format!("{{\"error\":{}}}", q(&e))),
                }
            }
            "profiles" => (200, "-".into(), self.profiles_json()),
            "profsave" => {
                let Ok(map) = parse_obj(&text) else { return (400, "-".into(), "{\"error\":\"bad json\"}".into()); };
                let slot: usize = g(&map, "slot").parse().unwrap_or(99);
                let name = g(&map, "name");
                let name = if name.is_empty() { format!("Profile {}", slot + 1) } else { name };
                match self.store.save_profile(slot, &name) {
                    Ok(()) => { self.log(&format!("Saved profile slot {}", slot + 1)); (200, "-".into(), "{\"ok\":true}".into()) }
                    Err(e) => (400, "-".into(), format!("{{\"error\":{}}}", q(&e))),
                }
            }
            "profapply" => {
                let Ok(map) = parse_obj(&text) else { return (400, "-".into(), "{\"error\":\"bad json\"}".into()); };
                let slot: usize = g(&map, "slot").parse().unwrap_or(99);
                match self.store.apply_profile(slot) {
                    Ok(()) => {
                        self.log(&format!("Applied profile slot {}", slot + 1));
                        apply::apply_all(&self.store);
                        self.leds.invalidate();
                        self.leds.apply(&self.store);
                        (200, "-".into(), "{\"ok\":true}".into())
                    }
                    Err(e) => (400, "-".into(), format!("{{\"error\":{}}}", q(&e))),
                }
            }
            "profdel" => {
                let Ok(map) = parse_obj(&text) else { return (400, "-".into(), "{\"error\":\"bad json\"}".into()); };
                let slot: usize = g(&map, "slot").parse().unwrap_or(99);
                match self.store.delete_profile(slot) {
                    Ok(()) => (200, "-".into(), "{\"ok\":true}".into()),
                    Err(e) => (400, "-".into(), format!("{{\"error\":{}}}", q(&e))),
                }
            }
            "devices" => {
                let mut out = String::from("[");
                let leases = fs::read_to_string("/tmp/dhcp.leases").unwrap_or_default();
                let mut i = 0;
                for line in leases.lines() {
                    let p: Vec<&str> = line.split_whitespace().collect();
                    if p.len() >= 4 {
                        if i > 0 { out.push(','); }
                        i += 1;
                        out.push_str(&format!(
                            "{{\"mac\":{},\"ip\":{},\"ip6\":\"\",\"name\":{},\"on\":true,\"guest\":false,\"signal\":\"\"}}",
                            q(p[1]), q(p[2]), q(p[3])
                        ));
                    }
                }
                out.push(']');
                (200, "-".into(), out)
            }
            "log" => {
                let lines: Vec<String> = self.logs.iter().map(|s| q(s)).collect();
                (200, "-".into(), format!("[{}]", lines.join(",")))
            }
            "diag" => {
                let txt = format!(
                    "AX10 {VERSION}\nuptime: {}\n{}\n\n{}\n\n{}\n",
                    uptime_secs() as u64,
                    run("ifconfig", &[]),
                    run("wl", &["-i", "wl0", "status"]),
                    run("wl", &["-i", "wl1", "status"]),
                );
                (200, "-".into(), format!("{{\"text\":{}}}", q(&txt)))
            }
            "procs" => {
                let total_kb = meminfo_kb().0.max(1);
                let mut out = String::from("[");
                for (i, (pid, _name, cmd, rss_kb, state)) in procs_list().iter().enumerate() {
                    if i > 0 { out.push(','); }
                    let pct = ((*rss_kb as f64) * 100.0 / (total_kb as f64)) as u32;
                    let label = if cmd.is_empty() { _name } else { cmd };
                    out.push_str(&format!(
                        "{{\"pid\":{pid},\"name\":{},\"cmd\":{},\"rss\":{rss_kb},\"mem_pct\":{pct},\"state\":{}}}",
                        q(_name), q(label), q(state)
                    ));
                }
                out.push(']');
                (200, "-".into(), out)
            }
            "kill" => {
                let Ok(map) = parse_obj(&text) else { return (400, "-".into(), "{\"error\":\"bad json\"}".into()); };
                let pid_s = g(&map, "pid");
                let sig_s = g(&map, "sig");
                let Ok(pid) = pid_s.parse::<u32>() else {
                    return (400, "-".into(), "{\"error\":\"invalid pid\"}".into());
                };
                if pid <= 1 {
                    return (400, "-".into(), "{\"error\":\"cannot signal init\"}".into());
                }
                let sig = match sig_s.as_str() {
                    "1" | "9" | "15" => sig_s.as_str(),
                    _ => return (400, "-".into(), "{\"error\":\"unsupported signal\"}".into()),
                };
                let _ = run("kill", &[&format!("-{sig}"), &pid.to_string()]);
                (200, "-".into(), "{\"ok\":true}".into())
            }
            "svcs" => {
                let list: [(&str, bool, Option<u32>); 7] = [
                    ("dnsmasq", self.store.get("dns.ap") == "1" || self.store.get("sys.mode") == "router", pid_of("dnsmasq")),
                    ("ax10-dot", self.store.get("dns.mode") != "isp" && (self.store.get("dns.ap") == "1" || self.store.get("sys.mode") == "router"), pid_of("ax10-dot")),
                    ("dropbear", self.store.get("ssh.on") == "1", pid_of("dropbear")),
                    ("wireguard", self.store.get("wg.on") == "1", if wg_running() { Some(0) } else { None }),
                    ("usteer", self.store.get("wifi.usteer") == "1", if self.store.get("wifi.usteer") == "1" { Some(0) } else { None }),
                    ("adblock", self.store.get("dns.block") == "1", if self.store.get("dns.block") == "1" { Some(0) } else { None }),
                    ("crond", !self.store.get("cron.jobs").trim().is_empty(), pid_of("crond")),
                ];
                let mut out = String::from("[");
                for (i, (n, en, pid_opt)) in list.iter().enumerate() {
                    if i > 0 { out.push(','); }
                    let up = pid_opt.is_some();
                    let pid = pid_opt.unwrap_or(0);
                    out.push_str(&format!(
                        "{{\"name\":{},\"enabled\":{},\"running\":{},\"up\":{},\"pid\":{pid},\"starts\":0}}",
                        q(n), en, up, up
                    ));
                }
                out.push(']');
                (200, "-".into(), out)
            }
            "svcact" => {
                let Ok(map) = parse_obj(&text) else { return (400, "-".into(), "{\"error\":\"bad json\"}".into()); };
                let name = g(&map, "name");
                let act = g(&map, "act");
                let on = if act == "stop" || act == "disable" { "0" } else { "1" };
                match name.as_str() {
                    "dropbear" => {
                        self.store.set("ssh.on", on);
                        if on == "1" { apply::ensure_hostkey(&mut self.store); }
                        apply::apply_ssh(&self.store);
                    }
                    "wireguard" => { self.store.set("wg.on", on); apply::apply_wireguard(&self.store); }
                    "usteer" => { self.store.set("wifi.usteer", on); }
                    "adblock" => { self.store.set("dns.block", on); apply::apply_dns(&self.store); }
                    "ddns" => { self.store.set("ddns.on", on); }
                    "dnsmasq" | "ax10-dot" => {
                        if name == "dnsmasq" { self.store.set("dns.ap", on); }
                        apply::apply_dns(&self.store);
                    }
                    "crond" => { apply::apply_cron(&self.store); }
                    _ => {}
                }
                let _ = self.save_and_log("svcact");
                (200, "-".into(), "{\"ok\":true}".into())
            }
            "wol" => {
                let Ok(map) = parse_obj(&text) else { return (400, "-".into(), "{\"error\":\"bad json\"}".into()); };
                match send_wol(&g(&map, "mac")) {
                    Ok(()) => (200, "-".into(), "{\"ok\":true}".into()),
                    Err(e) => (400, "-".into(), format!("{{\"error\":{}}}", q(&e))),
                }
            }
            "ntpnow" => {
                let srvs = self.store.list_values("ntp.srv");
                let s = srvs.first().map(String::as_str).unwrap_or("0.pool.ntp.org");
                let _ = run("ntpd", &["-n", "-q", "-p", s]);
                (200, "-".into(), "{\"ok\":true}".into())
            }
            "ddnsnow" => {
                match apply::run_ddns(&self.store) {
                    Ok(r) => {
                        self.last_ddns = Some(Instant::now());
                        self.log(&format!("DDNS: {r}"));
                        (200, "-".into(), "{\"ok\":true}".into())
                    }
                    Err(e) => (400, "-".into(), format!("{{\"error\":{}}}", q(&e))),
                }
            }
            "dnsblocked" => {
                let mut counts: BTreeMap<String, u64> = BTreeMap::new();
                let mut order: Vec<String> = Vec::new();
                if let Ok(lg) = fs::read_to_string("/tmp/dnsmasq.log") {
                    for line in lg.lines().rev() {
                        if line.contains("config ") && line.contains(" is 0.0.0.0") {
                            let parts: Vec<&str> = line.split_whitespace().collect();
                            if let Some(pos) = parts.iter().position(|&x| x == "config") {
                                if let Some(dom) = parts.get(pos + 1) {
                                    let d = (*dom).to_string();
                                    let entry = counts.entry(d.clone()).or_insert(0);
                                    if *entry == 0 {
                                        if order.len() >= 50 { continue; }
                                        order.push(d);
                                    }
                                    *entry += 1;
                                }
                            }
                        }
                    }
                }
                let mut out = String::from("[");
                for (i, d) in order.iter().enumerate() {
                    if i > 0 { out.push(','); }
                    let c = counts.get(d).copied().unwrap_or(1);
                    out.push_str(&format!("{{\"domain\":{},\"count\":{c},\"ts\":0}}", q(d)));
                }
                out.push(']');
                (200, "-".into(), out)
            }
            "dnsallow" => {
                let Ok(map) = parse_obj(&text) else { return (400, "-".into(), "{\"error\":\"bad json\"}".into()); };
                let dom = g(&map, "domain");
                if self.store.push_list_unique("dns.allow", &dom, 64) {
                    let _ = self.save_and_log("dnsallow");
                    apply::apply_dns(&self.store);
                }
                (200, "-".into(), "{\"ok\":true}".into())
            }
            "wgkeygen" => {
                let (privk, pubk) = wg_genkeypair();
                self.store.set("wg.priv", &privk);
                self.store.set("wg.pub", &pubk);
                let _ = self.save_and_log("wgkeygen");
                (200, "-".into(), format!("{{\"pub\":{}}}", q(&pubk)))
            }
            "wgpeer" => {
                let Ok(map) = parse_obj(&text) else {
                    return (400, "-".into(), "{\"error\":\"bad json\"}".into());
                };
                if self.store.get("wg.on") != "1" {
                    return (400, "-".into(), "{\"error\":\"turn the WireGuard server on first\"}".into());
                }
                if self.store.get("wg.priv").is_empty() || self.store.get("wg.pub").is_empty() {
                    let (sk, sp) = wg_genkeypair();
                    if sk.is_empty() || sp.is_empty() {
                        return (500, "-".into(), "{\"error\":\"wg key generation failed\"}".into());
                    }
                    self.store.set("wg.priv", &sk);
                    self.store.set("wg.pub", &sp);
                }
                let raw_name = g(&map, "name");
                let name: String = raw_name
                    .chars()
                    .filter(|c| !matches!(c, '|' | '\r' | '\n'))
                    .take(32)
                    .collect();
                let name = if name.trim().is_empty() { "peer".into() } else { name.trim().to_string() };
                let split = g(&map, "split") == "1";

                let wg_addr = if !self.store.get("wg.ip").is_empty() {
                    self.store.get("wg.ip").to_string()
                } else {
                    "10.9.0.1/24".into()
                };
                let (srv_ip, srv_pfx) = apply::split_cidr(&wg_addr);
                let Some((net_prefix, srv_host_s)) = srv_ip.rsplit_once('.') else {
                    return (400, "-".into(), "{\"error\":\"invalid wg.ip subnet\"}".into());
                };
                let srv_host: u32 = srv_host_s.parse().unwrap_or(1);
                let mut used = vec![srv_host];
                for rec in self.store.list_values("wg.peer") {
                    let p: Vec<&str> = rec.split('|').collect();
                    if p.len() >= 5 {
                        if let Ok(h) = p[4].parse::<u32>() {
                            used.push(h);
                        }
                    }
                }
                let max_host = if srv_pfx >= 24 && srv_pfx < 31 {
                    ((1u32 << (32 - srv_pfx)) - 1).min(254)
                } else {
                    254
                };
                let Some(host) = (2..=max_host).find(|h| !used.contains(h)) else {
                    return (400, "-".into(), "{\"error\":\"the WireGuard network is full\"}".into());
                };
                let Some(slot) = (0..16).find(|i| self.store.get(&format!("wg.peer.{i}")).trim().is_empty()) else {
                    return (400, "-".into(), "{\"error\":\"at most 16 WireGuard devices\"}".into());
                };
                let (peer_priv, peer_pub) = wg_genkeypair();
                if peer_priv.is_empty() || peer_pub.is_empty() {
                    return (500, "-".into(), "{\"error\":\"wg peer key generation failed\"}".into());
                }
                let psk = run("/usr/bin/wg", &["genpsk"]).trim().to_string();
                self.store.set(&format!("wg.peer.{slot}"), &format!("1|{name}|{peer_pub}|{psk}|{host}"));
                let res = self.save_and_log("wgpeer");
                apply::apply_wireguard(&self.store);

                let (lan_ip, lan_pfx) = apply::split_cidr(self.store.get("lan.ip"));
                let endpoint_host = if !self.store.get("wg.host").is_empty() {
                    self.store.get("wg.host")
                } else if !lan_ip.is_empty() {
                    lan_ip
                } else {
                    "YOUR-ADDRESS"
                };
                let allowed = if split {
                    format!("{}, {}", ipv4_net_cidr(lan_ip, lan_pfx), ipv4_net_cidr(srv_ip, srv_pfx))
                } else {
                    "0.0.0.0/0, ::/0".into()
                };
                let srv_pub = self.store.get("wg.pub");
                let port = self.store.get("wg.port");
                let conf = format!(
                    "[Interface]\nPrivateKey = {peer_priv}\nAddress = {net_prefix}.{host}/32\nDNS = {srv_ip}\n\n[Peer]\nPublicKey = {srv_pub}\nPresharedKey = {psk}\nEndpoint = {endpoint_host}:{port}\nAllowedIPs = {allowed}\nPersistentKeepalive = 25\n"
                );
                self.log(&format!("Added WireGuard peer '{name}' ({net_prefix}.{host}/32)"));
                match res {
                    Ok(()) => (200, "-".into(), format!("{{\"conf\":{}}}", q(&conf))),
                    Err(e) => (200, "-".into(), format!("{{\"conf\":{},\"warn\":{}}}", q(&conf), q(&e))),
                }
            }
            "upload" => {
                match verify_bcmtag_image(body) {
                    Ok(info) => {
                        self.pending_fw = Some(body.to_vec());
                        self.log(&format!("Firmware verified: {info}"));
                        (200, "-".into(), format!(
                            "{{\"ok\":true,\"version\":{},\"signed\":false,\"info\":{}}}",
                            q(&info), q(&info)
                        ))
                    }
                    Err(e) => {
                        self.pending_fw = None;
                        (400, "-".into(), format!("{{\"error\":{}}}", q(&e)))
                    }
                }
            }
            "flash" => {
                let Ok(map) = parse_obj(&text) else {
                    return (400, "-".into(), "{\"error\":\"bad json\"}".into());
                };
                if !self.verify_admin_pw(&g(&map, "password")) {
                    return (403, "-".into(), "{\"error\":\"wrong admin password\"}".into());
                }
                let Some(fw) = self.pending_fw.take() else {
                    return (400, "-".into(), "{\"error\":\"no verified image uploaded\"}".into());
                };
                if let Err(e) = verify_bcmtag_image(&fw) {
                    return (400, "-".into(), format!("{{\"error\":{}}}", q(&e)));
                }
                if let Err(e) = fs::write("/tmp/fw_upgrade.bin", &fw) {
                    return (500, "-".into(), format!("{{\"error\":{}}}", q(&e.to_string())));
                }
                self.log("Flashing verified os-image via nvrammanager...");
                thread::spawn(|| {
                    thread::sleep(Duration::from_millis(500));
                    let ok = sys::run_ok("nvrammanager", &["-w", "/tmp/fw_upgrade.bin", "-p", "os-image"]);
                    if ok {
                        let _ = run("reboot", &[]);
                    } else {
                        let _ = fs::write("/dev/console", "FLASH ERROR: nvrammanager failed; aborting reboot\n");
                    }
                });
                (200, "-".into(), "{\"ok\":true}".into())
            }
            "backup" => {
                let Ok(map) = parse_obj(&text) else {
                    return (400, "-".into(), "{\"error\":\"bad json\"}".into());
                };
                let pw = g(&map, "password");
                if pw.len() < 8 {
                    return (400, "-".into(), "{\"error\":\"backup password must be >= 8 chars\"}".into());
                }
                let enc = encrypt_backup(&self.store.serialize(), &pw);
                (200, "-".into(), format!("{{\"data\":{}}}", q(&enc)))
            }
            "restore" => {
                let Ok(map) = parse_obj(&text) else {
                    return (400, "-".into(), "{\"error\":\"bad json\"}".into());
                };
                let pw = g(&map, "password");
                let data = g(&map, "data");
                let plain = match decrypt_backup(&data, &pw) {
                    Ok(p) => p,
                    Err(e) => return (400, "-".into(), format!("{{\"error\":{}}}", q(&e))),
                };
                let Some(body) = plain.strip_prefix(store::MAGIC) else {
                    return (400, "-".into(), "{\"error\":\"invalid backup format\"}".into());
                };
                for line in body.lines() {
                    if let Some((k, v)) = line.split_once('=') {
                        // Never overwrite auth credentials or device SSH host key from a backup file
                        if k.starts_with("admin.") || k == "ssh.hostkey" {
                            continue;
                        }
                        self.store.set(k, &store::unesc(v));
                    }
                }
                let res = self.save_and_log("restore");
                apply::apply_all(&self.store);
                self.leds.invalidate();
                self.leds.apply(&self.store);
                match res {
                    Ok(()) => (200, "-".into(), "{\"ok\":true}".into()),
                    Err(e) => (500, "-".into(), format!("{{\"error\":{}}}", q(&e))),
                }
            }
            "reboot" => {
                thread::spawn(|| {
                    thread::sleep(Duration::from_millis(400));
                    let _ = run("reboot", &[]);
                });
                (200, "-".into(), "{\"ok\":true}".into())
            }
            "factory" => {
                let Ok(map) = parse_obj(&text) else {
                    return (400, "-".into(), "{\"error\":\"bad json\"}".into());
                };
                if !self.verify_admin_pw(&g(&map, "password")) {
                    return (403, "-".into(), "{\"error\":\"wrong admin password\"}".into());
                }
                let _ = self.store.factory_reset();
                self.sessions.clear();
                thread::spawn(|| {
                    thread::sleep(Duration::from_millis(400));
                    let _ = run("reboot", &[]);
                });
                (200, "!".into(), "{\"ok\":true}".into())
            }
            "zram" => {
                let (disk_kb, used_kb, orig_b, compr_b, mem_b, algos) = zram_stats();
                (200, "-".into(), format!(
                    "{{\"active\":{},\"disk_kb\":{disk_kb},\"used_kb\":{used_kb},\"orig_b\":{orig_b},\"compr_b\":{compr_b},\"mem_b\":{mem_b},\"algos\":{}}}",
                    if disk_kb > 0 { "true" } else { "false" },
                    q(&algos),
                ))
            }
            "radio" => { apply::apply_wireless(&self.store); (200, "-".into(), "{\"ok\":true}".into()) }
            _ => (404, "-".into(), "{\"error\":\"not found\"}".into()),
        }
    }
}

fn q(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    json::quote(&mut o, s);
    o
}

fn parse_obj(s: &str) -> Result<BTreeMap<String, String>, ()> {
    let pairs = flat(s).ok_or(())?;
    Ok(pairs.into_iter().collect())
}

fn g(map: &BTreeMap<String, String>, k: &str) -> String {
    map.get(k).cloned().unwrap_or_default()
}

fn parse_cookie(headers: &str) -> String {
    for line in headers.lines() {
        if line.len() > 7 && line[..7].eq_ignore_ascii_case("cookie:") {
            for part in line[7..].split(';') {
                if let Some((k, v)) = part.trim().split_once('=') {
                    if k.trim() == "a8s" {
                        return v.trim().to_string();
                    }
                }
            }
        }
    }
    String::new()
}

fn send_resp(stream: &mut TcpStream, code: u16, ctype: &str, extra: &str, body: &[u8]) {
    let reason = match code { 200 => "OK", 400 => "Bad Request", 401 => "Unauthorized", 403 => "Forbidden", 404 => "Not Found", _ => "Error" };
    let hdr = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n{extra}\r\n",
        body.len()
    );
    let _ = stream.write_all(hdr.as_bytes());
    let _ = stream.write_all(body);
}

fn handle_client(mut stream: TcpStream, app: Arc<Mutex<App>>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
    let mut buf = Vec::with_capacity(8192);
    let mut tmp = [0u8; 4096];
    let hdr_end = loop {
        match stream.read(&mut tmp) {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                if buf.len() > 16384 { return; }
            }
        }
    };
    let headers = String::from_utf8_lossy(&buf[..hdr_end]).to_string();
    let mut lines = headers.lines();
    let req_line = lines.next().unwrap_or("");
    let mut rp = req_line.split_whitespace();
    let method = rp.next().unwrap_or("GET");
    let path = rp.next().unwrap_or("/").split('?').next().unwrap_or("/");

    let clen: usize = headers
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            if k.eq_ignore_ascii_case("content-length") { v.trim().parse().ok() } else { None }
        })
        .unwrap_or(0);
    if clen > 16 * 1024 * 1024 {
        send_resp(&mut stream, 400, "text/plain", "", b"too large");
        return;
    }
    let mut body = buf[hdr_end..].to_vec();
    while body.len() < clen {
        match stream.read(&mut tmp) {
            Ok(0) | Err(_) => return,
            Ok(n) => body.extend_from_slice(&tmp[..n]),
        }
    }
    body.truncate(clen);

    if method == "GET" {
        match path {
            "/" | "/index.html" => send_resp(&mut stream, 200, "text/html; charset=utf-8", "", INDEX_HTML),
            "/app.js" => send_resp(&mut stream, 200, "application/javascript", "Content-Encoding: gzip\r\n", APP_JS_GZ),
            "/app.css" => send_resp(&mut stream, 200, "text/css", "Content-Encoding: gzip\r\n", APP_CSS_GZ),
            "/icon.svg" => send_resp(&mut stream, 200, "image/svg+xml", "", ICON_SVG),
            _ => send_resp(&mut stream, 404, "text/plain", "", b"not found"),
        }
        return;
    }

    if let Some(cmd) = path.strip_prefix("/api/") {
        let has_csrf = headers.lines().any(|l| {
            l.split_once(':').is_some_and(|(k, v)| k.eq_ignore_ascii_case("x-a8") && v.trim() == "1")
        });
        if !has_csrf {
            send_resp(&mut stream, 403, "application/json", "", b"{\"error\":\"missing csrf header\"}");
            return;
        }
        let tok = parse_cookie(&headers);
        let (code, set_tok, resp) = {
            let mut a = app.lock().unwrap();
            a.handle_api(cmd, &body, &tok)
        };
        let extra = match set_tok.as_str() {
            "-" => String::new(),
            "!" => "Set-Cookie: a8s=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict\r\n".into(),
            t => format!("Set-Cookie: a8s={t}; Path=/; HttpOnly; SameSite=Strict\r\n"),
        };
        send_resp(&mut stream, code, "application/json", &extra, resp.as_bytes());
    } else {
        send_resp(&mut stream, 404, "text/plain", "", b"not found");
    }
}

fn main() {
    let store = Store::load();
    let mac = iface_mac("br-lan");
    let mut app = App {
        store,
        stats: Stats::new(),
        usteer: Usteer::new(mac),
        leds: LedCtrl::new(),
        sessions: BTreeMap::new(),
        logs: VecDeque::with_capacity(200),
        pending_fw: None,
        adblock_count: 0,
        dns_total: 0,
        dns_blocked: 0,
        last_adblock: None,
        last_ddns: None,
    };
    app.log(&format!("ax10 {VERSION} started (mode={})", app.store.get("sys.mode")));
    if app.store.is_setup() {
        if app.store.get("ssh.on") == "1" {
            apply::ensure_hostkey(&mut app.store);
        }
        apply::apply_all(&app.store);
    } else {
        // First boot: bring up LAN bridge & 5 Gigabit ports at default IP (192.168.0.1/24) + open firewall
        apply::apply_hostname_tz(&app.store);
        apply::apply_network(&app.store);
        apply::apply_firewall(&app.store);
        sys::apply_zram(&app.store);
        let _ = fs::write("/dev/console", format!("ax10 {VERSION}: first-boot UI ready at http://{}/\n", app.store.get("lan.ip")));
    }
    app.leds.apply(&app.store);

    let app = Arc::new(Mutex::new(app));
    let bg = Arc::clone(&app);
    thread::spawn(move || {
        let mut ticks: u32 = 0;
        loop {
            thread::sleep(Duration::from_secs(2));
            ticks = ticks.wrapping_add(1);
            let mut a = bg.lock().unwrap();
            let a_ref = &mut *a;
            a_ref.leds.apply(&a_ref.store);
            let uen = a.store.get("wifi.usteer") == "1";
            if uen {
                let s2 = a.store.get("wifi.ssid").to_string();
                let s5_raw = a.store.get("wifi.ssid5");
                let s5 = if s5_raw.is_empty() { s2.clone() } else { s5_raw.to_string() };
                let filter = if !s2.is_empty() { s2.clone() } else { s5.clone() };
                a.usteer.poll(Duration::from_secs(45), &filter);
                if a.usteer.send_due(Duration::from_secs(5)) {
                    let host = a.store.get("sys.name").to_string();
                    drop(a);
                    let mut nodes = Vec::new();
                    let now_i = Instant::now();
                    for (ifn, five, ssid) in [("wl1", false, s2), ("wl0", true, s5)] {
                        if let Some((bssid, ch, live)) = wl_radio_info(ifn) {
                            let oc = op_class(ch);
                            nodes.push((format!("{host}-{ifn}"), ssid, bssid, freq_mhz(ch), ch, oc, five, live));
                        }
                    }
                    let mut a2 = bg.lock().unwrap();
                    let local: Vec<LocalNode> = nodes
                        .into_iter()
                        .map(|(name, ssid, bssid, freq, channel, op_class_v, five, live)| {
                            let stas = a2.usteer.track_stas(&name, &live, now_i);
                            LocalNode {
                                nr_hex: build_nr_hex(bssid, op_class_v, channel, five),
                                name,
                                ssid,
                                bssid,
                                freq,
                                channel,
                                op_class: op_class_v,
                                max_assoc: 0,
                                stas,
                            }
                        })
                        .collect();
                    let bcast = std::net::Ipv4Addr::BROADCAST;
                    a2.usteer.broadcast(bcast, &local);
                    continue;
                }
            } else {
                a.usteer.stop();
            }
            if ticks % 3 != 0 {
                continue;
            }
            let mode = a.store.get("sys.mode").to_string();
            let iface = if mode == "router" { "eth0" } else { "br-lan" };
            a.stats.sample(iface);
            let (dt, db) = dns_log_counts();
            a.dns_total = dt;
            a.dns_blocked = db;

            // Daily Adblock sync
            if a.store.get("dns.block") == "1" {
                let due = a.last_adblock.map(|t| t.elapsed() >= Duration::from_secs(86400)).unwrap_or(true);
                if due {
                    a.last_adblock = Some(Instant::now());
                    let st_clone = Store { map: a.store.map.clone(), saved: a.store.saved };
                    drop(a);
                    let res = apply::update_adblock(&st_clone);
                    let mut a2 = bg.lock().unwrap();
                    match res {
                        Ok(n) => { a2.adblock_count = n; a2.log(&format!("Adblock updated: {n} domains")); }
                        Err(e) => a2.log(&format!("Adblock failed: {e}")),
                    }
                    continue;
                }
            }
            // Periodic DDNS
            if a.store.get("ddns.on") == "1" {
                let mins: u64 = a.store.get("ddns.int").parse().unwrap_or(30).clamp(5, 1440);
                let due = a.last_ddns.map(|t| t.elapsed() >= Duration::from_secs(mins * 60)).unwrap_or(true);
                if due {
                    a.last_ddns = Some(Instant::now());
                    let st_clone = Store { map: a.store.map.clone(), saved: a.store.saved };
                    drop(a);
                    let res = apply::run_ddns(&st_clone);
                    let mut a2 = bg.lock().unwrap();
                    match res {
                        Ok(r) => a2.log(&format!("DDNS ok: {r}")),
                        Err(e) => a2.log(&format!("DDNS err: {e}")),
                    }
                }
            }
        }
    });

    let listener = TcpListener::bind("0.0.0.0:80").expect("bind :80");
    for conn in listener.incoming().flatten() {
        let a = Arc::clone(&app);
        thread::spawn(move || handle_client(conn, a));
    }
}
