//! System telemetry, process list, services, WoL, LEDs, NTP, and bcmTag v7 firmware verification.
use crate::crypto::brcm_crc32;
use std::collections::VecDeque;
use std::fs;
use std::net::UdpSocket;
use std::process::Command;

pub struct Stats {
    prev_total: u64,
    prev_idle: u64,
    prev_rx: u64,
    prev_tx: u64,
    prev_t: f64,
    pub cpu_pct: u32,
    pub rx_bps: u64,
    pub tx_bps: u64,
    pub cpu_hist: VecDeque<u32>,
    pub rx_hist: VecDeque<u64>,
    pub tx_hist: VecDeque<u64>,
}

impl Stats {
    pub fn new() -> Self {
        Self {
            prev_total: 0,
            prev_idle: 0,
            prev_rx: 0,
            prev_tx: 0,
            prev_t: 0.0,
            cpu_pct: 0,
            rx_bps: 0,
            tx_bps: 0,
            cpu_hist: VecDeque::with_capacity(120),
            rx_hist: VecDeque::with_capacity(120),
            tx_hist: VecDeque::with_capacity(120),
        }
    }

    pub fn sample(&mut self, iface: &str) {
        if let Ok(s) = fs::read_to_string("/proc/stat") {
            if let Some(line) = s.lines().next() {
                let nums: Vec<u64> = line
                    .split_whitespace()
                    .skip(1)
                    .filter_map(|x| x.parse().ok())
                    .collect();
                if nums.len() >= 4 {
                    let idle = nums[3] + nums.get(4).copied().unwrap_or(0);
                    let total: u64 = nums.iter().sum();
                    if self.prev_total > 0 && total > self.prev_total {
                        let dt = total - self.prev_total;
                        let di = idle.saturating_sub(self.prev_idle);
                        self.cpu_pct = (((dt - di) * 100) / dt) as u32;
                    }
                    self.prev_total = total;
                    self.prev_idle = idle;
                }
            }
        }

        let now = uptime_secs();
        let (rx, tx) = net_bytes(iface);
        if self.prev_t > 0.0 && now > self.prev_t {
            let dt = now - self.prev_t;
            self.rx_bps = ((rx.saturating_sub(self.prev_rx)) as f64 / dt) as u64;
            self.tx_bps = ((tx.saturating_sub(self.prev_tx)) as f64 / dt) as u64;
        }
        self.prev_rx = rx;
        self.prev_tx = tx;
        self.prev_t = now;

        if self.cpu_hist.len() >= 120 { self.cpu_hist.pop_front(); }
        self.cpu_hist.push_back(self.cpu_pct);
        if self.rx_hist.len() >= 120 { self.rx_hist.pop_front(); }
        self.rx_hist.push_back(self.rx_bps);
        if self.tx_hist.len() >= 120 { self.tx_hist.pop_front(); }
        self.tx_hist.push_back(self.tx_bps);
    }
}

pub fn uptime_secs() -> f64 {
    fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse().ok())
        .unwrap_or(0.0)
}

pub fn loadavg() -> String {
    fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|s| s.split_whitespace().next().map(String::from))
        .unwrap_or_else(|| "0.00".into())
}

pub fn meminfo_kb() -> (u64, u64) {
    let Ok(s) = fs::read_to_string("/proc/meminfo") else { return (262144, 131072); };
    let mut total = 0u64;
    let mut avail = 0u64;
    let mut free = 0u64;
    let mut buf = 0u64;
    let mut cached = 0u64;
    for line in s.lines() {
        let mut it = line.split_whitespace();
        let k = it.next().unwrap_or("");
        let v: u64 = it.next().and_then(|x| x.parse().ok()).unwrap_or(0);
        match k {
            "MemTotal:" => total = v,
            "MemAvailable:" => avail = v,
            "MemFree:" => free = v,
            "Buffers:" => buf = v,
            "Cached:" => cached = v,
            _ => {}
        }
    }
    let a = if avail > 0 { avail } else { free + buf + cached };
    (total, a)
}

pub fn zram_stats() -> (u64, u64, u64, u64, u64, String) {
    let disk_b: u64 = fs::read_to_string("/sys/block/zram0/disksize")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    let algos = fs::read_to_string("/sys/block/zram0/comp_algorithm")
        .unwrap_or_default()
        .trim()
        .to_string();
    if disk_b == 0 {
        return (0, 0, 0, 0, 0, algos);
    }
    let used_kb: u64 = fs::read_to_string("/proc/swaps")
        .unwrap_or_default()
        .lines()
        .find(|l| l.starts_with("/dev/zram0"))
        .and_then(|l| l.split_whitespace().nth(3))
        .and_then(|x| x.parse().ok())
        .unwrap_or(0);
    let (orig_b, compr_b, mem_b) = if let Ok(mm) = fs::read_to_string("/sys/block/zram0/mm_stat") {
        let n: Vec<u64> = mm.split_whitespace().filter_map(|x| x.parse().ok()).collect();
        (
            n.first().copied().unwrap_or(0),
            n.get(1).copied().unwrap_or(0),
            n.get(2).copied().unwrap_or(0),
        )
    } else {
        let o = fs::read_to_string("/sys/block/zram0/orig_data_size").ok().and_then(|s| s.trim().parse().ok()).unwrap_or(0);
        let c = fs::read_to_string("/sys/block/zram0/compr_data_size").ok().and_then(|s| s.trim().parse().ok()).unwrap_or(0);
        let m = fs::read_to_string("/sys/block/zram0/mem_used_total").ok().and_then(|s| s.trim().parse().ok()).unwrap_or(0);
        (o, c, m)
    };
    (disk_b / 1024, used_kb, orig_b, compr_b, mem_b, algos)
}

pub fn zram_kb() -> (u64, u64) {
    let (d, u, _, _, _, _) = zram_stats();
    (d, u)
}

pub fn apply_zram(st: &crate::store::Store) {
    if !std::path::Path::new("/sys/block/zram0/disksize").exists() {
        return;
    }
    let mb: u64 = st.get("zram.size").parse().unwrap_or(64).min(128);
    let algo = match st.get("zram.algo") {
        "lzo" | "lzo-rle" | "lz4" => st.get("zram.algo"),
        _ => "lz4",
    };
    let cur_b: u64 = fs::read_to_string("/sys/block/zram0/disksize")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    let want_b = mb * 1024 * 1024;
    if cur_b == want_b && (want_b == 0 || fs::read_to_string("/proc/swaps").unwrap_or_default().contains("/dev/zram0")) {
        return;
    }
    let _ = run("swapoff", &["/dev/zram0"]);
    let _ = fs::write("/sys/block/zram0/reset", "1\n");
    if want_b == 0 {
        return;
    }
    let _ = fs::write("/sys/block/zram0/comp_algorithm", format!("{algo}\n"));
    let _ = fs::write("/sys/block/zram0/disksize", format!("{want_b}\n"));
    if run_ok("mkswap", &["/dev/zram0"]) {
        let _ = run("swapon", &["-p", "100", "/dev/zram0"]);
    }
}

pub fn net_bytes(iface: &str) -> (u64, u64) {
    let Ok(s) = fs::read_to_string("/proc/net/dev") else { return (0, 0); };
    let want = format!("{iface}:");
    for line in s.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix(&want) {
            let n: Vec<u64> = rest.split_whitespace().filter_map(|x| x.parse().ok()).collect();
            if n.len() >= 9 {
                return (n[0], n[8]);
            }
        }
    }
    (0, 0)
}

pub fn conntrack_count() -> u64 {
    fs::read_to_string("/proc/sys/net/netfilter/nf_conntrack_count")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0)
}

pub fn ports_info() -> Vec<(&'static str, bool, i32, bool)> {
    // Archer AX10 v2: eth0 = WAN, eth1 = LAN1 (closest to WAN) .. eth4 = LAN4
    let map = [
        ("WAN", "eth0"),
        ("LAN1", "eth1"),
        ("LAN2", "eth2"),
        ("LAN3", "eth3"),
        ("LAN4", "eth4"),
    ];
    let mut out = Vec::with_capacity(5);
    for (label, ifname) in map {
        let carrier = fs::read_to_string(format!("/sys/class/net/{ifname}/carrier"))
            .map(|s| s.trim() == "1")
            .unwrap_or(false);
        let speed = fs::read_to_string(format!("/sys/class/net/{ifname}/speed"))
            .ok()
            .and_then(|s| s.trim().parse::<i32>().ok())
            .unwrap_or(if carrier { 1000 } else { 0 });
        let full = fs::read_to_string(format!("/sys/class/net/{ifname}/duplex"))
            .map(|s| s.trim() == "full")
            .unwrap_or(carrier);
        out.push((label, carrier, speed, full));
    }
    out
}

pub fn run(prog: &str, args: &[&str]) -> String {
    Command::new(prog)
        .args(args)
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default()
}

pub fn run_ok(prog: &str, args: &[&str]) -> bool {
    Command::new(prog)
        .args(args)
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

pub fn pid_of(name: &str) -> Option<u32> {
    let out = run("pidof", &[name]);
    out.split_whitespace().next()?.parse().ok()
}

pub fn procs_list() -> Vec<(u32, String, String, u64, String)> {
    let mut out = Vec::new();
    let Ok(rd) = fs::read_dir("/proc") else { return out; };
    for e in rd.flatten() {
        let s = e.file_name().to_string_lossy().to_string();
        let Ok(pid) = s.parse::<u32>() else { continue; };
        let cmd = fs::read_to_string(format!("/proc/{pid}/cmdline"))
            .unwrap_or_default()
            .replace('\0', " ")
            .trim()
            .to_string();
        let name = fs::read_to_string(format!("/proc/{pid}/comm"))
            .unwrap_or_default()
            .trim()
            .to_string();
        if name.is_empty() {
            continue;
        }
        let mut rss_kb = 0u64;
        let mut state = String::new();
        if let Ok(status) = fs::read_to_string(format!("/proc/{pid}/status")) {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("VmRSS:") {
                    rss_kb = rest.split_whitespace().next().and_then(|x| x.parse().ok()).unwrap_or(0);
                } else if let Some(rest) = line.strip_prefix("State:") {
                    state = rest.trim().to_string();
                }
            }
        }
        out.push((pid, name, cmd, rss_kb, state));
    }
    out.sort_by_key(|x| x.0);
    out
}

pub fn send_wol(mac: &str) -> Result<(), String> {
    let clean: String = mac.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if clean.len() != 12 {
        return Err("invalid MAC address".into());
    }
    let mut m = [0u8; 6];
    for i in 0..6 {
        m[i] = u8::from_str_radix(&clean[2*i..2*i+2], 16).map_err(|_| "bad MAC")?;
    }
    let mut pkt = vec![0xffu8; 6];
    for _ in 0..16 {
        pkt.extend_from_slice(&m);
    }
    let sock = UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
    sock.set_broadcast(true).map_err(|e| e.to_string())?;
    sock.send_to(&pkt, "255.255.255.255:9").map_err(|e| e.to_string())?;
    Ok(())
}

fn write_led_raw(name: &str, on: bool) {
    let p = format!("/sys/class/leds/{name}/brightness");
    if std::path::Path::new(&p).exists() {
        // AX10 bcm63xx_led.c uses max_brightness=8 (0 = off, 8 = full on)
        let _ = fs::write(&p, if on { "8\n" } else { "0\n" });
    }
}

fn pulse_led(name: &str, ms: u32, invert: bool) {
    let bp = format!("/sys/class/leds/{name}/brightness");
    let tp = format!("/sys/class/leds/{name}/timer");
    if std::path::Path::new(&bp).exists() && std::path::Path::new(&tp).exists() {
        if invert {
            // OFF when idle: brief ON pulse, then bcm63xx_led.c timer turns LED back OFF after `ms`
            let _ = fs::write(&bp, "8\n");
            let _ = fs::write(&tp, format!("{ms} 0\n"));
        } else {
            // ON when idle: brief OFF pulse, then bcm63xx_led.c timer turns LED back ON after `ms`
            let _ = fs::write(&bp, "0\n");
            let _ = fs::write(&tp, format!("{ms} 1\n"));
        }
    }
}

fn iface_up(name: &str) -> bool {
    fs::read_to_string(format!("/sys/class/net/{name}/flags"))
        .ok()
        .and_then(|s| u32::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok())
        .map(|f| (f & 1) != 0)
        .unwrap_or(false)
}

fn carrier_up(name: &str) -> bool {
    fs::read_to_string(format!("/sys/class/net/{name}/carrier"))
        .map(|s| s.trim() == "1")
        .unwrap_or(false)
}

fn total_bytes(ifaces: &[&str]) -> u64 {
    ifaces.iter().map(|i| { let (r, t) = net_bytes(i); r.saturating_add(t) }).sum()
}

/// Cached front-panel LED controller for Archer AX10 v2.0/v2.8 (TP6750_AX1500V1).
/// Only writes sysfs when state changes (matching archer-c64-linux lamp() pattern),
/// and supports `activity` blinking via bcm63xx_led.c's hardware-free `timer` attribute.
pub struct LedCtrl {
    // 0: power, 1: wl2.4g, 2: wl5g, 3: lan, 4: internet:blue, 5: internet:org, 6: wps
    last: [Option<bool>; 7],
    prev_bytes: [u64; 4], // 0: wl1, 1: wl0, 2: lan(eth1..4), 3: wan(eth0)
}

impl LedCtrl {
    pub fn new() -> Self {
        Self { last: [None; 7], prev_bytes: [0; 4] }
    }

    fn set(&mut self, idx: usize, name: &str, on: bool) {
        if self.last[idx] == Some(on) {
            return;
        }
        write_led_raw(name, on);
        self.last[idx] = Some(on);
    }

    pub fn invalidate(&mut self) {
        self.last = [None; 7];
    }

    pub fn apply(&mut self, st: &crate::store::Store) {
        let master = st.get("led.on") != "0" && st.get("sys.led") != "0";
        if !master {
            let names = ["power", "wl2.4g", "wl5g", "lan", "internet:blue", "internet:org", "wps"];
            for (i, n) in names.iter().enumerate() {
                self.set(i, n, false);
            }
            return;
        }
        let ap = st.get("sys.mode") == "ap";
        let wan_link = carrier_up("eth0");
        let lan_any = ["eth1", "eth2", "eth3", "eth4"].iter().any(|i| carrier_up(i));
        let w2_up = iface_up("wl1");
        let w5_up = iface_up("wl0");

        let b_cur = [
            total_bytes(&["wl1"]),
            total_bytes(&["wl0"]),
            total_bytes(&["eth1", "eth2", "eth3", "eth4"]),
            total_bytes(&["eth0"]),
        ];
        let active = [
            self.prev_bytes[0] > 0 && b_cur[0] != self.prev_bytes[0],
            self.prev_bytes[1] > 0 && b_cur[1] != self.prev_bytes[1],
            self.prev_bytes[2] > 0 && b_cur[2] != self.prev_bytes[2],
            self.prev_bytes[3] > 0 && b_cur[3] != self.prev_bytes[3],
        ];
        self.prev_bytes = b_cur;

        let inv = st.get("led.act_inv") == "1";
        let pwr_on = match st.get("led.power") { "off" => false, _ => true };
        self.set(0, "power", pwr_on);
        let mut apply_one = |idx: usize, name: &str, key: &str, auto_val: bool, act_idx: usize| {
            match st.get(key) {
                "on" => self.set(idx, name, true),
                "off" => self.set(idx, name, false),
                "activity" if auto_val => {
                    if active[act_idx] {
                        pulse_led(name, 80, inv);
                        self.last[idx] = Some(!inv);
                    } else {
                        self.set(idx, name, !inv);
                    }
                }
                _ => self.set(idx, name, auto_val),
            }
        };
        apply_one(1, "wl2.4g", "led.wlan2g", w2_up, 0);
        apply_one(2, "wl5g", "led.wlan5g", w5_up, 1);
        apply_one(3, "lan", "led.lan", lan_any, 2);
        match st.get("led.wan") {
            "on" => {
                self.set(4, "internet:blue", true);
                self.set(5, "internet:org", false);
            }
            "off" => {
                self.set(4, "internet:blue", false);
                self.set(5, "internet:org", false);
            }
            "activity" => {
                if wan_link {
                    if active[3] {
                        pulse_led("internet:blue", 80, inv);
                        self.last[4] = Some(!inv);
                    } else {
                        self.set(4, "internet:blue", !inv);
                    }
                    self.set(5, "internet:org", false);
                } else {
                    self.set(4, "internet:blue", false);
                    self.set(5, "internet:org", !ap);
                }
            }
            _ => {
                self.set(4, "internet:blue", wan_link);
                self.set(5, "internet:org", !ap && !wan_link);
            }
        }
        // WPS stays off unless explicitly forced ON
        self.set(6, "wps", st.get("led.wps") == "on");
    }
}

pub fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = s.trim().split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut out = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        out[i] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(out)
}

pub fn iface_mac(name: &str) -> [u8; 6] {
    fs::read_to_string(format!("/sys/class/net/{name}/address"))
        .ok()
        .and_then(|s| parse_mac(&s))
        .unwrap_or([0; 6])
}

/// Query Broadcom `wl` for BSSID, channel, and connected stations + RSSI (for OpenWrt usteer).
pub fn wl_radio_info(ifname: &str) -> Option<([u8; 6], u32, Vec<([u8; 6], i32)>)> {
    if !iface_up(ifname) {
        return None;
    }
    let bssid_s = run("wl", &["-i", ifname, "bssid"]);
    let bssid = parse_mac(&bssid_s).unwrap_or_else(|| iface_mac(ifname));
    if bssid == [0; 6] {
        return None;
    }
    let ch_s = run("wl", &["-i", ifname, "chanspec"]);
    let ch: u32 = ch_s
        .split(|c: char| !c.is_ascii_digit())
        .find(|t| !t.is_empty())
        .and_then(|t| t.parse().ok())
        .unwrap_or(0);
    let mut stas = Vec::new();
    for line in run("wl", &["-i", ifname, "assoclist"]).lines() {
        if let Some(mstr) = line.split_whitespace().nth(1) {
            if let Some(mac) = parse_mac(mstr) {
                let rssi_s = run("wl", &["-i", ifname, "rssi", mstr]);
                let rssi: i32 = rssi_s.trim().parse().unwrap_or(-65);
                stas.push((mac, rssi));
            }
        }
    }
    Some((bssid, ch, stas))
}

/// Validate a Broadcom bcmTag v7 firmware image for Archer AX10 v2 (TP6750_AX1500V1).
pub fn verify_bcmtag_image(data: &[u8]) -> Result<String, String> {
    const TAG_LEN: usize = 256;
    const MAX_IMAGE: usize = 0xEC0000; // os-image partition = 14.75 MB
    if data.len() <= TAG_LEN || data.len() > MAX_IMAGE {
        return Err(format!("invalid size {} (max {MAX_IMAGE})", data.len()));
    }
    let tag = &data[..TAG_LEN];
    let cstr = |s: &[u8]| -> String {
        let end = s.iter().position(|&b| b == 0).unwrap_or(s.len());
        String::from_utf8_lossy(&s[..end]).to_string()
    };
    let ver = cstr(&tag[0x00..0x04]);
    let chip = cstr(&tag[0x26..0x2C]);
    let board = cstr(&tag[0x2C..0x3C]);
    if ver != "7" { return Err(format!("unexpected tag version '{ver}'")); }
    if chip != "63178" { return Err(format!("wrong chip '{chip}' (expected 63178)")); }
    if board != "TP6750_AX1500V1" {
        return Err(format!("wrong board '{board}' (expected TP6750_AX1500V1)"));
    }
    let total_len: usize = cstr(&tag[0x3E..0x48]).parse().map_err(|_| "bad total_len")?;
    let rlen: usize = cstr(&tag[0x6A..0x74]).parse().map_err(|_| "bad rootfs_len")?;
    let klen: usize = cstr(&tag[0x80..0x8A]).parse().map_err(|_| "bad kernel_len")?;
    let dlen: usize = cstr(&tag[0xBA..0xC4]).parse().map_err(|_| "bad dtb_len")?;
    if TAG_LEN + total_len > data.len() || rlen + klen + dlen != total_len {
        return Err("image length mismatch".into());
    }
    let u32le = |off: usize| u32::from_le_bytes([tag[off], tag[off+1], tag[off+2], tag[off+3]]);
    if brcm_crc32(&tag[..0xEC]) != u32le(0xEC) {
        return Err("header CRC32 mismatch".into());
    }
    let payload = &data[TAG_LEN..TAG_LEN + total_len];
    if brcm_crc32(payload) != u32le(0xD8) { return Err("image CRC32 mismatch".into()); }
    if brcm_crc32(&payload[..rlen]) != u32le(0xDC) { return Err("rootfs CRC32 mismatch".into()); }
    if brcm_crc32(&payload[rlen..rlen+klen]) != u32le(0xE0) { return Err("kernel CRC32 mismatch".into()); }
    if brcm_crc32(&payload[rlen+klen..total_len]) != u32le(0xE4) { return Err("DTB CRC32 mismatch".into()); }
    Ok(format!("board={board} chip={chip} rootfs={rlen} kernel={klen} dtb={dlen} total={total_len}"))
}
