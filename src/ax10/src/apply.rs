//! Apply config to AX10 v2 Linux 4.1.52 + Broadcom stack (ap / router / extender, IPv6, PPPoE,
//! iptables, wl/hostapd/wpa_supplicant, wireguard-go + wg, dnsmasq + Adblock, dropbear, cron, DDNS).
use crate::store::Store;
use crate::sys::{run, run_ok};
use std::fs;
use std::process::Command;

pub fn apply_all(st: &Store) {
    apply_hostname_tz(st);
    apply_network(st);
    apply_firewall(st);
    apply_dns(st);
    apply_wireless(st);
    apply_wireguard(st);
    apply_cron(st);
    crate::sys::apply_zram(st);
    crate::sys::apply_leds(st);
    apply_ssh(st);
}

pub fn apply_hostname_tz(st: &Store) {
    let h = st.get("sys.name");
    if !h.is_empty() {
        let _ = fs::write("/proc/sys/kernel/hostname", format!("{h}\n"));
    }
    let tz = st.get("sys.tz");
    if !tz.is_empty() {
        let _ = fs::write("/tmp/TZ", format!("{tz}\n"));
    }
}

fn seed_entropy() {
    use std::io::Read;
    use std::os::unix::io::AsRawFd;
    use std::time::Instant;
    let avail: u32 = fs::read_to_string("/proc/sys/kernel/random/entropy_avail")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    if avail >= 256 {
        return;
    }
    // Mix boot-time proc state + high-res timing jitter into input_pool (urngd-style)
    let mut raw = Vec::with_capacity(2048);
    for p in ["/proc/interrupts", "/proc/stat", "/proc/uptime", "/proc/meminfo", "/proc/net/dev"] {
        if let Ok(b) = fs::read(p) {
            raw.extend_from_slice(&b);
        }
    }
    let t0 = Instant::now();
    for i in 0..128u32 {
        let _ = fs::read_to_string("/proc/uptime");
        let ns = t0.elapsed().as_nanos() as u64;
        raw.extend_from_slice(&ns.to_le_bytes());
        raw.extend_from_slice(&i.to_le_bytes());
    }
    let mut pool = [0u8; 64];
    let h1 = crate::crypto::sha256(&raw);
    pool[..32].copy_from_slice(&h1);
    raw.extend_from_slice(&h1);
    let h2 = crate::crypto::sha256(&raw);
    pool[32..].copy_from_slice(&h2);
    // struct rand_pool_info { int entropy_count; int buf_size; u8 buf[64]; }
    #[repr(C)]
    struct RandPoolInfo {
        entropy_count: i32,
        buf_size: i32,
        buf: [u8; 64],
    }
    const RNDADDENTROPY: usize = 0x4008_5203;
    extern "C" {
        fn ioctl(fd: i32, req: usize, ...) -> i32;
    }
    if let Ok(f) = fs::OpenOptions::new().write(true).read(true).open("/dev/urandom") {
        let info = RandPoolInfo {
            entropy_count: 384,
            buf_size: 64,
            buf: pool,
        };
        unsafe {
            let _ = ioctl(f.as_raw_fd(), RNDADDENTROPY, &info);
        }
        // Pull >128 bits so nonblocking_pool.initialized flips to 1 immediately
        let mut sink = [0u8; 64];
        let _ = (&f).read(&mut sink);
    }
}

const HOSTKEY_PATH: &str = "/run/dropbear_ed25519_host_key";

pub fn ensure_hostkey(st: &mut Store) {
    let _ = fs::create_dir_all("/run");
    let _ = run("chmod", &["700", "/run"]);
    let saved = st.get("ssh.hostkey").to_string();
    if !saved.is_empty() {
        if let Some(bytes) = crate::crypto::unhex(&saved) {
            if fs::write(HOSTKEY_PATH, &bytes).is_ok() {
                let _ = run("chmod", &["600", HOSTKEY_PATH]);
                let _ = fs::write("/dev/console", "SSH: restored persistent ed25519 host key\n");
                return;
            }
        }
    }
    seed_entropy();
    if !std::path::Path::new(HOSTKEY_PATH).exists() {
        let _ = run("dropbearkey", &["-t", "ed25519", "-f", HOSTKEY_PATH]);
    }
    let _ = run("chmod", &["600", HOSTKEY_PATH]);
    if let Ok(bytes) = fs::read(HOSTKEY_PATH) {
        if !bytes.is_empty() {
            st.set("ssh.hostkey", &crate::crypto::hex(&bytes));
            let _ = st.save();
            let _ = fs::write("/dev/console", "SSH: generated & persisted ed25519 host key\n");
        }
    }
}

pub fn apply_ssh(st: &Store) {
    let dir = "/run";
    let _ = fs::create_dir_all(dir);
    let _ = run("chmod", &["700", dir]);
    // Restore persisted host key if missing (e.g. after manual cleanup)
    if !std::path::Path::new(HOSTKEY_PATH).exists() {
        if let Some(bytes) = crate::crypto::unhex(st.get("ssh.hostkey")) {
            if !bytes.is_empty() && fs::write(HOSTKEY_PATH, &bytes).is_ok() {
                let _ = run("chmod", &["600", HOSTKEY_PATH]);
            }
        }
    }
    let mut keys: Vec<String> = Vec::new();
    for (k, v) in &st.map {
        if (k == "ssh.keys" || k.starts_with("ssh.key.")) && !v.trim().is_empty() {
            for line in v.lines() {
                let t = line.trim();
                if !t.is_empty() && !keys.iter().any(|x| x == t) {
                    keys.push(t.to_string());
                }
            }
        }
    }
    let ak = format!("{dir}/authorized_keys");
    let _ = fs::write(&ak, format!("{}\n", keys.join("\n")));
    let _ = run("chmod", &["600", &ak]);
    let _ = fs::write("/dev/console", format!("SSH: loaded {} authorized key(s)\n", keys.len()));
    let _ = run("killall", &["dropbear"]);
    if st.get("ssh.on") == "1" {
        seed_entropy();
        let mut args = if std::path::Path::new(HOSTKEY_PATH).exists() {
            vec!["-r", HOSTKEY_PATH, "-D", dir, "-p", "22"]
        } else {
            vec!["-R", "-D", dir, "-p", "22"]
        };
        if st.get("ssh.pwauth") == "0" {
            args.push("-s");
        }
        let _ = Command::new("dropbear").args(&args).spawn();
    }
}

fn split_cidr(s: &str) -> (&str, u32) {
    if let Some((ip, p)) = s.split_once('/') {
        (ip.trim(), p.trim().parse().unwrap_or(24))
    } else {
        (s.trim(), 24)
    }
}

fn prefix_to_mask(p: u32) -> String {
    let mask: u32 = if p == 0 { 0 } else { !0u32 << (32 - p.min(32)) };
    format!("{}.{}.{}.{}", (mask>>24)&255, (mask>>16)&255, (mask>>8)&255, mask&255)
}

pub fn apply_network(st: &Store) {
    let mode = st.get("sys.mode");
    let (lan_ip, lan_pfx) = split_cidr(st.get("lan.ip"));
    let lan_mask = prefix_to_mask(lan_pfx);
    let lan_gw = st.get("lan.gw");

    let _ = run("killall", &["udhcpc", "pppd"]);

    // Power up all 5 Gigabit PHYs on BCM6750 switch & ensure valid MACs (stock driver starts ethX at 00:00:00:00:00:00)
    let _ = run("ethswctl", &["-c", "powerset-enable", "-v", "1"]);
    let raw_mac = run("getfirm", &["MAC"]).trim().replace('-', ":");
    let base_mac = if raw_mac.len() == 17 { raw_mac } else { "02:aa:10:00:00:01".into() };
    let mac_prefix = base_mac.rsplit_once(':').map(|(p, _)| p.to_string()).unwrap_or_else(|| "02:aa:10:00:00".into());

    // Ensure br-lan exists with non-zero MAC & flush iptables so AP/first-boot is always reachable
    let _ = run("brctl", &["addbr", "br-lan"]);
    let _ = run("ifconfig", &["br-lan", "hw", "ether", &base_mac]);
    for (idx, p) in ["eth0", "eth1", "eth2", "eth3", "eth4"].iter().enumerate() {
        let pmac = format!("{mac_prefix}:{:02x}", (idx + 0x10) & 0xff);
        let _ = run("ifconfig", &[p, "down"]);
        let _ = run("ifconfig", &[p, "hw", "ether", &pmac]);
        let _ = run("ifconfig", &[p, "0.0.0.0", "up"]);
        if *p != "eth0" {
            let _ = run("brctl", &["addif", "br-lan", p]);
        }
    }

    if mode == "ap" {
        let _ = run("ethswctl", &["-c", "wan", "-o", "disable", "-i", "eth0"]);
        let _ = run("brctl", &["addif", "br-lan", "eth0"]);
        let _ = fs::write("/proc/sys/net/ipv4/ip_forward", "0\n");
    } else if mode == "router" {
        let _ = run("brctl", &["delif", "br-lan", "eth0"]);
        let _ = run("ethswctl", &["-c", "wan", "-o", "enable", "-i", "eth0"]);
        let _ = fs::write("/proc/sys/net/ipv4/ip_forward", "1\n");
        let _ = fs::write("/proc/sys/net/ipv6/conf/all/forwarding",
            if st.get("wan.ipv6") == "1" { "1\n" } else { "0\n" });
    } else {
        // extender mode: all Ethernet ports bridged to br-lan, uplink is wireless STA
        let _ = run("ethswctl", &["-c", "wan", "-o", "disable", "-i", "eth0"]);
        let _ = run("brctl", &["addif", "br-lan", "eth0"]);
        let _ = fs::write("/proc/sys/net/ipv4/ip_forward", "1\n");
    }

    // Add LAN MAC to RoboSwitch ARL (CPU IMP port 8) so unicast ARP/TCP always reach Linux br-lan
    let arl_mac = base_mac.replace(':', "");
    let _ = run("ethswctl", &["-c", "arlflush"]);
    let _ = run("ethswctl", &["-c", "arl", "-m", &arl_mac, "-x", "0xc008", "-n", "0"]);

    if !lan_ip.is_empty() {
        let _ = run("ifconfig", &["br-lan", lan_ip, "netmask", &lan_mask, "up"]);
    }
    if mode == "ap" && !lan_gw.is_empty() {
        let _ = run("route", &["del", "default"]);
        let _ = run("route", &["add", "default", "gw", lan_gw, "dev", "br-lan"]);
    }

    // IPv6 toggle
    let v6 = if st.get("lan.ipv6") == "1" { "0\n" } else { "1\n" };
    let _ = fs::write("/proc/sys/net/ipv6/conf/all/disable_ipv6", v6);

    // WAN setup (Router mode)
    if mode == "router" {
        match st.get("wan.proto") {
            "static" => {
                let (wip, wpfx) = split_cidr(st.get("wan.ip"));
                let wmask = prefix_to_mask(wpfx);
                let _ = run("ifconfig", &["eth0", wip, "netmask", &wmask, "up"]);
                let wgw = st.get("wan.gw");
                if !wgw.is_empty() {
                    let _ = run("route", &["del", "default"]);
                    let _ = run("route", &["add", "default", "gw", wgw, "dev", "eth0"]);
                }
            }
            "pppoe" => {
                let user = st.get("wan.ppp_user");
                let pass = st.get("wan.ppp_pass");
                let _ = fs::create_dir_all("/tmp/ppp");
                let opts = format!(
                    "plugin rp-pppoe.so eth0\nnoipdefault\ndefaultroute\nreplacedefaultroute\nusepeerdns\npersist\nmaxfail 0\nuser \"{}\"\npassword \"{}\"\n",
                    user.replace('"', ""), pass.replace('"', "")
                );
                let _ = fs::write("/tmp/ppp/options.ax10", opts);
                if st.get("wan.ipv6") == "1" {
                    let _ = fs::write("/tmp/ppp/options.ax10",
                        format!("{}\n+ipv6\nipv6cp-use-ipaddr\n", fs::read_to_string("/tmp/ppp/options.ax10").unwrap_or_default()));
                }
                let _ = Command::new("pppd").args(["file", "/tmp/ppp/options.ax10"]).spawn();
            }
            _ => {
                let _ = Command::new("udhcpc").args(["-i", "eth0", "-b", "-p", "/var/run/udhcpc-eth0.pid"]).spawn();
            }
        }
    }
}

pub fn apply_firewall(st: &Store) {
    let mode = st.get("sys.mode");
    // Flush cleanly
    for tbl in ["filter", "nat"] {
        let _ = run("iptables", &["-t", tbl, "-F"]);
        let _ = run("iptables", &["-t", tbl, "-X"]);
    }
    let _ = run("iptables", &["-P", "INPUT", "ACCEPT"]);
    let _ = run("iptables", &["-P", "FORWARD", "ACCEPT"]);
    let _ = run("iptables", &["-P", "OUTPUT", "ACCEPT"]);

    if mode == "router" {
        let wan_if = if st.get("wan.proto") == "pppoe" { "ppp0" } else { "eth0" };
        let _ = run("iptables", &["-P", "INPUT", "DROP"]);
        let _ = run("iptables", &["-A", "INPUT", "-i", "lo", "-j", "ACCEPT"]);
        let _ = run("iptables", &["-A", "INPUT", "-i", "br-lan", "-j", "ACCEPT"]);
        let _ = run("iptables", &["-A", "INPUT", "-i", "wg0", "-j", "ACCEPT"]);
        let _ = run("iptables", &["-A", "INPUT", "-m", "state", "--state", "ESTABLISHED,RELATED", "-j", "ACCEPT"]);
        let _ = run("iptables", &["-A", "INPUT", "-p", "icmp", "-j", "ACCEPT"]);
        if st.get("wg.on") == "1" {
            let port = st.get("wg.port");
            if !port.is_empty() {
                let _ = run("iptables", &["-A", "INPUT", "-p", "udp", "--dport", port, "-j", "ACCEPT"]);
            }
        }
        let _ = run("iptables", &["-t", "nat", "-A", "POSTROUTING", "-o", wan_if, "-j", "MASQUERADE"]);
        let _ = run("iptables", &["-A", "FORWARD", "-i", "br-lan", "-o", wan_if, "-j", "ACCEPT"]);
        let _ = run("iptables", &["-A", "FORWARD", "-i", "wg0", "-j", "ACCEPT"]);
        let _ = run("iptables", &["-A", "FORWARD", "-o", "wg0", "-j", "ACCEPT"]);
        let _ = run("iptables", &["-A", "FORWARD", "-m", "state", "--state", "ESTABLISHED,RELATED", "-j", "ACCEPT"]);
        let _ = run("iptables", &["-A", "FORWARD", "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"]);

        if st.get("dns.intercept") == "1" {
            let _ = run("iptables", &["-t", "nat", "-A", "PREROUTING", "-i", "br-lan", "-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", "53"]);
            let _ = run("iptables", &["-t", "nat", "-A", "PREROUTING", "-i", "br-lan", "-p", "tcp", "--dport", "53", "-j", "REDIRECT", "--to-ports", "53"]);
        }

        // IPv6 firewall
        let _ = run("ip6tables", &["-F"]);
        if st.get("wan.ipv6") == "1" {
            let _ = run("ip6tables", &["-P", "INPUT", "DROP"]);
            let _ = run("ip6tables", &["-A", "INPUT", "-i", "lo", "-j", "ACCEPT"]);
            let _ = run("ip6tables", &["-A", "INPUT", "-i", "br-lan", "-j", "ACCEPT"]);
            let _ = run("ip6tables", &["-A", "INPUT", "-m", "state", "--state", "ESTABLISHED,RELATED", "-j", "ACCEPT"]);
            let _ = run("ip6tables", &["-A", "INPUT", "-p", "ipv6-icmp", "-j", "ACCEPT"]);
            let _ = run("ip6tables", &["-A", "INPUT", "-p", "udp", "--dport", "546", "-j", "ACCEPT"]);
        }
    }
}

pub fn apply_dns(st: &Store) {
    let _ = run("killall", &["dnsmasq"]);
    let mode = st.get("sys.mode");
    let need_dns = mode == "router" || st.get("dns.ap") == "1" || st.get("lan.dhcp") == "1";
    if !need_dns {
        return;
    }
    let mut conf = String::from(
        "no-resolv\nbind-dynamic\ninterface=br-lan\ncache-size=1000\nlog-queries=extra\nlog-facility=/tmp/dnsmasq.log\n"
    );
    let up = match st.get("dns.up") {
        "quad9" => &["9.9.9.9", "149.112.112.112"][..],
        "google" => &["8.8.8.8", "8.8.4.4"][..],
        _ => &["1.1.1.1", "1.0.0.1"][..],
    };
    for s in up {
        conf.push_str(&format!("server={s}\n"));
    }
    if st.get("lan.dhcp") == "1" || mode == "router" {
        let (ip, _) = split_cidr(st.get("lan.ip"));
        if let Some((prefix, _)) = ip.rsplit_once('.') {
            conf.push_str(&format!("dhcp-range={prefix}.100,{prefix}.249,12h\n"));
            conf.push_str(&format!("dhcp-option=3,{ip}\ndhcp-option=6,{ip}\n"));
        }
        // Static leases: lines of "mac,ip,name"
        for line in st.get("lan.leases").lines() {
            let t = line.trim();
            if !t.is_empty() && !t.starts_with('#') {
                conf.push_str(&format!("dhcp-host={t}\n"));
            }
        }
        if st.get("lan.ipv6") == "1" {
            conf.push_str("enable-ra\ndhcp-range=::,constructor:br-lan,ra-stateless,12h\n");
        }
    }
    if st.get("dns.adblock") == "1" {
        let mut bl = String::new();
        for line in st.get("dns.black").lines() {
            let d = line.trim();
            if !d.is_empty() && !d.starts_with('#') {
                bl.push_str(&format!("address=/{d}/0.0.0.0\n"));
            }
        }
        let white: Vec<&str> = st.get("dns.white").lines().map(str::trim).filter(|s| !s.is_empty()).collect();
        if let Ok(cached) = fs::read_to_string("/tmp/ax10_adblock.list") {
            for d in cached.lines() {
                if !white.contains(&d) {
                    bl.push_str(&format!("address=/{d}/0.0.0.0\n"));
                }
            }
        }
        let _ = fs::write("/tmp/ax10_adblock.conf", bl);
        conf.push_str("conf-file=/tmp/ax10_adblock.conf\n");
    }
    let _ = fs::write("/tmp/dnsmasq.conf", conf);
    let _ = Command::new("dnsmasq").args(["-C", "/tmp/dnsmasq.conf"]).spawn();
}

pub fn apply_wireless(st: &Store) {
    // Configure Broadcom country code + TX power + basic wl params cleanly
    let country = st.get("wifi.country");
    let mode = st.get("sys.mode");
    if !country.is_empty() {
        for iface in ["wl0", "wl1"] {
            let _ = run("wl", &["-i", iface, "country", country]);
        }
    }
    // Map radio indices (wl0 = 5G or 2.4G depending on driver probe — inspect `wl revinfo` at runtime)
    for (iface, pfx) in [("wl0", "wifi.5"), ("wl1", "wifi.2")] {
        let on = st.get(&format!("{pfx}.on")) != "0";
        let txpwr: i32 = st.get(&format!("{pfx}.txpwr")).parse().unwrap_or(100).clamp(10, 100);
        let _ = run("wl", &["-i", iface, if on { "up" } else { "down" }]);
        if on {
            let _ = run("wl", &["-i", iface, "txpwr1", "-p", &txpwr.to_string()]);
            // 802.11v WNM / 802.11k RRM
            let roam = st.get("wifi.roam") == "1";
            let _ = run("wl", &["-i", iface, "wnm", if roam { "1" } else { "0" }]);
        }
    }
    // Wireless Extender mode: configure wpa_supplicant STA profile
    if mode == "extender" {
        let ssid = st.get("ext.ssid");
        let key = st.get("ext.key");
        let sta_if = if st.get("ext.band") == "2" { "wl1.1" } else { "wl0.1" };
        if !ssid.is_empty() {
            let wpa_conf = if key.is_empty() {
                format!("network={{\n  ssid=\"{ssid}\"\n  key_mgmt=NONE\n}}\n")
            } else {
                format!("network={{\n  ssid=\"{ssid}\"\n  psk=\"{key}\"\n  key_mgmt=WPA-PSK\n  pairwise=CCMP\n}}\n")
            };
            let _ = fs::write("/tmp/wpa_ext.conf", wpa_conf);
            let _ = run("killall", &["wpa_supplicant"]);
            let _ = Command::new("wpa_supplicant")
                .args(["-B", "-i", sta_if, "-c", "/tmp/wpa_ext.conf", "-b", "br-lan"])
                .spawn();
        }
    } else {
        let _ = run("killall", &["wpa_supplicant"]);
    }
    // Persist nvram SSIDs if nvram helper is present
    if !run_ok("which", &["nvram"]) {
        return;
    }
    let _ = run("nvram", &["set", &format!("wl1_ssid={}", st.get("wifi.2.ssid"))]);
    let _ = run("nvram", &["set", &format!("wl0_ssid={}", st.get("wifi.5.ssid"))]);
    let _ = run("nvram", &["set", &format!("wl1_wpa_psk={}", st.get("wifi.2.key"))]);
    let _ = run("nvram", &["set", &format!("wl0_wpa_psk={}", st.get("wifi.5.key"))]);
    let _ = run("nvram", &["commit"]);
}

pub fn apply_wireguard(st: &Store) {
    let _ = run("/usr/sbin/ip", &["link", "del", "dev", "wg0"]);
    let _ = run("killall", &["wireguard-go"]);
    if st.get("wg.on") != "1" || st.get("wg.priv").is_empty() {
        return;
    }
    // Prefer in-kernel wireguard.ko (fast, zero userspace RAM); fall back to wireguard-go if present
    if !std::path::Path::new("/sys/module/wireguard").exists() {
        for m in &[
            "/lib/modules/4.1.52/kernel/udp_tunnel.ko",
            "/lib/modules/4.1.52/kernel/ip6_udp_tunnel.ko",
            "/lib/modules/4.1.52/kernel/wireguard.ko",
        ] {
            if std::path::Path::new(m).exists() {
                let _ = run("insmod", &[m]);
            }
        }
    }
    let _ = run("/usr/sbin/ip", &["link", "add", "dev", "wg0", "type", "wireguard"]);
    if !std::path::Path::new("/sys/class/net/wg0").exists()
        && std::path::Path::new("/usr/bin/wireguard-go").exists()
    {
        let _ = fs::create_dir_all("/dev/net");
        if !std::path::Path::new("/dev/net/tun").exists() {
            let _ = run("mknod", &["/dev/net/tun", "c", "10", "200"]);
        }
        let _ = Command::new("/usr/bin/wireguard-go")
            .env("WG_QUICK_USERSPACE_IMPLEMENTATION", "wireguard-go")
            .args(["wg0"])
            .spawn();
        std::thread::sleep(std::time::Duration::from_millis(400));
    }
    let addr = st.get("wg.addr");
    if !addr.is_empty() {
        let (ip, pfx) = split_cidr(addr);
        let _ = run("ifconfig", &["wg0", ip, "netmask", &prefix_to_mask(pfx), "up"]);
    }
    let mut cfg = format!(
        "[Interface]\nPrivateKey = {}\nListenPort = {}\n\n",
        st.get("wg.priv"), st.get("wg.port")
    );
    cfg.push_str(st.get("wg.peers"));
    let _ = fs::write("/tmp/wg0.conf", cfg);
    let _ = run("/usr/bin/wg", &["setconf", "wg0", "/tmp/wg0.conf"]);
}

pub fn apply_cron(st: &Store) {
    let jobs = st.get("cron.jobs");
    let _ = fs::create_dir_all("/tmp/crontabs");
    let _ = fs::write("/tmp/crontabs/root", format!("{jobs}\n"));
    let _ = run("killall", &["crond"]);
    if !jobs.trim().is_empty() {
        let _ = Command::new("crond").args(["-c", "/tmp/crontabs"]).spawn();
    }
}

pub fn update_adblock(st: &Store) -> Result<usize, String> {
    let mut domains = std::collections::BTreeSet::new();
    for url in st.get("dns.urls").lines() {
        let u = url.trim();
        if !u.starts_with("https://") && !u.starts_with("http://") {
            continue;
        }
        let body = run("wget", &["-q", "-T", "15", "-O", "-", u]);
        for line in body.lines() {
            let l = line.trim();
            if l.is_empty() || l.starts_with('#') || l.starts_with('!') || l.starts_with('[') {
                continue;
            }
            if let Some(rest) = l.strip_prefix("||") {
                if let Some((dom, _)) = rest.split_once('^') {
                    if is_domain(dom) { domains.insert(dom.to_ascii_lowercase()); }
                }
            } else if l.starts_with("0.0.0.0 ") || l.starts_with("127.0.0.1 ") {
                if let Some(dom) = l.split_whitespace().nth(1) {
                    if dom != "localhost" && is_domain(dom) { domains.insert(dom.to_ascii_lowercase()); }
                }
            } else if is_domain(l) {
                domains.insert(l.to_ascii_lowercase());
            }
            if domains.len() >= 100_000 { break; }
        }
    }
    let out: String = domains.iter().map(|d| format!("{d}\n")).collect();
    fs::write("/tmp/ax10_adblock.list", out).map_err(|e| e.to_string())?;
    apply_dns(st);
    Ok(domains.len())
}

fn is_domain(s: &str) -> bool {
    !s.is_empty() && s.contains('.') && s.len() <= 253
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

pub fn run_ddns(st: &Store) -> Result<String, String> {
    let url = st.get("ddns.url");
    if url.is_empty() { return Err("DDNS URL is empty".into()); }
    let ip = run("wget", &["-q", "-T", "10", "-O", "-", "https://api.ipify.org"]).trim().to_string();
    let final_url = url.replace("%IP%", &ip);
    let resp = run("wget", &["-q", "-T", "15", "-O", "-", &final_url]);
    Ok(resp.chars().take(160).collect())
}
