//! Lightweight UDP usteer peer announcer/listener (compatible with OpenWrt usteer / archer-c64-linux).
use std::collections::BTreeMap;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

pub struct Peer {
    pub host: String,
    pub addr: String,
    pub seen: Instant,
}

pub struct Usteer {
    sock: Option<UdpSocket>,
    port: u16,
    last_tx: Instant,
    tx_buf: Vec<u8>,
    pub peers: BTreeMap<String, Peer>,
}

impl Usteer {
    pub fn new(port: u16) -> Self {
        let sock = UdpSocket::bind(("0.0.0.0", port)).ok().and_then(|s| {
            let _ = s.set_broadcast(true);
            let _ = s.set_nonblocking(true);
            Some(s)
        });
        Self {
            sock,
            port,
            last_tx: Instant::now() - Duration::from_secs(60),
            tx_buf: Vec::with_capacity(256),
            peers: BTreeMap::new(),
        }
    }

    pub fn poll(&mut self, enabled: bool, host: &str, md: &str, ssid2: &str, ssid5: &str) {
        if !enabled {
            self.peers.clear();
            return;
        }
        let Some(ref sock) = self.sock else { return; };
        let mut rx = [0u8; 1024];
        loop {
            match sock.recv_from(&mut rx) {
                Ok((n, src)) => {
                    let s = String::from_utf8_lossy(&rx[..n]);
                    if s.contains("usteer") || s.contains("ax10") || s.contains("a8") {
                        let ip = src.ip().to_string();
                        let name = s.split(|c: char| c == '\n' || c == '|' || c == ' ')
                            .find(|p| p.starts_with("host="))
                            .map(|p| p[5..].to_string())
                            .unwrap_or_else(|| ip.clone());
                        if name != host {
                            self.peers.insert(ip.clone(), Peer { host: name, addr: ip, seen: Instant::now() });
                        }
                    }
                }
                Err(_) => break,
            }
        }
        self.peers.retain(|_, p| p.seen.elapsed() < Duration::from_secs(45));
        if self.last_tx.elapsed() >= Duration::from_secs(5) {
            self.last_tx = Instant::now();
            self.tx_buf.clear();
            let msg = format!("usteer1 host={host} md={md} s2={ssid2} s5={ssid5}\n");
            self.tx_buf.extend_from_slice(msg.as_bytes());
            let dest: SocketAddr = format!("255.255.255.255:{}", self.port).parse().unwrap();
            let _ = sock.send_to(&self.tx_buf, dest);
        }
    }
}
