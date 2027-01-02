# archer-ax10-linux

Lightweight custom Linux firmware overlay and OpenWrt LuCI-style web UI for the **TP-Link Archer AX10 v2.0 / v2.8** (**Broadcom BCM6750**, tri-core `1.5 GHz` Cortex-A7, `256 MB` RAM, `16 MB` Winbond `W25Q128` SPI-NOR, Wi-Fi 6 `AX1500`).

> **No proprietary blobs are included in this repository.** Broadcom Wi-Fi 6 drivers (`wl.ko`), datapath modules (`archer.ko`, `pktflow.ko`, `hnd.ko`, `bcm_enet.ko`), kernel (`4.1.52`), and DTB are extracted locally from your own router's flash backup via [`tools/bcmtag.py`](tools/bcmtag.py).

## Features
- **Web UI (`src/www`, shared with [`archer-c64-linux`](https://github.com/abhaykrishnan44/archer-c64-linux) via [`archer-router-ui`](https://github.com/abhaykrishnan44/archer-router-ui)):** dark LuCI-style dashboard served by a pure-Rust static binary (`ax10`, ~589 KB raw, zero external crates).
- **4 Saved Profiles** (`Slot 1` – `Slot 4`) and **3 Operating Modes**:
  - **Dumb AP** (default — all 5 Gigabit ports bridged on `br-lan`)
  - **Router** (WAN DHCP / Static / **PPPoE**, NAT + **`iptables`/`ip6tables`**, **IPv6**, DHCP static leases)
  - **Wireless Extender** (`wpa_supplicant` STA repeater + AP bridge)
- **Wi-Fi 6 (`wl.ko` `17.10.86.5` on custom `4.1.52`):** keeps full Broadcom Wi-Fi 6 + `archer` hardware offload, country code, TX power (`wl txpwr1`), 802.11v WNM, and native **`usteer`** UDP peer sync (compatible with `archer-c64-linux` / OpenWrt peers).
- **Custom Linux `4.1.52` Kernel Support:** in-kernel **`wireguard.ko`**, **`zram` + `lz4` (`64 MB` swap)**, **`sch_cake` / `sch_fq_codel` / `sch_htb`**, **`ipset` + `xt_set` / `xt_hashlimit` / `xt_connlimit` / `xt_TPROXY` / `xt_addrtype` / `xt_bpf`**, `PPTP`/`L2TP`/unused ALGs disabled, and security backports (`CVE-2019-11477/11478/11479`, `CVE-2018-5390`, `CVE-2021-22555`).
- **Services & Tools:**
  - **WireGuard VPN** (in-kernel `wireguard.ko` `1.0.20220627` + `wg` + `wgpeer` QR/config generator with live handshake stats; falls back to `wireguard-go` if absent)
  - **DNS & Adblock** (`dnsmasq-2.83` + **`ax10-dot`** DoT proxy over `mbedTLS 3.6.8` TLS 1.2/1.3 with SNI & SPKI pin support, AdGuard/ABP/hosts/domain blocklists, custom blacklist/whitelist, blocked query log)
  - **Dynamic DNS**, **Wake on LAN**, **Cron**, **AX10 7-LED Controller** (with traffic `activity` blink & shared `led.act_inv` invert toggle), **Processes**, **Native ED25519 SSH** (**`Dropbear v2026.95`**, key auth via `ssh.key.*`, persistent host key in `icons`), **Authenticated Backup/Restore** (`AX10ENC1` SHA-256-CTR + HMAC-SHA256), **Authenticated Web Firmware Upgrade** (`bcmTag` v7 CRC32 + board check)
  - **`iperf3` `3.17.1`** (no OpenSSL, `94 KB` raw), **`tcpdump` `4.99.4`** (no-crypto, `334 KB` XZ), and **`htop` `3.3.0`** (`196 KB` raw)
- **Persistence:** stores config in the unused `128 KB` **`icons`** partition (`0xf70000`) via `nvrammanager`, leaving stock `user-config` untouched.

See [`AGENTS.md`](AGENTS.md) and [`HANDOFF.md`](HANDOFF.md) for contributor guidelines, kernel ABI rules, current state, and next steps.

## Why WireGuard Instead of Tailscale?
Even with 29 `ts_omit_*` build tags (`CGO_ENABLED=0`, `-ldflags="-s -w"`), `tailscaled` `1.80.3` (ARMv7) is **`5.85 MB` XZ**, which exceeds the `~4.97 MB` flash headroom left alongside `wl.ko` + kernel. In-kernel `wireguard.ko` is **`~50 KB` XZ** (`133 KB` raw), leaving **`1.83 MB`** spare flash headroom (`12.92 MB` / `14.75 MB` max, including `Dropbear v2026.95`, `ax10-dot` DoT + Mozilla CA bundle, and `iperf3`).

## Flash Layout (`16 MB` W25Q128 SPI-NOR)
See [`docs/HARDWARE.md`](docs/HARDWARE.md) for UART pinout (`J4`), bare-metal read-only backup tool (`tools/dumper/`), full partition table, and `CFE>` recovery notes.

## Build (Docker / OrbStack)
1. Back up your own AX10 v2 full `16 MB` SPI-NOR flash using [`tools/dumper/`](tools/dumper/) over `CFE> loadb n` (read-only, zero flash writes).
2. Extract `tag.bin`, `rootfs.sqfs`, `kernel.bin`, `dtb.bin` into gitignored `stock/`:
   ```sh
   python3 tools/bcmtag.py extract backups/ax10_full_16MB.bin stock/
   ```
3. Build `ax10` (static `armv7-unknown-linux-musleabihf`) and pack the firmware image:
   ```sh
   ./build.sh
   ```
4. Flash initially via unlocked **`CFE>`** (`f <tftp-host>:ax10-0.23.bin`) — **never flash over stock TP-Link web UI**. Always keep your full `16 MB` backup for 1-command rollback (`f <tftp-host>:stock-os-image.bin`).
5. Once SSH key login is enabled (`ssh root@192.168.0.1`), subsequent userspace/firmware updates can be flashed directly over SSH:
   ```sh
   ssh root@192.168.0.1 'cat > /tmp/fw_upgrade.bin' < ax10-X.Y.bin
   ssh root@192.168.0.1 'nvrammanager -w /tmp/fw_upgrade.bin -p os-image && reboot'
   ```

## License
Original code in this repository (`src/ax10/`, `tools/`, `build.sh`) is licensed under GPL-2.0-or-later. Broadcom/TP-Link proprietary blobs remain the property of their respective owners and are never distributed here.
