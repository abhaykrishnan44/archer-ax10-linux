# HANDOFF.md — Project State & Next Steps

Last updated: `0.23-ax10` (`main`).

## Hardware Target
- **Device:** TP-Link Archer AX10 v2.0 / v2.8 (Broadcom **BCM6750 / BCM63178**, board ID `TP6750_AX1500V1`)
- **CPU / RAM:** Tri-core `1.5 GHz` ARM Cortex-A7, `256 MB` RAM
- **Flash:** `16 MB` Winbond SPI-NOR (`ID_W25X128`, JEDEC `ef 40 18`, `64 KB` sectors) — **not NAND**
- **Key partitions:**
  - `os-image`: `0x040000–0xf00000` (`14.75 MB` max image size)
  - `user-config`: `0xf50000` (`128 KB`, untouched so reverting to stock stays clean)
  - `icons`: `0xf70000` (`128 KB`, used by `ax10` via `nvrammanager` for config persistence)
  - `radio_bk`: `0xfc0000` (`64 KB`, **never write**)
- **UART (`J4`):** `115200 8N1`, `3.3V` TTL. See [`docs/HARDWARE.md`](docs/HARDWARE.md) for pinout.
- **Ethernet port map (`0.11-ax10`):** `eth0 = WAN` (`LAN/WAN`), `eth1 = LAN1` (closest to WAN), `eth2 = LAN2`, `eth3 = LAN3`, `eth4 = LAN4`.
- **LED sysfs map (`TP6750_AX1500V1`, `max_brightness = 8`, active-low handled by kernel):**
  - `power` (GPIO 9), `wl2.4g` (GPIO 56), `wl5g` (GPIO 47), `lan` (GPIO 21), `internet:blue` (GPIO 57), `internet:org` (GPIO 49), `wps` (GPIO 51 — off unless explicitly forced `on`).

## Current Status
| Component | Status | Notes |
|---|---|---|
| Custom Linux `4.1.52` kernel | **Live & verified** | `0` oopses, `0` `Unknown symbol` lines, `1.88 MB` LZMA1 (`28 KB` smaller than stock) |
| Module ABI matching | **Live & verified** | `114/114` modules verified (`0` missing `__ksymtab_*`, `0` `vermagic` mismatches, `0` stock `2025` `.ko` files left) |
| In-kernel WireGuard | **Loaded** | `wireguard-linux-compat` (`1.0.20220627`, `133 KB` raw) + `udp_tunnel.ko` + `ip6_udp_tunnel.ko` (replaces `wireguard-go` `966 KB` XZ) |
| zram + LZ4 | **Active at boot** | `64 MB` `/dev/zram0` swap (`lz4`, priority `100`), live `/api/zram` stats & config |
| QoS / Traffic Control | **Loaded** | `sch_cake.ko`, `sch_fq_codel.ko`, `sch_htb.ko` |
| Netfilter / ipset | **Loaded** | `ip_set*` (`bitmap_ip`, `bitmap_port`, `hash_ip`, `hash_net`), `xt_set`, `xt_hashlimit`, `xt_connlimit`, `xt_TPROXY`, `xt_addrtype`, `xt_bpf`, `NF_LOG_IPV4/6` |
| Security backports | **Applied in `4.1.52`** | `CVE-2019-11477`, `CVE-2019-11478`, `CVE-2019-11479`, `CVE-2018-5390`, `CVE-2021-22555` |
| Removed legacy surfaces | **Done** | `PPTP`, `L2TP`, `PPPOL2TP`, and unused conntrack/NAT ALGs (`AMANDA`, `H323`, `IRC`, `RTSP`, `SIP`, `TFTP`) |
| Wi-Fi 6 (`wl0` + `wl1`) | **Live** | GPL `wl.ko` `17.10.86.5` + `hnd.ko` + `wfd.ko` + `archer.ko` + `pktflow.ko` + `bcm_enet.ko` |
| Tools | **Installed** | `Dropbear v2026.95` (musl, `/usr/lib/musl`), `iperf3` `3.17.1` (no OpenSSL, `94 KB` raw), `tcpdump` `4.99.4` (no crypto), `htop` `3.3.0`, `wg` `1.0.20210914` |
| SSH & host key | **Live & persistent** | Native ED25519 key login (`ssh root@192.168.0.1`), `ssh.key.*` support, `/run` (`0700` tmpfs), ED25519 host key persisted in `icons` (`ssh.hostkey`), `StrictHostKeyChecking=yes` verified across reboot |
| SSH flashing | **Live & verified** | `nvrammanager -w /tmp/fw_upgrade.bin -p os-image && reboot` (~`14s` write, zero UART/power-cycle needed) |
| Web UI (`archer-router-ui`) | **Synced** | Device-aware `led_title`/`led_map`, `zram_cfg`, `fw_max` (`14.75 MiB`), `max_slots` (`4`), `extender`, `led.act_inv` toggle (LED mapping card removed) |
| Flash headroom (`0.23-ax10`) | **`1.83 MB` free** | `13,543,832 B` (`12.92 MB`) / `15,466,496 B` (`14.75 MB`) max |

## Firmware Progression
- `0.1–0.4`: Stock `1.3.12` kernel + custom Rust userspace (`wireguard-go`), Ethernet MAC/ARL fixes, live web UI at `192.168.0.1`.
- `0.5–0.6`: Switched to custom GPL Linux `4.1.52` kernel + `wireguard.ko` + `zram` + `sch_cake` + `ipset` + CVE backports; replaced all stock `1.3.12` `.ko` files (fixed `sit.ko` `register_netdevice` NULL dereference oops).
- `0.7`: Fixed `xt_REDIRECT` load order (`nf_nat_redirect` first) and replaced final 11 stale stock `.ko` files (`0` `Unknown symbol` lines).
- `0.8`: Fixed `/api/hello` inverted `setup` boolean and renamed `"auth"` → `"in"` for shared UI.
- `0.9`: Aligned `/api/status`, `/api/devices`, `/api/zram`, and port duplex schema with `archer-router-ui` (fixed `w is undefined` on Status Overview).
- `0.10`: Replaced TP-Link LED scripts with native AX10 7-LED sysfs controller (`max_brightness = 8`), added `zram`/`ntp`/`led` defaults, live `/api/zram` stats & apply, device-aware UI (`led_map`, `zram_cfg`, `fw_max`), and `iperf3` `3.17.1`.
- `0.11`: Fixed reversed `LAN1`–`LAN4` port order (`eth1` = `LAN1` closest to WAN), reported real `eth0` carrier for `wan.cable` (instead of forcing `Up` in AP mode), and turned off unused AP internet LEDs when `eth0` is unplugged.
- `0.12–0.13`: Added LED `activity` mode (`bcm63xx_led.c` `timer` sysfs, `80 ms` pulse) + pure-Rust OpenWrt-compatible `usteer.rs`; added single shared `led.act_inv` inverted activity blink toggle and removed the LED mapping card from the shared UI (`archer-router-ui` `2225b37`).
- `0.14–0.15`: Diagnosed and fixed 100%-reproducible multi-segment TCP / SSH kernel Oops (`dev_hard_start_xmit+0xf0` / `__neigh_create` overwriting `struct net_device` with packet payload): disabled `BLOG_TCP4_LOCALPHY` in `net/ipv4/tcp_ipv4.c` and bypassed `tcp_try_coalesce` in `net/ipv4/tcp_input.c` (verified `25/25` back-to-back `TCP_NODELAY` POSTs + `5/5` `urllib` POSTs, `0` panics).
- `0.16–0.21`: Replaced stock `dropbear_2019.78` (reset after `KEX_ECDH_INIT`) with modern musl **`Dropbear v2026.95`** (isolated libs in `/usr/lib/musl`, `/etc/ld-musl-armhf.path`); fixed Linux `4.1.52` `getrandom(2)` boot hang (`random.c:967` `r->initialized &&` + `seed_entropy()` `RNDADDENTROPY` + 64-byte `/dev/urandom` pull + `apply_network()` before `apply_ssh()`); loaded `ssh.key.*` (plus legacy `ssh.keys`); moved Dropbear to a dedicated `0700` `tmpfs` at `/run` (under `0755` `/`) with `-D /run` and `/etc/dropbear -> /run` so parent-directory checks pass.
- `0.22`: Persisted Dropbear's 83-byte ED25519 host key hex-encoded in `icons` (`ssh.hostkey`, hidden from `/api/config`, protected in `/api/set`). **First full SSH flash** (`14s` write via `nvrammanager`), verified `StrictHostKeyChecking=yes` across reboot (`2.22 MB` free).
- `0.23`: Full code audit & hardening: synced `build.sh` with `build_22.sh`, added Encrypt-then-MAC (`AX10ENC1`: SHA-256-CTR + HMAC-SHA256) backup/restore, password-gated `flash`/`factory`, session revocation on `passwd`, validated `kill` args, escaped `pppd`/`wpa_supplicant` configs, unified canonical `archer-router-ui` config keys with automatic legacy migration, fixed all UI JSON response shapes (`upload`, `svcs`, `procs`, `dnsblocked`, `usteer.ssid`, `log`, `profiles`), implemented `wgpeer` endpoint + live `wg show` handshake stats, and added **`ax10-dot`** DoT proxy (`mbedtls 3.6.8`, `13.2 KB` binary + `408 KB` XZ incl. Mozilla CA bundle). `5/5` tests pass, `0` warnings; SSH-flashed & verified (`1.83 MB` free, `97 MB` free RAM).

## Key Pitfalls Already Solved (Do Not Re-debug)
1. **Stock `1.3.12` vs GPL `+4`-byte struct drift:** Retail `1.3.12` shifts `sk_buff->head` (`0x164` vs `0x160`) and `net_device->dev_addr` (`0x258` vs `0x254`). Mixing any stock `1.3.12` `.ko` (including `/lib/modules/iplatform/sit.ko`) with the GPL kernel causes an instant oops.
2. **Kernel build flags:** Requires `BCM_KF=y`, `PROFILE=TP6750`, `BCM_FATAL_CC_WARNING_FLAGS=""`, relative `INC_*` paths, and removing `const` from `__put_user_check` in `arch/arm/include/asm/uaccess.h` for GCC 9.
3. **Broken GPL symlink:** `bcmdrivers/broadcom/net/wl/impl59/Makefile` originally pointed to an absolute vendor path; fix to `../Makefile`.
4. **`wireguard.ko` build on `4.1.52`:** Add `#ifndef fallthrough` shim in `compat/siphash/siphash.c`; enable `CONFIG_NET_FOU=m` so `udp_tunnel.ko` & `ip6_udp_tunnel.ko` build without enabling `L2TP`.
5. **`sch_cake.ko` build on `4.1.52`:** Remove the `IP6_ECN_set_ce` compat macro in `cobalt_compat.h` (`4.1.52` already backported the 2-arg form).
6. **`ax10` boot timing:** `apply_all()` takes ~5s; any boot self-check should sleep ≥8s before checking `:80`.
7. **OrbStack restarts:** After an OrbStack/Docker restart, recreate the `ax10-tftp` container (`-p <host-ip>:69:69/udp`) or `CFE>` will fail with TFTP error `-21`.
8. **Multi-segment TCP / SSH kernel Oops (`4.1.52` + Broadcom `BPM`/`archer`):** Back-to-back `TCP_NODELAY` writes (including `OpenSSH` `KEXINIT` and `urllib` POSTs) crashed `dev_hard_start_xmit+0xf0` / `__neigh_create` with literal payload bytes inside `struct net_device`. Fixed by disabling `BLOG_TCP4_LOCALPHY` (`tcp_ipv4.c`) and bypassing `tcp_try_coalesce` (`tcp_input.c`).
9. **Stock `dropbear_2019.78` reset & `Dropbear v2026.95` boot/auth quirks:**
   - TP-Link's `dropbear_2019.78` reset right after `KEX_ECDH_INIT` even after the kernel fix; replaced with Alpine musl `Dropbear v2026.95` (`/usr/lib/musl` + `/etc/ld-musl-armhf.path` to avoid colliding with glibc's `libz.so.1`).
   - `Dropbear v2026.95` calls `getrandom(2)` which blocks on `4.1.52` without `CONFIG_HW_RANDOM` (and `random.c:967` rate-limited `xfer_secondary_pool` for ~6 min after boot because `INITIAL_JIFFIES = -300*HZ` < `last_pulled = 0`). Fixed with `r->initialized &&` in `random.c:967`, `seed_entropy()` (`RNDADDENTROPY` + 64-byte `/dev/urandom` pull), and running `apply_network()` before `apply_ssh()`.
   - Alpine's upstream Dropbear ignores `/etc/dropbear/authorized_keys` unless passed `-D <dir>`, and rejects `/tmp/dropbear` because `/tmp` is `01777` (also checks `/` is not group/world writable). Fixed with `chmod 0755 / /root`, a dedicated `0700` `tmpfs` at `/run`, `/etc/dropbear -> /run`, and `-D /run`.
   - Shared UI (`archer-router-ui`) stores keys as `ssh.key.0..3`, not `ssh.keys`; `apply_ssh()` now reads both.

## Open Items / Next Steps
1. **Verify remaining live features end-to-end (now over SSH!):**
   - WireGuard tunnel bring-up via kernel `wireguard.ko` (`/usr/sbin/ip link add dev wg0 type wireguard` + `wg setconf`).
   - Ethernet port throughput with `iperf3 -s` / `iperf3 -c 192.168.0.1` and `tc qdisc` with `cake` / `fq_codel`.
   - Web UI firmware upgrade path (`/api/upload` + `/api/flash` using `fw_max: 15466496`) with UART attached.
   - Spot-check remaining UI tabs (`System → Services/Startup/Cron/Time/ZRam`, `Services → DNS/DDNS/WoL/WireGuard`, `Network → Profiles/LAN/WAN/Wi-Fi/Roaming/usteer`) for any remaining JSON key mismatches vs `archer-router-ui`.
2. **Optional hardening / polish:**
   - Backport `CVE-2018-5391` (FragmentSmack) into `net/ipv4/inet_fragment.c` / `ip_fragment.c`.
   - Align `store.rs` key names (`dns.block`, `dns.mode`, `wifi.on2`/`on5`, `wifi.ssid`/`ssid5`, `wifi.usteer`) fully with `archer-router-ui` so toggles reflect saved values everywhere.
   - Clean up unused `Obj` dead-code warnings in `src/ax10/src/json.rs`.
   - Add `router` / `extender` mode live integration testing (DHCP, PPPoE, IPv6, NAT, STA repeater).
   - Compare Wi-Fi 6 stability/throughput of GPL `wl.ko` `17.10.86.5` and optionally add configurable LED brightness.
