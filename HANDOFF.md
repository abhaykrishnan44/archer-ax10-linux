# HANDOFF.md — Project State & Next Steps

Last updated: `0.11-ax10` (`main`).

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
| Tools | **Installed** | `iperf3` `3.17.1` (no OpenSSL, `94 KB` raw), `tcpdump` (no crypto), `htop`, `wg` |
| Web UI (`archer-router-ui`) | **Synced** | Device-aware `led_title`/`led_map`, `zram_cfg`, `fw_max` (`14.75 MiB`), `max_slots` (`4`), `extender` |
| Flash headroom (`0.11-ax10`) | **`2.44 MB` free** | `12,903,934 B` (`12.31 MB`) / `15,466,496 B` (`14.75 MB`) max |

## Firmware Progression
- `0.1–0.4`: Stock `1.3.12` kernel + custom Rust userspace (`wireguard-go`), Ethernet MAC/ARL fixes, live web UI at `192.168.0.1`.
- `0.5–0.6`: Switched to custom GPL Linux `4.1.52` kernel + `wireguard.ko` + `zram` + `sch_cake` + `ipset` + CVE backports; replaced all stock `1.3.12` `.ko` files (fixed `sit.ko` `register_netdevice` NULL dereference oops).
- `0.7`: Fixed `xt_REDIRECT` load order (`nf_nat_redirect` first) and replaced final 11 stale stock `.ko` files (`0` `Unknown symbol` lines).
- `0.8`: Fixed `/api/hello` inverted `setup` boolean and renamed `"auth"` → `"in"` for shared UI.
- `0.9`: Aligned `/api/status`, `/api/devices`, `/api/zram`, and port duplex schema with `archer-router-ui` (fixed `w is undefined` on Status Overview).
- `0.10`: Replaced TP-Link LED scripts with native AX10 7-LED sysfs controller (`max_brightness = 8`), added `zram`/`ntp`/`led` defaults, live `/api/zram` stats & apply, device-aware UI (`led_map`, `zram_cfg`, `fw_max`), and `iperf3` `3.17.1`.
- `0.11`: Fixed reversed `LAN1`–`LAN4` port order (`eth1` = `LAN1` closest to WAN), reported real `eth0` carrier for `wan.cable` (instead of forcing `Up` in AP mode), and turned off unused AP internet LEDs when `eth0` is unplugged. **Built & CRC32-verified; ready to flash.**

## Key Pitfalls Already Solved (Do Not Re-debug)
1. **Stock `1.3.12` vs GPL `+4`-byte struct drift:** Retail `1.3.12` shifts `sk_buff->head` (`0x164` vs `0x160`) and `net_device->dev_addr` (`0x258` vs `0x254`). Mixing any stock `1.3.12` `.ko` (including `/lib/modules/iplatform/sit.ko`) with the GPL kernel causes an instant oops.
2. **Kernel build flags:** Requires `BCM_KF=y`, `PROFILE=TP6750`, `BCM_FATAL_CC_WARNING_FLAGS=""`, relative `INC_*` paths, and removing `const` from `__put_user_check` in `arch/arm/include/asm/uaccess.h` for GCC 9.
3. **Broken GPL symlink:** `bcmdrivers/broadcom/net/wl/impl59/Makefile` originally pointed to an absolute vendor path; fix to `../Makefile`.
4. **`wireguard.ko` build on `4.1.52`:** Add `#ifndef fallthrough` shim in `compat/siphash/siphash.c`; enable `CONFIG_NET_FOU=m` so `udp_tunnel.ko` & `ip6_udp_tunnel.ko` build without enabling `L2TP`.
5. **`sch_cake.ko` build on `4.1.52`:** Remove the `IP6_ECN_set_ce` compat macro in `cobalt_compat.h` (`4.1.52` already backported the 2-arg form).
6. **`ax10` boot timing:** `apply_all()` takes ~5s; any boot self-check should sleep ≥8s before checking `:80`.
7. **OrbStack restarts:** After an OrbStack/Docker restart, recreate the `ax10-tftp` container (`-p <host-ip>:69:69/udp`) or `CFE>` will fail with TFTP error `-21`.

## Open Items / Next Steps
1. **Flash & verify `ax10-0.11.bin`** (`LAN1` closest to WAN, `LAN/WAN` tile shows `Down` when unplugged, AP LEDs clean).
2. **Verify live features end-to-end:**
   - WireGuard tunnel bring-up via kernel `wireguard.ko` (`/usr/sbin/ip link add dev wg0 type wireguard` + `wg setconf`).
   - Ethernet port throughput with `iperf3 -s` / `iperf3 -c 192.168.0.1` and `tc qdisc` with `cake` / `fq_codel`.
   - Web UI firmware upgrade path (`/api/upload` + `/api/flash` using `fw_max: 15466496`) with UART attached.
   - Spot-check remaining UI tabs (`System → Services/Startup/Cron/Time/ZRam`, `Services → DNS/DDNS/WoL/WireGuard`, `Network → Profiles/LAN/WAN/Wi-Fi/Roaming/usteer`) for any remaining JSON key mismatches vs `archer-router-ui`.
3. **Optional hardening / polish:**
   - Backport `CVE-2018-5391` (FragmentSmack) into `net/ipv4/inet_fragment.c` / `ip_fragment.c`.
   - Align `store.rs` key names (`dns.block`, `dns.mode`, `wifi.on2`/`on5`, `wifi.ssid`/`ssid5`, `wifi.usteer`) fully with `archer-router-ui` so toggles reflect saved values everywhere.
   - Clean up unused `Obj` dead-code warnings in `src/ax10/src/json.rs` and `unhex` in `crypto.rs`.
   - Add `router` / `extender` mode live integration testing (DHCP, PPPoE, IPv6, NAT, STA repeater).
   - Compare Wi-Fi 6 stability/throughput of GPL `wl.ko` `17.10.86.5` (and consider periodic `apply_leds` blink/activity or configurable brightness).
