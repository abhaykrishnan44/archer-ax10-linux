# AGENTS.md — Working Guidelines for `archer-ax10-linux`

Guidance for AI coding agents and human contributors continuing work on this repository.

## Safety & Hygiene Rules
1. **Never commit proprietary blobs or personal data.**
   - Do **not** commit `.bin` firmware images, `backups/`, `stock/`, `tftp/`, `flash_*.log`, `build_*/`, `pkg_cache/`, or vendor-extracted `.ko`/DTB/rootfs artifacts.
   - Never copy or log device serial numbers, MAC addresses, factory SSIDs, wireless passwords/PINs, or local network backup paths.
2. **Never overwrite rollback firmware images.**
   - Always increment output filenames (`ax10-0.10.bin`, `ax10-0.11.bin`, …) and keep both a full `16 MB` raw backup and the last known-good image (`stock-os-image.bin` / previous `ax10-*.bin`) in `tftp/`.
3. **Never touch `radio_bk` (`0xfc0000`) or `user-config` (`0xf50000`).**
   - Runtime configuration is persisted exclusively in the unused `128 KB` `icons` partition (`0xf70000`) via `nvrammanager`.
4. **Always test custom kernels over UART + `CFE> f` first.**
   - Do not rely on SSH or web UI flashing for kernel changes until you have UART access to `CFE>` ready for instant rollback.
   - For verified userspace/config-only updates (once SSH key auth is active), flashing over SSH works cleanly:
     ```sh
     ssh root@192.168.0.1 'cat > /tmp/fw_upgrade.bin' < ax10-X.Y.bin
     ssh root@192.168.0.1 'nvrammanager -w /tmp/fw_upgrade.bin -p os-image && reboot'
     ```

## Kernel & ABI Rules (Linux `4.1.52`)
- **Required `vermagic`:** `4.1.52 SMP preempt mod_unload ARMv7 p2v8`
  - Keep `CONFIG_LOCALVERSION=""`, `SMP`, `PREEMPT`, `NR_CPUS=3`, `SLAB`, `HIGHMEM`, `VMSPLIT_3G`, and `CONFIG_BCM_KF_*` intact.
- **Broadcom Makefile environment:** pass `BCM_KF=y`, `PROFILE=TP6750`, `BRCM_BOARD=bcm963xx`, `BRCM_CHIP=63178`, `BRCM_BOARD_ID=TP6750`, and `BCM_FATAL_CC_WARNING_FLAGS=""` when building with GCC 9 (`ubuntu:20.04`).
- **CRITICAL — Never mix stock `1.3.12` `.ko` files with a GPL-built `4.1.52` `vmlinux`!**
  - Retail TP-Link `1.3.12` (2025) shifts `struct sk_buff->head` (`0x164` vs `0x160`) and `struct net_device->dev_addr` (`0x258` vs `0x254`) by `+4` bytes relative to the published GPL tree.
  - Every `.ko` under `/lib/modules/4.1.52/extra/`, `/lib/modules/4.1.52/kernel/`, and `/lib/modules/iplatform/` **must** come from the matching GPL build (or matching GPL `prebuilt/`), including `wl.ko`, `hnd.ko`, `emf.ko`, `igs.ko`, `cfg80211.ko`, `sit.ko`, `gre.ko`, `ip_gre.ko`, `tunnel4.ko`, `ipip.ko`, `nf_*`, `xt_*`, and `ip_tables`/`ip6_tables`.
  - Before flashing any kernel change, verify:
    1. `0` missing `__ksymtab_*` imports across all modules.
    2. Exact `vermagic` match across all modules.
    3. `0` leftover stock `1.3.12` `.ko` files inside the packed rootfs.
- **Broadcom kernel image header:** `struct.pack("<III4sI", 0xc0018000, 0xc0018000, len(lz), b"BRCM", 0)` + `lzma.FORMAT_ALONE` (`lc=1, lp=2, pb=2`, `4 MiB` dict, **explicit** 64-bit uncompressed length in bytes 5–13).
- **Load order:** `nf_nat_redirect` must precede `xt_REDIRECT` in `/etc/modules.d/43-ipt-nat-extra`.
- **Disabled legacy surfaces:** keep `PPTP`, `L2TP`, `PPPOL2TP`, and unused NAT/conntrack ALGs (`AMANDA`, `H323`, `IRC`, `RTSP`, `SIP`, `TFTP`) disabled. `CONFIG_NET_UDP_TUNNEL=m` is enabled via `CONFIG_NET_FOU=m` (for `wireguard.ko`) without pulling in `L2TP`.
- **Required `4.1.52` runtime fixes (do not revert):**
  - `net/ipv4/tcp_ipv4.c`: disable `BLOG_TCP4_LOCALPHY` (`blog_skip` when `skb->blog_p` is set) so local TCP RX never hits the `bcm_tcp_v4_recv` shortcut.
  - `net/ipv4/tcp_input.c`: bypass `tcp_try_coalesce` (`return false;`) to prevent multi-segment TCP RX payload corruption of `struct net_device` (`dev_hard_start_xmit+0xf0` / `__neigh_create`).
  - `drivers/char/random.c`: guard the `60s` `random_min_urandom_seed` check with `r->initialized &&` so `nonblocking_pool` initializes immediately during early boot when `seed_entropy()` feeds `RNDADDENTROPY`.
- **Dropbear v2026.95 & `ax10-dot` runtime layout:**
  - Isolate musl runtime libraries (`libz.so.1`, `libutmps.so.0.1`, `libskarnet.so.2.16`, `libmbedtls.so.21`, `libmbedx509.so.7`, `libmbedcrypto.so.16`) under `/usr/lib/musl` with `/etc/ld-musl-armhf.path` so glibc's `/usr/lib/libz.so.1` and `/usr/lib/libcrypto.so.1.0.0` are untouched.
  - Keep `/` and `/root` at `0755`, mount a `0700` `tmpfs` at `/run` (`chmod 700 /run`), symlink `/etc/dropbear -> /run`, and pass `-D /run` (Dropbear v2026.95 rejects `/tmp/dropbear` because `/tmp` is `01777`).
  - Persist the ED25519 host key as `ssh.hostkey` (hex) in `icons`, hidden from `/api/config` and blocked in `/api/set` and `restore`.

## Repository Layout
- `src/ax10/` — pure-Rust (`std`-only, zero external crates) static ARMv7 musl daemon & HTTP API server (`main.rs`, `store.rs`, `apply.rs`, `sys.rs`, `usteer.rs`, `crypto.rs`, `json.rs`).
- `src/dot/` — tiny `ax10-dot` DNS-over-TLS (`RFC 7858`) proxy (`mbedtls 3.6.8`, TLS 1.2/1.3, SNI + CA bundle or 64-hex SPKI pin).
- `src/www/` — Git submodule pointing to [`archer-router-ui`](https://github.com/abhaykrishnan44/archer-router-ui) (shared with `archer-c64-linux`).
  - Keep UI changes **device-aware** via `/api/hello` metadata (`max_slots`, `fw_max`, `feat`, `led_title`, `led_map`, `zram_cfg`) so C64 defaults are never broken.
- `tools/bcmtag.py` — Broadcom `bcmTag` v7 extractor, packer, and 5-CRC32 verifier.
- `tools/dumper/` — bare-metal read-only HSSPI flash dumper for initial `16 MB` backup over `CFE>`.
- `docs/HARDWARE.md` — UART `J4` pinout, flash partition map, and recovery notes.
- `build.sh` — packs SquashFS 4.0 LE (XZ, `1M` block) + `bcmTag` v7 image and self-verifies all 5 Broadcom CRC32s.

## Build & Verify Commands
- **Compile `ax10` (Docker `rust:1.85-slim`):**
  ```sh
  docker run --rm -v "$PWD/src:/src" -v "$PWD/../pkg_cache:/pkg" rust:1.85-slim bash -c '
    set -euo pipefail
    rustup target add armv7-unknown-linux-musleabihf >/dev/null
    cd /src/ax10
    cargo test
    CARGO_TARGET_ARMV7_UNKNOWN_LINUX_MUSLEABIHF_LINKER=rust-lld cargo build --release --target armv7-unknown-linux-musleabihf
    cp target/armv7-unknown-linux-musleabihf/release/ax10 /pkg/ax10
  '
  ```
- **Pack firmware:** `./build.sh` (automatically picks up custom kernel `../build_k41/kernel.bin` and staged modules `../pkg_cache/k41_mods/` when present).
- **Check live API after flashing:**
  ```sh
  curl -sS -X POST -H "X-A8: 1" http://192.168.0.1/api/hello
  ```
- **Flash via `CFE>`:** `f <tftp-host>:<image>.bin` (TFTP host must serve on UDP port `69`, replying on the same socket — see `tools/dumper/tftp_srv.py`).

## Shared UI Submodule Workflow
When editing `src/www/app.js`:
1. Commit and push inside `src/www` (`git push origin HEAD:main`).
2. Stage and commit the updated `src/www` pointer in `archer-ax10-linux` (`main`).
3. Do not hardcode AX10- or C64-only limits, LED tables, or algorithm lists inside `app.js`.
