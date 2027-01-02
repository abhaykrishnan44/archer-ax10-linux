# Archer AX10 v2.0 / v2.8 Hardware Notes

## Verified Specifications (live boot log)
- **SoC / CPU:** Broadcom `BCM6750_A2` (`BRCM_CHIP=63178`), tri-core ARM Cortex-A7 @ `1500 MHz` (`isolcpus=2` dedicated to Archer/SYSPORT)
- **Board ID:** `TP6750_AX1500V1` (`hw_ver 3`, `product_id 15000002`)
- **RAM:** `256 MB` DDR (`253,488 KB` usable; `38 MB` BPM buffer pool)
- **Flash:** `16 MB` Winbond SPI-NOR (`ID_W25X128`, JEDEC `ef 40 18`, `64 KB` sectors)
- **Kernel / SDK:** Linux `4.1.52`, Broadcom SDK `5.02L.07test9`, `CFE 1.0.38-163.243` (built `2025-08-28`)
- **Wi-Fi 6 PCIe:** `14e4:f6ca` (`wl0`, BCM63178) + `14e4:a8db` (`wl1`, BCM43227), driver `17.10.121.37`
- **Switch:** 5× Gigabit PHY (`eth0` WAN, `eth1`..`eth4` LAN1..LAN4, with `eth1` closest to WAN)
- **Notable kernel flags:** `CONFIG_TUN=y` (built-in), `CONFIG_IPV6=y`, `CONFIG_SQUASHFS=y` (XZ, `1 MB` block), `iptables` (no `nf_tables`), no `OVERLAY_FS` / `ZRAM`

## UART Header (`J4`)
- **Parameters:** `115200 8N1`, **`3.3 V` TTL only** (never `5 V` or RS-232)
- Orientation: rear Ethernet ports on the left, front LEDs on the right (`△` marks Pin 1 on the left):
  - Pin 1 (`△`, furthest from LED): `TX` / `RX` (`3.3 V` idle)
  - Pin 2: `RX` / `TX` (`3.3 V` idle)
  - Pin 3 (2nd from LED): **`GND`**
  - Pin 4 (closest to LED / `3R3` buck `L1`): **`VCC` — leave disconnected**
- Always confirm `GND` with continuity mode and `VCC` vs `TX`/`RX` before connecting adapter `TX`.

## Partition Table (from `0xf20000`)
| Offset | Size | Name | Notes |
|---|---|---|---|
| `0x000000` | `160 KB` | `factory-boot` | **Never overwrite** |
| `0x028000` | `96 KB` | `fs-uboot` | **Never overwrite** |
| `0x040000` | `14.75 MB` | `os-image` | `bcmTag` v7 (`256 B`) + SquashFS + kernel + DTB |
| `0xf00000` | `128 KB` | factory/product/info | **Never overwrite** |
| `0xf20000` | `64 KB` | `partition-table` | **Never overwrite** |
| `0xf30000` | `128 KB` | default configs | Stock defaults |
| `0xf50000` | `128 KB` | `user-config` | Stock config (left untouched by `ax10`) |
| `0xf70000` | `128 KB` | `icons` | **Used by `ax10` for persistent config** |
| `0xf90000` | `128 KB` | `router-config` | Stock backup slot |
| `0xfb0000` | `64 KB` | `certificate` | Stock cert |
| `0xfc0000` | `64 KB` | `radio_bk` | **Never overwrite** |
| `0xfd0000` | `128 KB` | `ag-config` | Stock agile config |

## `CFE>` Bootloader Recovery
- Interrupt during the 1-second countdown: `*** Press any key to stop auto run (1 seconds) ***`
- Broadcom `CFE>` verifies **`bcmTag` v7 CRC32s only** (no RSA check):
  ```text
  CFE> f 192.168.0.100:ax10-0.4.bin
  ```
- Roll back to stock anytime with your extracted `0x040000` slice:
  ```text
  CFE> f 192.168.0.100:stock-1.3.12-os-image.bin
  ```
- Read-only `16 MB` SPI-NOR backup tool is in [`tools/dumper/`](../tools/dumper/) (`loadb n 0x03100000 192.168.0.100:dumper.bin` + `go 0x03100000`; streams at `921,600` baud with per-64 KB CRC32 verification).
