#!/bin/sh
set -eu

REPO="$(cd "$(dirname "$0")" && pwd)"
AX_DIR="$(dirname "$REPO")"
STOCK="$REPO/stock"
PKG="$AX_DIR/pkg_cache"
WORK="$AX_DIR/build_ax10_07"
OUT="$AX_DIR/tftp/ax10-0.7.bin"
K41="$AX_DIR/build_k41"

echo "=== Building ax10-0.7.bin ==="
rm -rf "$WORK"
mkdir -p "$WORK"

# Extract stock rootfs cleanly inside Docker (preserves symlinks/perms without macOS xattrs)
docker run --rm \
  -v "$STOCK:/stock:ro" \
  -v "$PKG:/pkg:ro" \
  -v "$WORK:/work" \
  alpine:3.20 sh -c '
    set -e
    apk add --no-cache squashfs-tools >/dev/null 2>&1
    unsquashfs -no-xattrs -d /work/root /stock/rootfs.sqfs >/dev/null
    R=/work/root

    # 1. Strip TP-Link cloud / web / TR-069 / SmartHome / EasyMesh bloat
    #    KEEP: Wi-Fi 6 (wl.ko, archer, pktflow, hnd, bcm_enet, bcmvlan, hostapd, wpa_supplicant, wl, wlconf, nvram, acsd2, eapd),
    #          libxml2 (required by uci!), /usr/lib/lua/luci (required by loadprofile/loadconfig/network_firm!),
    #          IPv6 (ip6tables, radvd, ndppd, libstdc++), PPPoE (pppd, rp-pppoe), curl/libcurl, dnsmasq, dropbear, iptables, busybox, libc-2.26
    rm -rf \
      "$R/www/webpages" \
      "$R/usr/lib/lua/cloud" "$R/usr/lib/lua/cloud_req" "$R/usr/lib/lua/cloud_dispatcher.lua" \
      "$R/usr/lib/lua/sync-script.lua" "$R/usr/lib/lua/tsched_conf.lua" "$R/usr/lib/lua/tmpv2.so" \
      "$R/usr/lib/lua/wireless_schedule_config.lua" \
      "$R/usr/lib/lua/luci/smart_home" \
      "$R/usr/lib/libieee1905.so" "$R/usr/lib/libtr098.so" "$R/usr/lib/libmap_shared.so" \
      "$R/usr/lib/libssh.so"* "$R/usr/lib/libgcrypt.so"* \
      "$R/usr/sbin/nrd" "$R/usr/sbin/api_client" "$R/usr/sbin/cloud_"* \
      "$R/usr/sbin/tmpServer" "$R/usr/sbin/tdpServer" "$R/usr/sbin/tsched" \
      "$R/usr/sbin/smart_home"* "$R/usr/sbin/alexa"* "$R/usr/sbin/logmail"* \
      "$R/usr/sbin/parental_control"* "$R/usr/sbin/openvpn" "$R/usr/sbin/miniupnpd" \
      "$R/usr/sbin/pptpd" "$R/usr/sbin/accel-pptpd" "$R/usr/sbin/conntrackd" \
      "$R/usr/bin/tmpServer" "$R/usr/bin/openssl" \
      "$R/sbin/cfdisk" "$R/sbin/sfdisk" \
      "$R/etc/MAC_OUI.map" "$R/etc/cloud"* \
      "$R/lib/modules/iplatform/hyfi-bridging.ko" \
      "$R/lib/modules/iplatform/wportal.ko" \
      "$R/lib/modules/iplatform/xt_pctl.ko" \
      "$R/lib/modules/iplatform/domain_"*.ko \
      2>/dev/null || true

    # 2. Remove unused legacy kernel modules (PPTP, L2TP, unused ALGs) & TP-Link 1.3.12-only iplatform modules
    for pat in pptp l2tp pppol2tp amanda h323 irc rtsp sip tftp; do
      find "$R/lib/modules" -name "*${pat}*.ko" -delete 2>/dev/null || true
    done
    rm -f "$R/etc/modules.d/41-pptp" "$R/etc/modules.d/46-ipt-nathelper-rtsp" "$R/etc/modules.d/45-ipt-nathelper-extra" \
          "$R/etc/modules.d/25-stats" "$R/etc/modules.d/46-ipt-CHECKPORTS" "$R/etc/modules.d/46-ipt-LOOPBACKDNAT" \
          "$R/etc/modules.d/46-ipt-V6PORTS" "$R/etc/modules.d/46-ipt-blogskip" "$R/etc/modules.d/46-ipt-pctl" \
          "$R/etc/modules.d/46-ipt-trigger" "$R/etc/modules.d/80-br-filter" "$R/etc/modules.d/90-domain-libs" \
          "$R/etc/modules.d/99-dhcp-hook" "$R/etc/modules.d/45-ipt-compat-xtables" "$R/etc/modules.d/05-liblog" 2>/dev/null || true

    # Fix xt_REDIRECT load order (nf_nat_redirect MUST load before xt_REDIRECT)
    cat > "$R/etc/modules.d/43-ipt-nat-extra" <<\MOD
xt_nat
xt_NETMAP
nf_nat_redirect
xt_REDIRECT
MOD

    # Install custom 4.1.52 modules when staged under /pkg/k41_mods (zero stock 1.3.12 struct mismatches)
    if [ -d /pkg/k41_mods ]; then
      rm -f "$R/lib/modules/4.1.52/extra/"*.ko "$R/lib/modules/iplatform/"*.ko 2>/dev/null || true
      cp -f /pkg/k41_mods/extra/*.ko "$R/lib/modules/4.1.52/extra/"
      cp -f /pkg/k41_mods/iplatform/*.ko "$R/lib/modules/iplatform/"
      for f in $(find "$R/lib/modules/4.1.52/kernel" -name "*.ko"); do
        b=$(basename "$f")
        [ -f "/pkg/k41_mods/iplatform/$b" ] && cp -f "/pkg/k41_mods/iplatform/$b" "$f"
      done
      mkdir -p "$R/lib/modules/4.1.52/kernel/net/ipv4" "$R/lib/modules/4.1.52/kernel/net/ipv6" "$R/lib/modules/4.1.52/kernel/net/wireless"
      cp -f /pkg/k41_mods/kernel/*.ko "$R/lib/modules/4.1.52/kernel/"
      cp -f /pkg/k41_mods/kernel/cfg80211.ko "$R/lib/modules/4.1.52/kernel/net/wireless/cfg80211.ko"
      cp -f /pkg/k41_mods/kernel/udp_tunnel.ko "$R/lib/modules/4.1.52/kernel/net/ipv4/udp_tunnel.ko"
      cp -f /pkg/k41_mods/kernel/tunnel4.ko "$R/lib/modules/4.1.52/kernel/net/ipv4/tunnel4.ko"
      cp -f /pkg/k41_mods/kernel/ipip.ko "$R/lib/modules/4.1.52/kernel/net/ipv4/ipip.ko"
      cp -f /pkg/k41_mods/kernel/ip6_udp_tunnel.ko "$R/lib/modules/4.1.52/kernel/net/ipv6/ip6_udp_tunnel.ko"
    fi

    # 3. Remove TP-Link/bloat/conflicting init scripts (keep boot, ubus, ledctrl, bcmenet, wireless, watchdog, sysntpd, bcm_cpu_affinity)
    for pat in cloud_brd cloud_client cloud_https cwmp smart_home parental_control tsched logmail-auto tmpServer tdpServer sync-server nrd hyfi-bridging apsd wportal agile_config auto-reboot pptpd miniupnpd openvpn wireless_schedule domain_login uhttpd dropbear zzzmonit zzzzzwifi_check zzzzzzaconn-indicator zzzapmode zznetworkx iptv nat basic_security access_control administration qos firewall network S19switch zphyport ledctrl sys-led-start sys-led-end ledgeneral ledpm S96led switch_led; do
      rm -f "$R/etc/rc.d/"*"$pat"* 2>/dev/null || true
    done

    # 4. Install ax10 binary (static ARMv7 musl)
    install -m 0755 /pkg/ax10 "$R/usr/sbin/ax10"

    # 5. Install wireguard-go only when kernel wireguard.ko is absent
    [ -f /pkg/k41_mods/kernel/wireguard.ko ] || install -m 0755 /pkg/wireguard-go "$R/usr/bin/wireguard-go"

    # 5. Install musl runtime + htop + wg + tcpdump (no-crypto)
    install -m 0755 /pkg/extras/lib/ld-musl-armhf.so.1 "$R/lib/ld-musl-armhf.so.1"
    ln -sf ld-musl-armhf.so.1 "$R/lib/libc.musl-armv7.so.1"
    cp -a /pkg/extras/lib/libncursesw.so.6* "$R/usr/lib/"
    cp -a /pkg/libpcap.so.1* "$R/usr/lib/"
    install -m 0755 /pkg/extras/usr/bin/htop "$R/usr/bin/htop"
    install -m 0755 /pkg/extras/usr/bin/wg "$R/usr/bin/wg"
    install -m 0755 /pkg/tcpdump-nocrypto "$R/usr/bin/tcpdump"
    [ -f /pkg/iperf3 ] && install -m 0755 /pkg/iperf3 "$R/usr/bin/iperf3"

    # 6. Writable /etc/dropbear symlink -> /tmp/dropbear
    rm -rf "$R/etc/dropbear"
    ln -sf /tmp/dropbear "$R/etc/dropbear"

    # 7. Ensure /dev/net/tun node directory exists
    mkdir -p "$R/dev/net"

    # 8. Startup hook S99ax10 (replaces uhttpd; launches ax10 Rust web UI + daemon)
    cat > "$R/etc/init.d/ax10" <<\INIT
#!/bin/sh /etc/rc.common
START=99

start() {
    mkdir -p /tmp/dropbear /tmp/ppp /tmp/crontabs /dev/net
    [ -c /dev/net/tun ] || mknod /dev/net/tun c 10 200
    echo "=== Starting ax10 0.5-ax10 daemon on :80 ===" > /dev/console
    K=/lib/modules/4.1.52/kernel
    for m in lz4_compress lz4_decompress lz4 zsmalloc zram \
             udp_tunnel ip6_udp_tunnel wireguard \
             sch_fq_codel sch_htb sch_cake \
             ip_set ip_set_bitmap_ip ip_set_bitmap_port ip_set_hash_ip ip_set_hash_net \
             xt_set xt_hashlimit xt_connlimit xt_TPROXY xt_addrtype xt_bpf; do
        [ -f "$K/$m.ko" ] && insmod "$K/$m.ko" 2>/dev/null || true
    done
    if [ -e /sys/block/zram0/comp_algorithm ]; then
        echo lz4 > /sys/block/zram0/comp_algorithm 2>/dev/null || true
        echo 67108864 > /sys/block/zram0/disksize 2>/dev/null || true
        mkswap /dev/zram0 >/dev/null 2>&1 && swapon -p 100 /dev/zram0 2>/dev/null || true
    fi
    ethswctl -c powerset-enable -v 1 >/dev/null 2>&1 || true
    ethswctl -c hw-switching -o disable >/dev/null 2>&1 || true
    killall uhttpd 2>/dev/null || true
    killall ax10 2>/dev/null || true
    /usr/sbin/ax10 >/tmp/ax10.log 2>&1 &
    (
      sleep 4
      echo "=== AX10 SELF-CHECK ===" > /dev/console
      ifconfig br-lan 2>/dev/null | head -n 4 > /dev/console || true
      brctl show br-lan 2>/dev/null > /dev/console || true
      ethctl eth0 media-type 2>/dev/null > /dev/console || true
      ethctl eth4 media-type 2>/dev/null > /dev/console || true
      netstat -tln 2>/dev/null | grep ":80 " > /dev/console || echo "PORT 80 NOT LISTENING" > /dev/console
      ps | grep "[a]x10" > /dev/console || echo "AX10 NOT RUNNING!" > /dev/console
      free -m 2>/dev/null | head -n 2 > /dev/console || true
      cat /tmp/ax10.log 2>/dev/null > /dev/console || true
      echo "=== END SELF-CHECK ===" > /dev/console
    ) &
}

stop() {
    killall ax10 2>/dev/null || true
}
INIT
    chmod 0755 "$R/etc/init.d/ax10"
    ln -sf ../init.d/ax10 "$R/etc/rc.d/S99ax10"

    # 9. Pack SquashFS 4.0 LE (XZ, 1M block — exact stock parameters)
    mksquashfs "$R" /work/rootfs.sqfs -comp xz -b 1M -no-xattrs -noappend -quiet
    ls -lh /work/rootfs.sqfs
    stat -c "SquashFS bytes: %s" /work/rootfs.sqfs
  '

KERNEL_BIN="$STOCK/kernel.bin"
[ -f "$K41/kernel.bin" ] && KERNEL_BIN="$K41/kernel.bin"

python3 "$REPO/tools/bcmtag.py" pack \
  --template "$STOCK/tag.bin" \
  --rootfs "$WORK/rootfs.sqfs" \
  --kernel "$KERNEL_BIN" \
  --dtb "$STOCK/dtb.bin" \
  --out "$OUT"

# Self-verify packed image CRC32s!
python3 - "$OUT" "$REPO/tools" <<'PY'
import sys
sys.path.insert(0, sys.argv[2])
import bcmtag
with open(sys.argv[1], "rb") as f:
    img = f.read()
info = bcmtag.parse_tag(img[:256])
body = img[256:]
rlen, klen, dlen = info["rootfs_len"], info["kernel_len"], info["dtb_len"]
assert bcmtag.brcm_crc32(img[:0xEC]) == info["header_crc"], "header CRC fail"
assert bcmtag.brcm_crc32(body) == info["image_crc"], "image CRC fail"
assert bcmtag.brcm_crc32(body[:rlen]) == info["rootfs_crc"], "rootfs CRC fail"
assert bcmtag.brcm_crc32(body[rlen:rlen+klen]) == info["kernel_crc"], "kernel CRC fail"
assert bcmtag.brcm_crc32(body[rlen+klen:rlen+klen+dlen]) == info["dtb_crc"], "dtb CRC fail"
max_sz = 0xEC0000
print(f"VERIFIED ALL 5 CRC32s! Size = {len(img):,} B ({len(img)/1048576:.2f} MB) / {max_sz/1048576:.2f} MB max ({(max_sz-len(img))/1048576:.2f} MB FREE!)")
PY
ls -lh "$OUT"
shasum -a 256 "$OUT"
