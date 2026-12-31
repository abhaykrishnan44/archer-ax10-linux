import os, socket, struct, sys

ROOT = sys.argv[1]
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
sock.bind(("0.0.0.0", 69))
print(f"TFTP serving {ROOT} on 0.0.0.0:69 (replying on same socket)", flush=True)

sessions = {}  # addr -> (data, block_size)

while True:
    pkt, addr = sock.recvfrom(2048)
    if len(pkt) < 4:
        continue
    op = struct.unpack("!H", pkt[:2])[0]
    if op == 1:  # RRQ
        parts = pkt[2:].split(b"\x00")
        fname = os.path.basename(parts[0].decode("ascii", errors="replace"))
        mode = parts[1].decode("ascii", errors="replace") if len(parts) > 1 else "octet"
        blksize = 512
        opts = {}
        i = 2
        while i + 1 < len(parts) and parts[i]:
            k = parts[i].decode("ascii", errors="replace").lower()
            v = parts[i + 1].decode("ascii", errors="replace")
            opts[k] = v
            i += 2
        path = os.path.join(ROOT, fname)
        print(f"RRQ from {addr}: {fname} ({mode}) opts={opts}", flush=True)
        if not os.path.isfile(path):
            err = struct.pack("!HH", 5, 1) + b"File not found\x00"
            sock.sendto(err, addr)
            continue
        with open(path, "rb") as f:
            data = f.read()
        if "blksize" in opts:
            blksize = max(8, min(1468, int(opts["blksize"])))
            sessions[addr] = (data, blksize)
            oack = struct.pack("!H", 6) + b"blksize\x00" + str(blksize).encode() + b"\x00"
            if "tsize" in opts:
                oack += b"tsize\x00" + str(len(data)).encode() + b"\x00"
            sock.sendto(oack, addr)
        else:
            sessions[addr] = (data, 512)
            chunk = data[:512]
            sock.sendto(struct.pack("!HH", 3, 1) + chunk, addr)
            print(f"  sent block 1 ({len(chunk)} bytes) of {len(data)}", flush=True)
    elif op == 4:  # ACK
        blk = struct.unpack("!H", pkt[2:4])[0]
        if addr not in sessions:
            continue
        data, blksize = sessions[addr]
        nxt = blk + 1
        start = (nxt - 1) * blksize
        if start > len(data):
            print(f"  transfer complete to {addr} ({len(data)} bytes)", flush=True)
            del sessions[addr]
            continue
        chunk = data[start:start + blksize]
        sock.sendto(struct.pack("!HH", 3, nxt) + chunk, addr)
        if len(chunk) < blksize:
            print(f"  sent final block {nxt} ({len(chunk)} bytes)", flush=True)
