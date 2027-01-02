//! Pure-Rust SHA-256, HMAC-SHA256, salted password hashing, authenticated backup
//! encryption (SHA-256-CTR + HMAC-SHA256), and Broadcom CRC32 (zero external crates).

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut m = data.to_vec();
    m.push(0x80);
    while (m.len() % 64) != 56 {
        m.push(0);
    }
    m.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in m.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[4*i], chunk[4*i+1], chunk[4*i+2], chunk[4*i+3]]);
        }
        for i in 16..64 {
            let s0 = w[i-15].rotate_right(7) ^ w[i-15].rotate_right(18) ^ (w[i-15] >> 3);
            let s1 = w[i-2].rotate_right(17) ^ w[i-2].rotate_right(19) ^ (w[i-2] >> 10);
            w[i] = w[i-16].wrapping_add(s0).wrapping_add(w[i-7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e; e = d.wrapping_add(t1);
            d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a); h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c); h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e); h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g); h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for (i, v) in h.iter().enumerate() {
        out[4*i..4*i+4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k_pad = [0u8; 64];
    if key.len() > 64 {
        let kh = sha256(key);
        k_pad[..32].copy_from_slice(&kh);
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + msg.len());
    for b in k_pad { inner.push(b ^ 0x36); }
    inner.extend_from_slice(msg);
    let ih = sha256(&inner);
    let mut outer = [0u8; 96];
    for (i, b) in k_pad.iter().enumerate() { outer[i] = b ^ 0x5c; }
    outer[64..].copy_from_slice(&ih);
    sha256(&outer)
}

pub fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

pub fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 { return None; }
    let mut out = Vec::with_capacity(s.len() / 2);
    let b = s.as_bytes();
    for i in (0..b.len()).step_by(2) {
        let hi = (b[i] as char).to_digit(16)?;
        let lo = (b[i+1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

pub fn rand_bytes(n: usize) -> Vec<u8> {
    let mut out = vec![0u8; n];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        let _ = std::io::Read::read_exact(&mut f, &mut out);
    }
    out
}

pub fn hash_password(pw: &str, salt_hex: &str) -> String {
    let mut buf = Vec::with_capacity(salt_hex.len() + pw.len() + 4);
    buf.extend_from_slice(salt_hex.as_bytes());
    buf.push(b':');
    buf.extend_from_slice(pw.as_bytes());
    let mut h = sha256(&buf);
    for _ in 0..4096 {
        let mut next = [0u8; 64];
        next[..32].copy_from_slice(&h);
        let p = sha256(pw.as_bytes());
        next[32..].copy_from_slice(&p);
        h = sha256(&next);
    }
    hex(&h)
}

fn derive_backup_keys(pw: &str, salt: &[u8]) -> ([u8; 32], [u8; 32]) {
    let mut h = hmac_sha256(pw.as_bytes(), salt);
    for i in 0..4096u32 {
        let mut msg = [0u8; 36];
        msg[..32].copy_from_slice(&h);
        msg[32..].copy_from_slice(&i.to_be_bytes());
        h = hmac_sha256(pw.as_bytes(), &msg);
    }
    let enc_key = hmac_sha256(&h, b"ax10-enc");
    let mac_key = hmac_sha256(&h, b"ax10-mac");
    (enc_key, mac_key)
}

fn ctr_xor(key: &[u8; 32], nonce: &[u8], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    for (blk_idx, chunk) in data.chunks(32).enumerate() {
        let mut msg = Vec::with_capacity(nonce.len() + 4);
        msg.extend_from_slice(nonce);
        msg.extend_from_slice(&(blk_idx as u32).to_be_bytes());
        let ks = hmac_sha256(key, &msg);
        for (i, b) in chunk.iter().enumerate() {
            out.push(b ^ ks[i]);
        }
    }
    out
}

/// Encrypt and authenticate a config backup (Encrypt-then-MAC: SHA-256-CTR + HMAC-SHA256).
pub fn encrypt_backup(plaintext: &str, pw: &str) -> String {
    let salt = rand_bytes(16);
    let nonce = rand_bytes(16);
    let (enc_key, mac_key) = derive_backup_keys(pw, &salt);
    let ct = ctr_xor(&enc_key, &nonce, plaintext.as_bytes());
    let mut mac_in = Vec::with_capacity(salt.len() + nonce.len() + ct.len());
    mac_in.extend_from_slice(&salt);
    mac_in.extend_from_slice(&nonce);
    mac_in.extend_from_slice(&ct);
    let tag = hmac_sha256(&mac_key, &mac_in);
    format!("AX10ENC1:{}:{}:{}:{}\n", hex(&salt), hex(&nonce), hex(&ct), hex(&tag))
}

/// Verify HMAC and decrypt an `AX10ENC1` backup.
pub fn decrypt_backup(blob: &str, pw: &str) -> Result<String, String> {
    let rest = blob.trim().strip_prefix("AX10ENC1:").ok_or("invalid backup format")?;
    let parts: Vec<&str> = rest.split(':').collect();
    if parts.len() != 4 {
        return Err("malformed backup header".into());
    }
    let salt = unhex(parts[0]).ok_or("bad backup salt")?;
    let nonce = unhex(parts[1]).ok_or("bad backup nonce")?;
    let ct = unhex(parts[2]).ok_or("bad backup ciphertext")?;
    let want_tag = unhex(parts[3]).ok_or("bad backup tag")?;
    if salt.len() != 16 || nonce.len() != 16 || want_tag.len() != 32 {
        return Err("invalid backup field length".into());
    }
    let (enc_key, mac_key) = derive_backup_keys(pw, &salt);
    let mut mac_in = Vec::with_capacity(salt.len() + nonce.len() + ct.len());
    mac_in.extend_from_slice(&salt);
    mac_in.extend_from_slice(&nonce);
    mac_in.extend_from_slice(&ct);
    let got_tag = hmac_sha256(&mac_key, &mac_in);
    if !ct_eq_bytes(&got_tag, &want_tag) {
        return Err("wrong backup password or corrupted file".into());
    }
    let pt = ctr_xor(&enc_key, &nonce, &ct);
    String::from_utf8(pt).map_err(|_| "decrypted backup is not valid UTF-8".into())
}

pub fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b.iter()) { d |= x ^ y; }
    d == 0
}

pub fn ct_eq(a: &str, b: &str) -> bool {
    ct_eq_bytes(a.as_bytes(), b.as_bytes())
}

/// Broadcom CRC32 (IEEE CRC32 without final XOR).
pub fn brcm_crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xedb8_8320 } else { crc >> 1 };
        }
    }
    crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_encrypt_decrypt_and_reject() {
        let pt = "AX10CFG1\nsys.name=ax10\ncron.jobs=0 4 * * *\\nreboot\n";
        let enc = encrypt_backup(pt, "correct-horse-battery");
        assert!(enc.starts_with("AX10ENC1:"));
        assert!(!enc.contains("ax10"));
        assert_eq!(decrypt_backup(&enc, "correct-horse-battery").unwrap(), pt);
        assert!(decrypt_backup(&enc, "wrong-password").is_err());
        let mut tampered = enc.clone();
        let last = tampered.pop().unwrap(); // newline
        let ch = tampered.pop().unwrap();
        tampered.push(if ch == '0' { '1' } else { '0' });
        tampered.push(last);
        assert!(decrypt_backup(&tampered, "correct-horse-battery").is_err());
    }
}
