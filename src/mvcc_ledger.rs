//! Layer 5 & Layer 6 Cryptographic Core + Sharded Zero-Knowledge MVCC Ledger (`GistDB` in Rust)
//! + Zero-Server Rotating Git-Ref & Erasure-Coded RFC 1035 DNS TXT Mesh (`RefDrop` in Rust).

use std::collections::HashMap;

const K256: [u32; 64] = [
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
    let mut pad = data.to_vec();
    pad.push(0x80);
    while (pad.len() % 64) != 56 {
        pad.push(0);
    }
    pad.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in pad.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[i * 4..(i + 1) * 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K256[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, val) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(val);
        }
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut kb = [0u8; 64];
    if key.len() > 64 {
        kb[..32].copy_from_slice(&sha256(key));
    } else {
        kb[..key.len()].copy_from_slice(key);
    }
    let mut ipad = Vec::with_capacity(64 + msg.len());
    for &b in &kb {
        ipad.push(b ^ 0x36);
    }
    ipad.extend_from_slice(msg);
    let inner = sha256(&ipad);
    let mut opad = Vec::with_capacity(96);
    for &b in &kb {
        opad.push(b ^ 0x5c);
    }
    opad.extend_from_slice(&inner);
    sha256(&opad)
}

pub fn hkdf_pair(ikm: &[u8], salt: &[u8], info: &[u8]) -> ([u8; 32], [u8; 32]) {
    let prk = hmac_sha256(salt, ikm);
    let mut i1 = info.to_vec();
    i1.push(1);
    let k1 = hmac_sha256(&prk, &i1);
    let mut i2 = k1.to_vec();
    i2.extend_from_slice(info);
    i2.push(2);
    let k2 = hmac_sha256(&prk, &i2);
    (k1, k2)
}

#[inline]
fn qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(7);
}

pub fn chacha20_xor(key: &[u8; 32], nonce: &[u8; 12], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    for (bi, chunk) in data.chunks(64).enumerate() {
        let mut st = [0u32; 16];
        st[0] = 0x6170_7865;
        st[1] = 0x3320_646e;
        st[2] = 0x7962_2d32;
        st[3] = 0x6b20_6574;
        for i in 0..8 {
            st[4 + i] = u32::from_le_bytes(key[i * 4..(i + 1) * 4].try_into().unwrap());
        }
        st[12] = (bi as u32) + 1;
        for i in 0..3 {
            st[13 + i] = u32::from_le_bytes(nonce[i * 4..(i + 1) * 4].try_into().unwrap());
        }
        let mut w = st;
        for _ in 0..10 {
            qr(&mut w, 0, 4, 8, 12);
            qr(&mut w, 1, 5, 9, 13);
            qr(&mut w, 2, 6, 10, 14);
            qr(&mut w, 3, 7, 11, 15);
            qr(&mut w, 0, 5, 10, 15);
            qr(&mut w, 1, 6, 11, 12);
            qr(&mut w, 2, 7, 8, 13);
            qr(&mut w, 3, 4, 9, 14);
        }
        let mut ks = [0u8; 64];
        for i in 0..16 {
            ks[i * 4..(i + 1) * 4].copy_from_slice(&w[i].wrapping_add(st[i]).to_le_bytes());
        }
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ ks[i]);
        }
    }
    out
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(LUT[(b >> 4) as usize] as char);
        s.push(LUT[(b & 0x0F) as usize] as char);
    }
    s
}

/// Hybrid Logical Clock (`wall_ms`, `logical`, `node_id`) for convergent CRDT LWW merges.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Hlc {
    pub wall_ms: u64,
    pub logical: u32,
    pub node_id: String,
}

#[derive(Debug, Clone)]
struct EncryptedCell {
    hlc: Hlc,
    nonce: [u8; 12],
    ciphertext: Vec<u8>,
    mac: [u8; 32],
}

#[derive(Debug, Clone)]
struct GistRevision {
    rev_sha: String,
    etag: String,
    shards: [HashMap<String, EncryptedCell>; 16],
}

/// Sharded Zero-Knowledge MVCC Gist Ledger with HTTP 304 ETag Zero-Quota Accounting & Time Travel.
pub struct ShardedMvccLedger {
    enc_key: [u8; 32],
    mac_key: [u8; 32],
    history: Vec<GistRevision>,
    pub charged_api_calls: usize,
    pub zero_quota_304_hits: usize,
}

impl ShardedMvccLedger {
    pub fn new(cluster_passphrase: &[u8]) -> Self {
        let (enc_key, mac_key) = hkdf_pair(cluster_passphrase, b"gistdb-mvcc-salt", b"aegis-ledger-v1");
        let empty_shards: [HashMap<String, EncryptedCell>; 16] = std::array::from_fn(|_| HashMap::new());
        let genesis_sha = hex_encode(&sha256(b"genesis"))[..16].to_string();
        Self {
            enc_key,
            mac_key,
            history: vec![GistRevision {
                etag: format!("W/\"{}\"", &genesis_sha),
                rev_sha: genesis_sha,
                shards: empty_shards,
            }],
            charged_api_calls: 1,
            zero_quota_304_hits: 0,
        }
    }

    pub fn head_etag(&self) -> String {
        self.history.last().unwrap().etag.clone()
    }

    pub fn head_rev(&self) -> String {
        self.history.last().unwrap().rev_sha.clone()
    }

    pub fn blind_token_and_shard(&self, plain_key: &str) -> (usize, String) {
        let tag = hmac_sha256(&self.mac_key, plain_key.as_bytes());
        let shard_idx = (tag[0] & 0x0F) as usize;
        (shard_idx, hex_encode(&tag[..12]))
    }

    /// Commits a key-value mutation via HLC CRDT LWW merge into its consistent-hash shard.
    pub fn commit_crdt(&mut self, plain_key: &str, plaintext: &[u8], hlc: Hlc) -> String {
        self.charged_api_calls += 1;
        let (shard_idx, blind_key) = self.blind_token_and_shard(plain_key);
        let mut next_shards = self.history.last().unwrap().shards.clone();

        let should_apply = match next_shards[shard_idx].get(&blind_key) {
            Some(existing) => hlc >= existing.hlc,
            None => true,
        };

        if should_apply {
            let nonce_seed = sha256(format!("{}:{}:{}", blind_key, hlc.wall_ms, hlc.logical).as_bytes());
            let nonce: [u8; 12] = nonce_seed[..12].try_into().unwrap();
            let ct = chacha20_xor(&self.enc_key, &nonce, plaintext);
            let mut mac_in = Vec::with_capacity(12 + blind_key.len() + ct.len());
            mac_in.extend_from_slice(&nonce);
            mac_in.extend_from_slice(blind_key.as_bytes());
            mac_in.extend_from_slice(&ct);
            let mac = hmac_sha256(&self.mac_key, &mac_in);

            next_shards[shard_idx].insert(
                blind_key.clone(),
                EncryptedCell {
                    hlc,
                    nonce,
                    ciphertext: ct,
                    mac,
                },
            );
        }

        let prev_rev = &self.history.last().unwrap().rev_sha;
        let rev_hash = hex_encode(&sha256(format!("{}:{}:{}", prev_rev, shard_idx, blind_key).as_bytes()));
        let rev_sha = rev_hash[..16].to_string();
        self.history.push(GistRevision {
            etag: format!("W/\"{}\"", &rev_sha),
            rev_sha: rev_sha.clone(),
            shards: next_shards,
        });
        rev_sha
    }

    /// Reads with conditional HTTP `If-None-Match` ETag simulation (304 hits consume 0 GitHub quota!)
    /// or queries a historical Git revision (`at_rev = Some(...)`).
    pub fn get_verified(
        &mut self,
        plain_key: &str,
        client_cached_etag: Option<&str>,
        at_rev: Option<&str>,
    ) -> Result<Option<Vec<u8>>, &'static str> {
        let rev = if let Some(target) = at_rev {
            self.charged_api_calls += 1;
            self.history
                .iter()
                .find(|r| r.rev_sha == target)
                .ok_or("unknown historical revision")?
        } else {
            let head = self.history.last().unwrap();
            if client_cached_etag == Some(head.etag.as_str()) {
                self.zero_quota_304_hits += 1;
            } else {
                self.charged_api_calls += 1;
            }
            head
        };

        let (shard_idx, blind_key) = self.blind_token_and_shard(plain_key);
        let Some(cell) = rev.shards[shard_idx].get(&blind_key) else {
            return Ok(None);
        };

        let mut mac_in = Vec::with_capacity(12 + blind_key.len() + cell.ciphertext.len());
        mac_in.extend_from_slice(&cell.nonce);
        mac_in.extend_from_slice(blind_key.as_bytes());
        mac_in.extend_from_slice(&cell.ciphertext);
        let expected = hmac_sha256(&self.mac_key, &mac_in);

        let mut diff = 0u8;
        for (&a, &b) in expected.iter().zip(cell.mac.iter()) {
            diff |= a ^ b;
        }
        if diff != 0 {
            return Err("MVCC zero-knowledge HMAC authentication failed");
        }
        Ok(Some(chacha20_xor(&self.enc_key, &cell.nonce, &cell.ciphertext)))
    }
}
