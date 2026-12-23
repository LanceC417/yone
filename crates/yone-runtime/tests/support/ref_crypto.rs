//! Independent test-side AES-GCM/SIP004 response reference for the synthetic
//! loopback Shadowsocks peer. Production code never includes this module.
use std::sync::OnceLock;
use yone_transport::{derive_session_key, evp_bytes_to_key, ShadowsocksCipher};

#[derive(Clone)]
struct Aes {
    round_keys: [[u8; 16]; 15],
    rounds: usize,
}

fn xtime(x: u8) -> u8 {
    (x << 1) ^ if x & 0x80 != 0 { 0x1b } else { 0 }
}
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if b & 1 != 0 {
            p ^= a;
        }
        a = xtime(a);
        b >>= 1;
    }
    p
}
fn inv_gf(x: u8) -> u8 {
    if x == 0 {
        return 0;
    }
    (1u8..=255).find(|&y| gf_mul(x, y) == 1).unwrap()
}
fn sbox(x: u8) -> u8 {
    static TABLE: OnceLock<[u8; 256]> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut t = [0u8; 256];
        for (i, slot) in t.iter_mut().enumerate() {
            let v = inv_gf(i as u8);
            *slot = v
                ^ v.rotate_left(1)
                ^ v.rotate_left(2)
                ^ v.rotate_left(3)
                ^ v.rotate_left(4)
                ^ 0x63;
        }
        t
    })[x as usize]
}

impl Aes {
    fn new(key: &[u8]) -> Self {
        assert!(key.len() == 16 || key.len() == 32);
        let nk = key.len() / 4;
        let rounds = nk + 6;
        let mut w = vec![[0u8; 4]; 4 * (rounds + 1)];
        for i in 0..nk {
            w[i].copy_from_slice(&key[4 * i..4 * i + 4]);
        }
        let mut rcon = 1u8;
        for i in nk..w.len() {
            let mut t = w[i - 1];
            if i % nk == 0 {
                t = [t[1], t[2], t[3], t[0]];
                for b in &mut t {
                    *b = sbox(*b);
                }
                t[0] ^= rcon;
                rcon = xtime(rcon);
            } else if nk > 6 && i % nk == 4 {
                for b in &mut t {
                    *b = sbox(*b);
                }
            }
            for j in 0..4 {
                w[i][j] = w[i - nk][j] ^ t[j];
            }
        }
        let mut round_keys = [[0u8; 16]; 15];
        for r in 0..=rounds {
            for c in 0..4 {
                round_keys[r][4 * c..4 * c + 4].copy_from_slice(&w[4 * r + c]);
            }
        }
        Self { round_keys, rounds }
    }
    fn encrypt(&self, input: [u8; 16]) -> [u8; 16] {
        let mut s = input;
        let add = |s: &mut [u8; 16], rk: &[u8; 16]| {
            for i in 0..16 {
                s[i] ^= rk[i];
            }
        };
        add(&mut s, &self.round_keys[0]);
        for r in 1..=self.rounds {
            for b in &mut s {
                *b = sbox(*b);
            }
            let old = s;
            for row in 0..4 {
                for col in 0..4 {
                    s[row + 4 * col] = old[row + 4 * ((col + row) % 4)];
                }
            }
            if r != self.rounds {
                for col in 0..4 {
                    let i = 4 * col;
                    let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
                    let t = a0 ^ a1 ^ a2 ^ a3;
                    s[i] = a0 ^ t ^ xtime(a0 ^ a1);
                    s[i + 1] = a1 ^ t ^ xtime(a1 ^ a2);
                    s[i + 2] = a2 ^ t ^ xtime(a2 ^ a3);
                    s[i + 3] = a3 ^ t ^ xtime(a3 ^ a0);
                }
            }
            add(&mut s, &self.round_keys[r]);
        }
        s
    }
}

fn gcm_ctr(aes: &Aes, nonce: &[u8; 12], input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    for (index, chunk) in input.chunks(16).enumerate() {
        let mut block = [0u8; 16];
        block[..12].copy_from_slice(nonce);
        // GCM's first data block starts at inc32(J0), where J0 ends in 1.
        let ctr = (index as u32).checked_add(2).unwrap();
        block[12..].copy_from_slice(&ctr.to_be_bytes());
        let stream = aes.encrypt(block);
        for (i, &byte) in chunk.iter().enumerate() {
            out.push(byte ^ stream[i]);
        }
    }
    out
}

fn gf128_mul(x: [u8; 16], y: [u8; 16]) -> [u8; 16] {
    let x = u128::from_be_bytes(x);
    let mut v = u128::from_be_bytes(y);
    let mut z = 0u128;
    for i in 0..128 {
        if (x >> (127 - i)) & 1 != 0 {
            z ^= v;
        }
        let lsb = v & 1;
        v >>= 1;
        if lsb != 0 {
            v ^= 0xe100_0000_0000_0000_0000_0000_0000_0000u128;
        }
    }
    z.to_be_bytes()
}

fn gcm_tag(aes: &Aes, nonce: &[u8; 12], ciphertext: &[u8]) -> [u8; 16] {
    let h = aes.encrypt([0u8; 16]);
    let mut y = [0u8; 16];
    for chunk in ciphertext.chunks(16) {
        for (i, &b) in chunk.iter().enumerate() {
            y[i] ^= b;
        }
        y = gf128_mul(y, h);
    }
    let bits = (ciphertext.len() as u64).checked_mul(8).unwrap();
    for (dst, src) in y[8..].iter_mut().zip(bits.to_be_bytes()) {
        *dst ^= src;
    }
    y = gf128_mul(y, h);
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;
    let mask = aes.encrypt(j0);
    for i in 0..16 {
        y[i] ^= mask[i];
    }
    y
}

fn gcm_seal(aes: &Aes, nonce: &[u8; 12], plaintext: &[u8]) -> Vec<u8> {
    let mut ct = gcm_ctr(aes, nonce, plaintext);
    let tag = gcm_tag(aes, nonce, &ct);
    ct.extend_from_slice(&tag);
    ct
}
fn gcm_open(aes: &Aes, nonce: &[u8; 12], sealed: &[u8]) -> Option<Vec<u8>> {
    if sealed.len() < 16 {
        return None;
    }
    let (ct, tag) = sealed.split_at(sealed.len() - 16);
    if gcm_tag(aes, nonce, ct) != tag {
        return None;
    }
    Some(gcm_ctr(aes, nonce, ct))
}

/// One SIP004 direction's AEAD state: one nonce counter per TCP connection.
pub struct RefAead {
    aes: Aes,
    counter: u128,
}
impl RefAead {
    pub fn new(cipher: &str, password: &str, salt: &[u8]) -> Self {
        let cipher = ShadowsocksCipher::from_name(cipher).expect("supported reference cipher");
        assert_eq!(salt.len(), cipher.key_len());
        let master = evp_bytes_to_key(password.as_bytes(), cipher.key_len());
        let subkey = derive_session_key(cipher, &master, salt).expect("HKDF-SHA1 subkey");
        Self {
            aes: Aes::new(&subkey[..]),
            counter: 0,
        }
    }
    fn nonce(&mut self) -> [u8; 12] {
        let raw = self.counter.to_le_bytes();
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&raw[..12]);
        self.counter += 1;
        nonce
    }
    pub fn seal(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let nonce = self.nonce();
        gcm_seal(&self.aes, &nonce, plaintext)
    }
    pub fn open(&mut self, sealed: &[u8]) -> Option<Vec<u8>> {
        let nonce = self.nonce();
        gcm_open(&self.aes, &nonce, sealed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn decode(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }
    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
    #[test]
    fn reference_aes_gcm_matches_nist_vectors() {
        let nonce = [0u8; 12];
        let aes128 = Aes::new(&[0u8; 16]);
        assert_eq!(
            hex(&gcm_seal(&aes128, &nonce, &[])),
            "58e2fccefa7e3061367f1d57a4e7455a"
        );
        let sealed = gcm_seal(&aes128, &nonce, &[0u8; 16]);
        assert_eq!(hex(&sealed[..16]), "0388dace60b6a392f328c2b971b2fe78");
        assert_eq!(hex(&sealed[16..]), "ab6e47d42cec13bdf53a67b21257bddf");
        let aes256 = Aes::new(&[0u8; 32]);
        assert_eq!(
            hex(&gcm_seal(&aes256, &nonce, &[])),
            "530f8afbc74536b9a963b4f1c4cb738b"
        );
        let sealed = gcm_seal(&aes256, &nonce, &[0u8; 16]);
        assert_eq!(hex(&sealed[..16]), "cea7403d4d606b6e074ec5d3baf39d18");
        assert_eq!(hex(&sealed[16..]), "d0d1c8a799996bf0265b98b5d48ab919");
        assert_eq!(gcm_open(&aes256, &nonce, &sealed), Some(vec![0u8; 16]));
        // NIST GCM test case 3: four ciphertext blocks and a partial-block AAD-free hash.
        let key = decode("feffe9928665731c6d6a8f9467308308");
        let iv: [u8; 12] = decode("cafebabefacedbaddecaf888").try_into().unwrap();
        let plaintext = decode(concat!(
            "d9313225f88406e5a55909c5aff5269a",
            "86a7a9531534f7da2e4c303d8a318a72",
            "1c3c0c95956809532fcf0e2449a6b525",
            "b16aedf5aa0de657ba637b391aafd255"
        ));
        let expected_ct = concat!(
            "42831ec2217774244b7221b784d0d49c",
            "e3aa212f2c02a4e035c17e2329aca12e",
            "21d514b25466931c7d8f6a5aac84aa05",
            "1ba30b396a0aac973d58e091473f5985"
        );
        let multi = gcm_seal(&Aes::new(&key), &iv, &plaintext);
        assert_eq!(hex(&multi[..64]), expected_ct);
        assert_eq!(hex(&multi[64..]), "4d5c2af327cd64a62cf35abd2ba6fab4");
    }
}
