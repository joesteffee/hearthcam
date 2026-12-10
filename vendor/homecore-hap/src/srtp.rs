//! SRTP (AES_CM_128_HMAC_SHA1_80) — the only crypto suite the Home app accepts for
//! Camera RTP streaming.
//!
//! Ground truth: this module is a line-by-line Rust port of FFmpeg's
//! `libavformat/srtp.c` (the SRTP implementation that homebridge-camera-ffmpeg and
//! HAP-python both delegate to, so it is exactly what HomeKit controllers talk to).
//! It follows RFC 3711 with the §5.3-mandated default PRF (the AES-CM PRF of
//! RFC 3711 §4.3.3), confirmed identical across FFmpeg, OpenSSL EVP_KDF-SRTPKDF and
//! libsrtp kdf_srtp().
//!
//! Why hand-rolled: this crate cannot add dependencies (Cargo.toml is frozen) and
//! ships no AES or SHA-1 primitive. The primitives below are small, deterministic and
//! unit-tested against official vectors:
//!   * AES-128 ECB   — FIPS-197 appendix C.1 (plus the RFC 3711 B.2 keystream vectors)
//!   * SHA-1         — FIPS 180-4 / standard "abc" vector
//!   * HMAC-SHA1     — RFC 2202 test case 1
//!   * KDF           — RFC 3711 appendix B.3 (master key E1F97A0D… → cipher key C61E7A93…)
//!
//! Packet IV per RFC 3711 §4.1.1 / FFmpeg `create_iv`: the 128-bit IV is
//! zeros ^ (ssrc << 64) ^ (index << 16) ^ (salt << 96) — i.e. ssrc in bytes 4..8,
//! the 48-bit packet index (ROC<<16 | seq) XORed into bytes 6..14, and the 14-byte
//! session salt XORed into bytes 0..14. The low 16 bits of the IV act as the
//! AES-CM block counter (FFmpeg `encrypt_counter` increments them in BE order).

use zeroize::Zeroize;

// ---------------------------------------------------------------------------
// AES-128 (encryption only — SRTP never needs AES decryption)
// ---------------------------------------------------------------------------

/// AES round constants (Rcon[i] = x^(i-1) in GF(2^8)).
const AES_RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

/// The standard AES S-box (FIPS-197 Figure 7 / Figure 14 table). Hardcoded to keep
/// the module dependency-free and free of const-eval trickery.
static AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab,
    0x76, 0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4,
    0x72, 0xc0, 0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71,
    0xd8, 0x31, 0x15, 0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2,
    0xeb, 0x27, 0xb2, 0x75, 0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6,
    0xb3, 0x29, 0xe3, 0x2f, 0x84, 0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb,
    0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf, 0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45,
    0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8, 0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5,
    0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2, 0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44,
    0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73, 0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a,
    0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb, 0xe0, 0x32, 0x3a, 0x0a, 0x49,
    0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79, 0xe7, 0xc8, 0x37, 0x6d,
    0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08, 0xba, 0x78, 0x25,
    0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a, 0x70, 0x3e,
    0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e, 0xe1,
    0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb,
    0x16,
];

/// xtime: multiply by x (0x02) in GF(2^8) mod 0x11b.
const fn xtime(a: u8) -> u8 {
    if a & 0x80 != 0 {
        (a << 1) ^ 0x1b
    } else {
        a << 1
    }
}

/// Carry-less 8x8 multiply mod 0x11b (Russian-peasant), used by MixColumns.
const fn gmul(a: u8, b: u8) -> u8 {
    let mut result = 0u8;
    let mut aa = a;
    let mut bb = b;
    while bb > 0 {
        if bb & 1 != 0 {
            result ^= aa;
        }
        aa = xtime(aa);
        bb >>= 1;
    }
    result
}

/// AES-128 key expansion into a 176-byte round-key schedule.
pub struct Aes128 {
    /// 11 round keys × 16 bytes.
    rk: [u8; 176],
}

impl Aes128 {
    pub fn new(key: &[u8; 16]) -> Self {
        let mut rk = [0u8; 176];
        rk[..16].copy_from_slice(key);
        let mut i = 16usize;
        let mut rcon_iter = 0usize;
        while i < 176 {
            let mut temp = [rk[i - 4], rk[i - 3], rk[i - 2], rk[i - 1]];
            if i % 16 == 0 {
                // RotWord + SubWord + Rcon
                temp.rotate_left(1);
                for t in temp.iter_mut() {
                    *t = AES_SBOX[*t as usize];
                }
                temp[0] ^= AES_RCON[rcon_iter];
                rcon_iter += 1;
            }
            for j in 0..4 {
                // hearthcam: FIX — FIPS-197 §5.2 mandates w[k] = w[k-4] ^ temp;
                // the upstream code used rk[i-4] (word k-1) as the base, which
                // corrupted every round key after the first (the aes128_fips197_c1
                // and RFC 3711 B.2/B.3 test vectors failed). Byte offset of
                // w[k-4] is i-16.
                rk[i] = rk[i - 16] ^ temp[j];
                i += 1;
            }
        }
        Self { rk }
    }

    /// Encrypt one 16-byte block in place (AES-128 ECB, FIPS-197 §5.1).
    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        // Start: state = plaintext XOR round key 0.
        for i in 0..16 {
            block[i] ^= self.rk[i];
        }
        // Rounds 1..9: SubBytes, ShiftRows, MixColumns, AddRoundKey.
        for round in 1..10 {
            sub_bytes(block);
            shift_rows(block);
            mix_columns(block);
            add_round_key(block, &self.rk[round * 16..(round + 1) * 16]);
        }
        // Round 10: SubBytes, ShiftRows, AddRoundKey (no MixColumns).
        sub_bytes(block);
        shift_rows(block);
        add_round_key(block, &self.rk[160..176]);
    }
}

fn sub_bytes(block: &mut [u8; 16]) {
    for b in block.iter_mut() {
        *b = AES_SBOX[*b as usize];
    }
}

/// ShiftRows on the AES state held column-major: block[r + 4c] is row r, column c
/// (input byte i maps to state row i%4, column i/4 — FIPS-197 §3.4). Row r is
/// cyclically left-shifted by r within its row.
fn shift_rows(block: &mut [u8; 16]) {
    let mut rows = [[0u8; 4]; 4];
    for r in 0..4 {
        for c in 0..4 {
            rows[r][c] = block[r + 4 * c];
        }
    }
    for r in 0..4 {
        for c in 0..4 {
            block[r + 4 * c] = rows[r][(c + r) % 4];
        }
    }
}

/// MixColumns per FIPS-197 §5.1.3 (state column c: s0..s3).
fn mix_columns(block: &mut [u8; 16]) {
    for c in 0..4 {
        let a = &mut block[4 * c..4 * c + 4];
        let (s0, s1, s2, s3) = (a[0], a[1], a[2], a[3]);
        a[0] = gmul(s0, 2) ^ gmul(s1, 3) ^ s2 ^ s3;
        a[1] = s0 ^ gmul(s1, 2) ^ gmul(s2, 3) ^ s3;
        a[2] = s0 ^ s1 ^ gmul(s2, 2) ^ gmul(s3, 3);
        a[3] = gmul(s0, 3) ^ s1 ^ s2 ^ gmul(s3, 2);
    }
}

fn add_round_key(block: &mut [u8; 16], round_key: &[u8]) {
    for i in 0..16 {
        block[i] ^= round_key[i];
    }
}

// ---------------------------------------------------------------------------
// SHA-1 (FIPS 180-4)
// ---------------------------------------------------------------------------

/// Incremental SHA-1.
pub struct Sha1 {
    state: [u32; 5],
    buffer: [u8; 64],
    buf_len: usize,
    len_bits: u64,
}

impl Default for Sha1 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha1 {
    pub fn new() -> Self {
        Self {
            state: [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0],
            buffer: [0u8; 64],
            buf_len: 0,
            len_bits: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.len_bits = self.len_bits.wrapping_add((data.len() as u64) * 8);
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            let take = need.min(data.len());
            self.buffer[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buffer;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        let mut chunks = data.chunks_exact(64);
        for block in &mut chunks {
            let mut b = [0u8; 64];
            b.copy_from_slice(block);
            self.compress(&b);
        }
        let rem = chunks.remainder();
        if !rem.is_empty() {
            self.buffer[..rem.len()].copy_from_slice(rem);
            self.buf_len = rem.len();
        }
        // NOTE: when `rem` is empty we must NOT reset buf_len — the bytes left over
        // from the partial-buffer fill above are still pending in self.buffer.
    }

    pub fn finalize(mut self) -> [u8; 20] {
        let total_bits = self.len_bits;
        // Padding: 0x80, zeros until 56 mod 64, then the 64-bit big-endian length.
        self.update_raw_padding(&[0x80]);
        while self.buf_len != 56 {
            self.update_raw_padding(&[0x00]);
        }
        let len_bytes = total_bits.to_be_bytes();
        self.update_raw_padding(&len_bytes[..]);
        let mut out = [0u8; 20];
        for (i, w) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
        }
        out
    }

    /// Feed padding bytes without touching the length counter.
    fn update_raw_padding(&mut self, data: &[u8]) {
        for &b in data {
            self.buffer[self.buf_len] = b;
            self.buf_len += 1;
            if self.buf_len == 64 {
                let block = self.buffer;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = self.state;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k);
            if i < 20 {
                f = (b & c) | ((!b) & d);
                k = 0x5a827999;
            } else if i < 40 {
                f = b ^ c ^ d;
                k = 0x6ed9eba1;
            } else if i < 60 {
                f = (b & c) | (b & d) | (c & d);
                k = 0x8f1bbcdc;
            } else {
                f = b ^ c ^ d;
                k = 0xca62c1d6;
            }
            let tmp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = tmp;
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
    }
}

// ---------------------------------------------------------------------------
// HMAC-SHA1 (RFC 2104)
// ---------------------------------------------------------------------------

/// One-shot HMAC-SHA1.
pub fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    const BLOCK: usize = 64;
    let mut k = [0u8; BLOCK];
    k[..key.len().min(BLOCK)].copy_from_slice(&key[..key.len().min(BLOCK)]);
    if key.len() > BLOCK {
        let mut h = Sha1::new();
        h.update(key);
        let digest = h.finalize();
        k.copy_from_slice(&digest);
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Sha1::new();
    inner.update(&ipad);
    inner.update(data);
    let inner_digest = inner.finalize();
    let mut outer = Sha1::new();
    outer.update(&opad);
    outer.update(&inner_digest);
    outer.finalize()
}

/// Minimal streaming HMAC-SHA1 used by the SRTP session (avoids recomputing the key
/// blocks per update).
pub struct HmacSha1State {
    inner: Sha1,
    outer: Sha1,
}

impl HmacSha1State {
    pub fn new(key: &[u8]) -> Self {
        const BLOCK: usize = 64;
        let mut k = [0u8; BLOCK];
        k[..key.len().min(BLOCK)].copy_from_slice(&key[..key.len().min(BLOCK)]);
        let ipad = {
            let mut t = [0x36u8; BLOCK];
            for i in 0..BLOCK {
                t[i] ^= k[i];
            }
            t
        };
        let opad = {
            let mut t = [0x5cu8; BLOCK];
            for i in 0..BLOCK {
                t[i] ^= k[i];
            }
            t
        };
        let mut inner = Sha1::new();
        inner.update(&ipad);
        let mut outer = Sha1::new();
        outer.update(&opad);
        Self { inner, outer }
    }

    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    pub fn finalize(mut self) -> [u8; 20] {
        let inner_digest = self.inner.finalize();
        self.outer.update(&inner_digest);
        self.outer.finalize()
    }
}

// ---------------------------------------------------------------------------
// Key derivation (RFC 3711 §4.3.1 with the §4.3.3 AES-CM PRF)
// ---------------------------------------------------------------------------

/// KDF labels (RFC 3711 §4.3.1; FFmpeg `ff_srtp_set_crypto` uses the same).
pub const KDF_LABEL_CIPHER_KEY: u8 = 0x00;
pub const KDF_LABEL_AUTH_KEY: u8 = 0x01;
pub const KDF_LABEL_SALT: u8 = 0x02;
pub const KDF_LABEL_RTCP_CIPHER_KEY: u8 = 0x03;
pub const KDF_LABEL_RTCP_SALT: u8 = 0x05;
pub const KDF_LABEL_RTCP_AUTH_KEY: u8 = 0x04;

/// PRF+(key, x): AES-CM keystream over a fixed 16-byte input block.
///
/// FFmpeg `derive_key`: input = master_salt‖0x0000 with `input[7] ^= label` — the
/// right-aligned key-id XOR (index r = 0 because HAP uses key derivation rate 0,
/// so key_id = label‖000000 and x = key_id XOR salt right-aligned lands the label
/// byte at position 7 of the 16-byte block).
fn derive_key(aes: &Aes128, salt: &[u8; 14], label: u8, out: &mut [u8]) {
    let mut input = [0u8; 16];
    input[..14].copy_from_slice(salt);
    input[7] ^= label;
    encrypt_counter(aes, &input, out);
}

/// AES counter mode: keystream_i = E(k, iv[:14] ‖ BE16(i)) XORed into `out`.
fn encrypt_counter(aes: &Aes128, iv: &[u8; 16], out: &mut [u8]) {
    let mut counter_iv = *iv;
    let mut outpos = 0usize;
    let mut i: u16 = 0;
    while outpos < out.len() {
        counter_iv[14..16].copy_from_slice(&i.to_be_bytes());
        let mut block = counter_iv;
        aes.encrypt_block(&mut block);
        let take = (out.len() - outpos).min(16);
        // hearthcam: FIX — AES-CM (RFC 3711 §4.1) XORs the keystream into the
        // payload; the upstream code overwrote it with the raw keystream block,
        // which silently destroyed data on encrypt and made decrypt a no-op
        // (zero-payload KDF derivation masked the bug because 0 ^ k == k).
        for (o, b) in out[outpos..outpos + take].iter_mut().zip(&block[..take]) {
            *o ^= *b;
        }
        outpos += take;
        i = i.wrapping_add(1);
    }
}

/// Create a packet IV per RFC 3711 §4.1.1 / FFmpeg `create_iv`.
pub fn create_iv(salt: &[u8; 14], index: u64, ssrc: u32) -> [u8; 16] {
    // FFmpeg create_iv: iv[4..8] = ssrc BE, then iv[6..14] ^= index BE8 (XOR — the
    // overlap with ssrc bytes 2..4 MUST be preserved), then iv[0..14] ^= salt.
    let mut iv = [0u8; 16];
    iv[4..8].copy_from_slice(&ssrc.to_be_bytes());
    let index_be = index.to_be_bytes();
    for i in 0..8 {
        iv[6 + i] ^= index_be[i];
    }
    for i in 0..14 {
        iv[i] ^= salt[i];
    }
    iv
}

// ---------------------------------------------------------------------------
// SRTP session context
// ---------------------------------------------------------------------------

/// One SRTP crypto suite. HAP cameras use AES_CM_128_HMAC_SHA1_80 (suite byte 0x00
/// in the SetupEndpoints SRTP parameter); that is the only one implemented here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SrtpSuite {
    AesCm128HmacSha180,
}

impl SrtpSuite {
    /// The suite byte carried in the controller's VIDEO/AUDIO_SRTP_PARAM CRYPTO TLV.
    pub fn byte(self) -> u8 {
        match self {
            Self::AesCm128HmacSha180 => 0x00,
        }
    }

    /// Parse the CRYPTO byte from a SetupEndpoints SRTP parameter (HAP-python
    /// SRTP_CRYPTO_SUITES).
    pub fn from_byte(b: u8) -> Option<Self> {
        match b {
            0x00 => Some(Self::AesCm128HmacSha180),
            _ => None,
        }
    }
}

/// Per-stream SRTP session state (FFmpeg SRTPContext equivalent, RTP direction).
pub struct SrtpSession {
    suite: SrtpSuite,
    master_key: [u8; 16],
    master_salt: [u8; 14],
    rtp_key: [u8; 16],
    rtp_salt: [u8; 14],
    rtp_auth: [u8; 20],
    /// Auth tag truncation in bytes (10 for the _80 suite).
    hmac_size: usize,
    aes: Aes128,
    seq_largest: u16,
    seq_initialized: bool,
    roc: u32,
}

impl Drop for SrtpSession {
    fn drop(&mut self) {
        // Best-effort key zeroization of the local buffers we own.
        let mut mk = self.master_key;
        mk.zeroize();
        self.master_key = mk;
        let mut ms = self.master_salt;
        ms.zeroize();
        self.master_salt = ms;
        let mut rk = self.rtp_key;
        rk.zeroize();
        self.rtp_key = rk;
        let mut ra = self.rtp_auth;
        ra.zeroize();
        self.rtp_auth = ra;
    }
}

impl SrtpSession {
    /// Build a session from a master key (16 B) and master salt (14 B) — exactly the
    /// bytes the Home app puts into VIDEO_SRTP_PARAM / AUDIO_SRTP_PARAM.
    pub fn new(suite: SrtpSuite, master_key: [u8; 16], master_salt: &[u8; 14]) -> Self {
        let aes = Aes128::new(&master_key);
        let mut rtp_key = [0u8; 16];
        derive_key(&aes, master_salt, KDF_LABEL_CIPHER_KEY, &mut rtp_key);
        let mut rtp_salt = [0u8; 14];
        derive_key(&aes, master_salt, KDF_LABEL_SALT, &mut rtp_salt);
        let mut rtp_auth = [0u8; 20];
        derive_key(&aes, master_salt, KDF_LABEL_AUTH_KEY, &mut rtp_auth);
        Self {
            suite,
            master_key,
            master_salt: *master_salt,
            rtp_key,
            rtp_salt,
            rtp_auth,
            hmac_size: 10,
            aes,
            seq_largest: 0,
            seq_initialized: false,
            roc: 0,
        }
    }

    pub fn rtp_key(&self) -> &[u8; 16] {
        &self.rtp_key
    }
    pub fn rtp_salt(&self) -> &[u8; 14] {
        &self.rtp_salt
    }
    pub fn rtp_auth(&self) -> &[u8; 20] {
        &self.rtp_auth
    }
    pub fn hmac_size(&self) -> usize {
        self.hmac_size
    }
    pub fn master_salt(&self) -> &[u8; 14] {
        &self.master_salt
    }
    pub fn suite(&self) -> SrtpSuite {
        self.suite
    }

    /// Seed the rollover counter.
    ///
    /// A receiver that joins mid-stream sees an arbitrary 16-bit sequence
    /// number and cannot know how many times it has already wrapped; the real
    /// controller infers ROC from the SRTP context it has been keeping. Tests
    /// that decrypt a capture starting mid-stream need to set it explicitly.
    pub fn set_rollover_counter(&mut self, roc: u32) {
        self.roc = roc;
        self.seq_initialized = false;
    }

    /// Current full 48-bit sequence number (ROC << 16 | seq).
    pub fn index(&self) -> u64 {
        ((self.roc as u64) << 16) | self.seq_largest as u64
    }

    /// Encrypt a complete RTP packet (header + payload) in place and append the
    /// truncated HMAC-SHA1 auth tag. Mirrors FFmpeg `ff_srtp_encrypt` (RTP path):
    ///   1. seq = BE16(buf[2..4]), ssrc = BE32(buf[8..12])
    ///   2. ROC update: seq < seq_largest ⇒ roc += 1; seq_largest = seq
    ///   3. index = seq | (roc << 16)
    ///   4. skip RTP header (12 B) + CSRC list + the ENTIRE header extension
    ///      (FFmpeg skips extension header AND body: `ext = (BE16(buf+2)+1)*4`)
    ///   5. payload ^= AES-CM keystream (rtp_key, IV from rtp_salt/index/ssrc)
    ///   6. tag = HMAC-SHA1(rtp_auth, entire packet ‖ roc BE32)[0..10], appended
    ///
    /// Returns the new total length (input length + hmac_size).
    pub fn encrypt_rtp(&mut self, packet: &mut Vec<u8>) -> usize {
        debug_assert!(packet.len() >= 12);
        let seq = u16::from_be_bytes([packet[2], packet[3]]);
        let ssrc = u32::from_be_bytes([packet[8], packet[9], packet[10], packet[11]]);

        if self.seq_initialized && seq < self.seq_largest {
            self.roc = self.roc.wrapping_add(1);
        }
        self.seq_largest = seq;
        self.seq_initialized = true;
        let index = (self.roc as u64) << 16 | seq as u64;

        // Locate the payload after fixed header + CSRC + extension (extension is
        // skipped entirely, matching FFmpeg — its body is not encrypted).
        let cc = (packet[0] & 0x0f) as usize;
        let has_ext = (packet[0] & 0x10) != 0;
        let mut off = 12 + cc * 4;
        if has_ext && packet.len() >= off + 4 {
            let words = u16::from_be_bytes([packet[off + 2], packet[off + 3]]) as usize;
            off += 4 + words * 4;
        }
        if off > packet.len() {
            off = packet.len();
        }

        // Encrypt payload in place.
        let iv = create_iv(&self.rtp_salt, index, ssrc);
        encrypt_counter(&self.aes, &iv, &mut packet[off..]);

        // Auth: HMAC over the entire packet (header + csrc + ext + encrypted
        // payload), then the 4-byte ROC, truncated to hmac_size.
        let mut hmac = HmacSha1State::new(&self.rtp_auth);
        hmac.update(packet);
        hmac.update(&self.roc.to_be_bytes());
        let digest = hmac.finalize();
        packet.extend_from_slice(&digest[..self.hmac_size]);
        packet.len()
    }

    /// Verify + decrypt an RTP packet in place (used by round-trip tests; the camera
    /// send path never calls this). Returns Ok(false) when the auth tag mismatches.
    pub fn decrypt_rtp(&mut self, packet: &mut [u8]) -> Result<bool, &'static str> {
        if packet.len() < 12 + self.hmac_size {
            return Err("packet too short");
        }
        let body_len = packet.len() - self.hmac_size;
        let seq = u16::from_be_bytes([packet[2], packet[3]]);
        let ssrc = u32::from_be_bytes([packet[8], packet[9], packet[10], packet[11]]);

        if self.seq_initialized && seq < self.seq_largest {
            self.roc = self.roc.wrapping_add(1);
        }
        self.seq_largest = seq;
        self.seq_initialized = true;
        let index = (self.roc as u64) << 16 | seq as u64;

        let cc = (packet[0] & 0x0f) as usize;
        let has_ext = (packet[0] & 0x10) != 0;
        let mut off = 12 + cc * 4;
        if has_ext && packet.len() >= off + 4 {
            let words = u16::from_be_bytes([packet[off + 2], packet[off + 3]]) as usize;
            off += 4 + words * 4;
        }
        if off > body_len {
            return Err("extension overruns packet");
        }

        // Verify auth over packet[0..body_len] + ROC.
        let mut hmac = HmacSha1State::new(&self.rtp_auth);
        hmac.update(&packet[..body_len]);
        hmac.update(&self.roc.to_be_bytes());
        let digest = hmac.finalize();
        if digest[..self.hmac_size] != packet[body_len..] {
            return Ok(false);
        }

        let iv = create_iv(&self.rtp_salt, index, ssrc);
        encrypt_counter(&self.aes, &iv, &mut packet[off..body_len]);
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    // -- AES-128: FIPS-197 appendix C.1 ---------------------------------------
    #[test]
    fn aes128_fips197_c1() {
        let key: [u8; 16] = hex("000102030405060708090a0b0c0d0e0f")
            .try_into()
            .unwrap();
        let aes = Aes128::new(&key);
        let mut block: [u8; 16] = hex("00112233445566778899aabbccddeeff")
            .try_into()
            .unwrap();
        aes.encrypt_block(&mut block);
        assert_eq!(
            hex("69c4e0d86a7b0430d8cdb78070b4c55a"),
            block.to_vec(),
            "FIPS-197 C.1 AES-128"
        );
    }

    // -- AES-128: RFC 3711 appendix B.2 keystream vectors --------------------
    #[test]
    fn aes128_rfc3711_b2_keystream() {
        let mut key = [0u8; 16];
        key.copy_from_slice(&hex("2B7E151628AED2A6ABF7158809CF4F3C"));
        let aes = Aes128::new(&key);
        // Counter block 0: salt pre-shifted into bytes 0..13, counter 0x0000.
        let mut iv: [u8; 16] = hex("F0F1F2F3F4F5F6F7F8F9FAFBFCFD0000")
            .try_into()
            .unwrap();
        aes.encrypt_block(&mut iv);
        assert_eq!(
            hex("E03EAD0935C95E80E166B16DD92B4EB4"),
            iv.to_vec(),
            "B.2 block 0"
        );
        // Counter block 1.
        let mut iv: [u8; 16] = hex("F0F1F2F3F4F5F6F7F8F9FAFBFCFD0001")
            .try_into()
            .unwrap();
        aes.encrypt_block(&mut iv);
        assert_eq!(
            hex("D23513162B02D0F72A43A2FE4A5F97AB"),
            iv.to_vec(),
            "B.2 block 1"
        );
    }

    // -- SHA-1: FIPS 180-4 vectors --------------------------------------------
    #[test]
    fn sha1_abc() {
        let mut h = Sha1::new();
        h.update(b"abc");
        assert_eq!(
            hex("a9993e364706816aba3e25717850c26c9cd0d89d"),
            h.finalize().to_vec()
        );
    }

    #[test]
    fn sha1_multiblock_and_empty() {
        let mut h = Sha1::new();
        h.update(b"abc");
        // FIPS 180-4 56-byte vector, streamed in two parts.
        h.update(b"dbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq");
        assert_eq!(
            hex("84983e441c3bd26ebaae4aa1f95129e5e54670f1"),
            h.finalize().to_vec()
        );
        let mut e = Sha1::new();
        assert_eq!(
            hex("da39a3ee5e6b4b0d3255bfef95601890afd80709"),
            e.finalize().to_vec(),
            "empty"
        );
    }

    // -- HMAC-SHA1: RFC 2202 test case 1 --------------------------------------
    #[test]
    fn hmac_sha1_rfc2202_1() {
        let key = [0x0bu8; 20];
        assert_eq!(
            hex("b617318655057264e28bc0b6fb378c8ef146be00"),
            hmac_sha1(&key, b"Hi There").to_vec()
        );
        // Streaming wrapper must match the one-shot function.
        let mut s = HmacSha1State::new(&key);
        s.update(b"Hi ");
        s.update(b"There");
        assert_eq!(
            hex("b617318655057264e28bc0b6fb378c8ef146be00"),
            s.finalize().to_vec()
        );
    }

    // -- KDF: RFC 3711 appendix B.3 -------------------------------------------
    #[test]
    fn kdf_rfc3711_b3() {
        let mut mk = [0u8; 16];
        mk.copy_from_slice(&hex("E1F97A0D3E018BE0D64FA32C06DE4139"));
        let mut ms = [0u8; 14];
        ms.copy_from_slice(&hex("0EC675AD498AFEEBB6960B3AABE6"));
        let aes = Aes128::new(&mk);

        let mut cipher_key = [0u8; 16];
        derive_key(&aes, &ms, KDF_LABEL_CIPHER_KEY, &mut cipher_key);
        assert_eq!(
            hex("C61E7A93744F39EE10734AFE3FF7A087"),
            cipher_key.to_vec(),
            "B.3 cipher key"
        );

        let mut salt16 = [0u8; 16];
        derive_key(&aes, &ms, KDF_LABEL_SALT, &mut salt16);
        assert_eq!(
            hex("30CBBC08863D8C85D49DB34A9AE17AC6"),
            salt16.to_vec(),
            "B.3 salt (first 14 bytes are the session salt)"
        );

        // Auth key (20 bytes = block counter 0 fully + first 4 bytes of block 1).
        let mut auth = [0u8; 20];
        derive_key(&aes, &ms, KDF_LABEL_AUTH_KEY, &mut auth);
        let mut expect = hex("CEBE321F6FF7716B6FD4AB49AF256A15");
        expect.extend_from_slice(&hex("6D38BAA48F0A0ACF3C34E2359E6CDBCE")[..4]);
        assert_eq!(expect.to_vec(), auth.to_vec(), "B.3 auth key");
    }

    // -- create_iv + full encrypt/decrypt round trip --------------------------
    #[test]
    fn srtp_round_trip() {
        let master_key: [u8; 16] = hex("2B7E151628AED2A6ABF7158809CF4F3C")
            .try_into()
            .unwrap();
        let master_salt: [u8; 14] = hex("F0F1F2F3F4F5F6F7F8F9FAFBFCFD")
            .try_into()
            .unwrap();
        let mut s = SrtpSession::new(SrtpSuite::AesCm128HmacSha180, master_key, &master_salt);

        // A synthetic RTP packet: V=2 P=0 X=0 CC=0, PT=99 marker=1 (0x63|0x80 = 0xe3;
        // NOT 0xe1 — that is marker + PT 97, which the decoder would route to RTCP),
        // seq=4242, ssrc=0x12345678, 4 payload bytes.
        let mut pkt: Vec<u8> = vec![
            0x80, 0xe3, 0x10, 0x92, // flags, PT 99 + marker, seq 4242
            0x00, 0x00, 0x00, 0x00, // timestamp 0
            0x12, 0x34, 0x56, 0x78, // ssrc
            0xaa, 0xbb, 0xcc, 0xdd,
        ];
        let orig = pkt.clone();
        let len = s.encrypt_rtp(&mut pkt);
        assert_eq!(len, pkt.len());
        assert_eq!(pkt[..12], orig[..12], "RTP header stays plaintext");
        assert_ne!(pkt[12..16], orig[12..16], "payload encrypted");
        assert_eq!(pkt.len(), orig.len() + 10, "10-byte auth tag appended");

        let mut enc = pkt.clone();
        assert!(s.decrypt_rtp(&mut enc).unwrap(), "auth tag verifies");
        // decrypt_rtp verifies + decrypts in place but leaves the tag appended.
        assert_eq!(orig, enc[..orig.len()], "round trip recovers the plaintext packet");
    }

    // -- decrypt rejects tampered packets -------------------------------------
    #[test]
    fn srtp_rejects_tamper() {
        let master_key: [u8; 16] = hex("2B7E151628AED2A6ABF7158809CF4F3C")
            .try_into()
            .unwrap();
        let master_salt: [u8; 14] = hex("F0F1F2F3F4F5F6F7F8F9FAFBFCFD")
            .try_into()
            .unwrap();
        let mut s = SrtpSession::new(SrtpSuite::AesCm128HmacSha180, master_key, &master_salt);
        let mut pkt: Vec<u8> = vec![0x80, 0x63, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0x05, 0x42];
        s.encrypt_rtp(&mut pkt);
        let last = pkt.len() - 1;
        pkt[last] ^= 0x01; // flip a tag bit
        assert!(!s.decrypt_rtp(&mut pkt).unwrap());
    }

    // -- ROC rollover: seq wrap increments the index high bits ---------------
    #[test]
    fn srtp_roc_rollover() {
        let master_key: [u8; 16] = hex("2B7E151628AED2A6ABF7158809CF4F3C")
            .try_into()
            .unwrap();
        let master_salt: [u8; 14] = hex("F0F1F2F3F4F5F6F7F8F9FAFBFCFD")
            .try_into()
            .unwrap();
        let mut s = SrtpSession::new(SrtpSuite::AesCm128HmacSha180, master_key, &master_salt);
        let mk_pkt = |seq: u16| -> Vec<u8> {
            let mut p = vec![0x80, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01];
            p[2..4].copy_from_slice(&seq.to_be_bytes());
            p.push(0x99);
            p
        };
        let mut a = mk_pkt(0xfffe);
        s.encrypt_rtp(&mut a);
        assert_eq!(s.index(), 0xfffe);
        let mut b = mk_pkt(0xffff);
        s.encrypt_rtp(&mut b);
        assert_eq!(s.index(), 0xffff);
        let mut c = mk_pkt(0x0000);
        s.encrypt_rtp(&mut c);
        assert_eq!(s.index(), 0x1_0000, "wrap past 0xffff bumps ROC");
    }

    // -- CSRC + extension: both skipped, ext body NOT encrypted (FFmpeg parity)
    #[test]
    fn srtp_csrc_ext_headers_plaintext() {
        let master_key: [u8; 16] = hex("2B7E151628AED2A6ABF7158809CF4F3C")
            .try_into()
            .unwrap();
        let master_salt: [u8; 14] = hex("F0F1F2F3F4F5F6F7F8F9FAFBFCFD")
            .try_into()
            .unwrap();
        let mut s = SrtpSession::new(SrtpSuite::AesCm128HmacSha180, master_key, &master_salt);
        // Layout: RTP hdr(12) | csrc(4) | ext hdr(4: profile+1 word) | ext body(4) | payload(1)
        let mut pkt: Vec<u8> = vec![
            0x91, 0x40, 0x00, 0x07, // CC=1 X=1 PT=64 seq=7
            0, 0, 0, 0, // ts
            0, 0, 0, 0x0a, // ssrc=10
            0xde, 0xad, 0xbe, 0xef, // csrc
            0x11, 0x22, // profile-specific
            0, 1, // ext length = 1 word
            0xca, 0xfe, 0xba, 0xbe, // ext body — FFmpeg skips the whole extension
            0x77, // payload
        ];
        let prefix_len = 12 + 4 + 4; // through the ext header (offset 20)
        let plain_prefix: Vec<u8> = pkt[..prefix_len].to_vec();
        let ext_body: Vec<u8> = pkt[20..24].to_vec();
        s.encrypt_rtp(&mut pkt);
        assert_eq!(plain_prefix, pkt[..prefix_len], "hdr/csrc/ext-header plaintext");
        assert_eq!(ext_body, pkt[20..24], "ext body skipped by FFmpeg semantics");
        assert_ne!(0x77, pkt[24], "payload encrypted");
    }
}