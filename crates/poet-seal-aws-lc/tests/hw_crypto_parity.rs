//! Bit-exact parity between `poet-seal-aws-lc` hardware-accelerated cryptography (`aws-lc-rs`
//! ARMv8/v9 SHA2/SHA3/AES/NEON or x86 AES-NI/SHA-NI/AVX2) and pure-scalar references across:
//! - FIPS 180-4 SHA-512 known-answer vectors and 1,000-event `poet-seal` hash chains
//! - RFC 8032 Ed25519 test vectors 1, 2, 3
//! - RFC 10073 Appendix E `id-MLDSA65-Ed25519-SHA512` composite vectors and bit-flip rejections
//! - NIST SP 800-38D AES-256-GCM test cases 14 and 16 against a pure-scalar AES-256-GCM reference

use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use base64::{engine::general_purpose::STANDARD, Engine};
use poet_seal::{verify_composite, Chain, Digest, Part, Signer, Verifier, DIGEST_BYTES};
use poet_seal_aws_lc::{AwsLc, HybridKey};
use serde_json::{json, Value};

const SHA512_K: [u64; 80] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];

/// Pure-scalar FIPS 180-4 SHA-512 reference with zero hardware intrinsics.
struct ScalarSha512;

impl Digest for ScalarSha512 {
    fn digest(&self, bytes: &[u8]) -> [u8; DIGEST_BYTES] {
        let mut h: [u64; 8] = [
            0x6a09e667f3bcc908,
            0xbb67ae8584caa73b,
            0x3c6ef372fe94f82b,
            0xa54ff53a5f1d36f1,
            0x510e527fade682d1,
            0x9b05688c2b3e6c1f,
            0x1f83d9abfb41bd6b,
            0x5be0cd19137e2179,
        ];
        let bit_len: u128 = (bytes.len() as u128) * 8;
        let mut padded = Vec::with_capacity(bytes.len() + 144);
        padded.extend_from_slice(bytes);
        padded.push(0x80);
        while padded.len() % 128 != 112 {
            padded.push(0);
        }
        padded.extend_from_slice(&bit_len.to_be_bytes());

        for block in padded.as_chunks::<128>().0 {
            let mut w = [0u64; 80];
            for i in 0..16 {
                w[i] = u64::from_be_bytes(block[8 * i..8 * (i + 1)].try_into().unwrap());
            }
            for i in 16..80 {
                let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
                let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
                w[i] = w[i - 16]
                    .wrapping_add(s0)
                    .wrapping_add(w[i - 7])
                    .wrapping_add(s1);
            }
            let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
            for i in 0..80 {
                let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
                let ch = (e & f) ^ ((!e) & g);
                let temp1 = hh
                    .wrapping_add(s1)
                    .wrapping_add(ch)
                    .wrapping_add(SHA512_K[i])
                    .wrapping_add(w[i]);
                let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
                let maj = (a & b) ^ (a & c) ^ (b & c);
                let temp2 = s0.wrapping_add(maj);

                hh = g;
                g = f;
                f = e;
                e = d.wrapping_add(temp1);
                d = c;
                c = b;
                b = a;
                a = temp1.wrapping_add(temp2);
            }
            for (slot, delta) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
                *slot = slot.wrapping_add(delta);
            }
        }

        let mut out = [0u8; 64];
        for (i, word) in h.iter().enumerate() {
            out[8 * i..8 * (i + 1)].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

/// Pure-scalar FIPS 197 AES-256 + NIST SP 800-38D GCM reference.
const AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

fn xtime(b: u8) -> u8 {
    (b << 1) ^ if (b & 0x80) != 0 { 0x1b } else { 0 }
}

fn aes256_expand_key(key: &[u8; 32]) -> [[u8; 16]; 15] {
    let mut w = [[0u8; 4]; 60];
    for i in 0..8 {
        w[i].copy_from_slice(&key[4 * i..4 * (i + 1)]);
    }
    let mut rcon = 1u8;
    for i in 8..60 {
        let mut t = w[i - 1];
        if i % 8 == 0 {
            t = [
                AES_SBOX[t[1] as usize] ^ rcon,
                AES_SBOX[t[2] as usize],
                AES_SBOX[t[3] as usize],
                AES_SBOX[t[0] as usize],
            ];
            rcon = xtime(rcon);
        } else if i % 8 == 4 {
            for b in &mut t {
                *b = AES_SBOX[*b as usize];
            }
        }
        for j in 0..4 {
            w[i][j] = w[i - 8][j] ^ t[j];
        }
    }
    let mut rk = [[0u8; 16]; 15];
    for r in 0..15 {
        for c in 0..4 {
            rk[r][4 * c..4 * (c + 1)].copy_from_slice(&w[4 * r + c]);
        }
    }
    rk
}

fn aes256_encrypt_block(rk: &[[u8; 16]; 15], input: [u8; 16]) -> [u8; 16] {
    let mut s = input;
    for (b, k) in s.iter_mut().zip(&rk[0]) {
        *b ^= *k;
    }
    for (round, round_key) in rk.iter().enumerate().skip(1) {
        for b in &mut s {
            *b = AES_SBOX[*b as usize];
        }
        // ShiftRows (column-major state)
        let t = s;
        s[1] = t[5];
        s[5] = t[9];
        s[9] = t[13];
        s[13] = t[1];
        s[2] = t[10];
        s[6] = t[14];
        s[10] = t[2];
        s[14] = t[6];
        s[3] = t[15];
        s[7] = t[3];
        s[11] = t[7];
        s[15] = t[11];
        if round < 14 {
            for c in 0..4 {
                let i = 4 * c;
                let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
                let x = a0 ^ a1 ^ a2 ^ a3;
                s[i] = a0 ^ x ^ xtime(a0 ^ a1);
                s[i + 1] = a1 ^ x ^ xtime(a1 ^ a2);
                s[i + 2] = a2 ^ x ^ xtime(a2 ^ a3);
                s[i + 3] = a3 ^ x ^ xtime(a3 ^ a0);
            }
        }
        for (b, k) in s.iter_mut().zip(round_key) {
            *b ^= *k;
        }
    }
    s
}

fn ghash_mul(x: u128, y: u128) -> u128 {
    let mut z = 0u128;
    let mut v = y;
    for bit in 0..128 {
        if ((x >> (127 - bit)) & 1) != 0 {
            z ^= v;
        }
        let lsb = (v & 1) != 0;
        v >>= 1;
        if lsb {
            v ^= 0xe100_0000_0000_0000_0000_0000_0000_0000u128;
        }
    }
    z
}

fn ghash(h: u128, aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let mut y = 0u128;
    for data in [aad, ct] {
        for chunk in data.chunks(16) {
            let mut block = [0u8; 16];
            block[..chunk.len()].copy_from_slice(chunk);
            y = ghash_mul(y ^ u128::from_be_bytes(block), h);
        }
    }
    let mut len_block = [0u8; 16];
    len_block[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    len_block[8..].copy_from_slice(&((ct.len() as u64) * 8).to_be_bytes());
    y = ghash_mul(y ^ u128::from_be_bytes(len_block), h);
    y.to_be_bytes()
}

fn scalar_aes256_gcm_seal(
    key: &[u8; 32],
    iv: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> (Vec<u8>, [u8; 16]) {
    let rk = aes256_expand_key(key);
    let h = u128::from_be_bytes(aes256_encrypt_block(&rk, [0u8; 16]));
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(iv);
    j0[15] = 1;
    let s_j0 = aes256_encrypt_block(&rk, j0);

    let mut ct = Vec::with_capacity(plaintext.len());
    let mut ctr = 2u32;
    for chunk in plaintext.chunks(16) {
        let mut cb = j0;
        cb[12..16].copy_from_slice(&ctr.to_be_bytes());
        ctr = ctr.wrapping_add(1);
        let keystream = aes256_encrypt_block(&rk, cb);
        for (&p, &k) in chunk.iter().zip(&keystream) {
            ct.push(p ^ k);
        }
    }
    let g = ghash(h, aad, &ct);
    let mut tag = [0u8; 16];
    for i in 0..16 {
        tag[i] = g[i] ^ s_j0[i];
    }
    (ct, tag)
}

fn hex_decode(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn hardware_crypto_matches_scalar_and_standard_vectors_bit_for_bit() {
    // 1. FIPS 180-4 SHA-512 known-answer test vectors: AwsLc == ScalarSha512 == NIST hex.
    let sha_vectors: [(&[u8], &str); 3] = [
        (
            b"",
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce\
             47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
        ),
        (
            b"abc",
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        ),
        (
            b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno\
              ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
            "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018\
             501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909",
        ),
    ];
    for (msg, expected_hex) in sha_vectors {
        let expected = hex_decode(expected_hex);
        let hw = AwsLc.digest(msg);
        let sw = ScalarSha512.digest(msg);
        assert_eq!(hw.as_slice(), expected.as_slice(), "AwsLc SHA-512 KAT");
        assert_eq!(sw.as_slice(), expected.as_slice(), "Scalar SHA-512 KAT");
    }

    // 1 MiB deterministic payload parity across AwsLc and pure-scalar SHA-512.
    let big: Vec<u8> = (0usize..(1024 * 1024))
        .map(|i| ((i.wrapping_mul(31) ^ (i >> 7)) & 0xff) as u8)
        .collect();
    assert_eq!(AwsLc.digest(&big), ScalarSha512.digest(&big));

    // 2. 1,000-event poet-seal hash chain parity: AwsLc and ScalarSha512 produce identical links,
    //    identical heads, and cross-verify identically.
    let key = HybridKey::from_seeds(&[0x42; 64]).unwrap();
    let domain = b"poet-seal-hw-parity-1\n";
    let mut hw_chain = Chain::new(AwsLc);
    let mut sw_chain = Chain::new(ScalarSha512);
    for idx in 0..1_000usize {
        let ev = json!({"idx": idx, "host": "example.org", "ok": idx % 5 != 0});
        hw_chain.append(ev.clone()).unwrap();
        sw_chain.append(ev).unwrap();
    }
    let hw_record = hw_chain.seal(&key, domain).unwrap();
    let sw_record = sw_chain.seal(&key, domain).unwrap();
    assert_eq!(hw_record["head"], sw_record["head"]);
    assert_eq!(hw_record["events"], sw_record["events"]);
    assert_eq!(
        poet_seal::check(&AwsLc, domain, &sw_record)
            .unwrap()
            .events
            .len(),
        1_000
    );

    // 3. RFC 8032 Ed25519 Test Vectors 1, 2, 3 (public key, deterministic signature, verify).
    let ed_vectors = [
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
             085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
        (
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            "af82",
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
             18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        ),
    ];
    for (seed_hex, pk_hex, msg_hex, sig_hex) in ed_vectors {
        let mut seeds = [0x11u8; 64];
        seeds[..32].copy_from_slice(&hex_decode(seed_hex));
        let k = HybridKey::from_seeds(&seeds).unwrap();
        let pk = hex_decode(pk_hex);
        let msg = hex_decode(msg_hex);
        let expected_sig = hex_decode(sig_hex);
        assert_eq!(k.export_public_key(Part::Ed25519), pk);
        let sig = k.sign(Part::Ed25519, &msg).unwrap();
        assert_eq!(sig, expected_sig);
        assert!(AwsLc.verify(Part::Ed25519, &pk, &msg, &sig));
    }

    // 4. RFC 10073 Appendix E ML-DSA-65 + Ed25519 composite vectors + first/mid/last bit-flip
    //    rejection across both components.
    let vector: Value = serde_json::from_str(include_str!("vectors/rfc10073.json")).unwrap();
    let decode = |field: &str| STANDARD.decode(vector[field].as_str().unwrap()).unwrap();
    let pk = decode("pk");
    let message = b"The quick brown fox jumps over the lazy dog.";
    let context = b"The lethargic, colorless dog sat beneath the energetic, stationary fox.";
    for (field, ctx) in [("s", &[][..]), ("sWithContext", &context[..])] {
        let sig = decode(field);
        assert!(verify_composite(&AwsLc, &pk, message, ctx, &sig));
        for flip_idx in [0usize, 1654, 3308, 3309, 3340, sig.len() - 1] {
            let mut tampered = sig.clone();
            tampered[flip_idx] ^= 0x01;
            assert!(
                !verify_composite(&AwsLc, &pk, message, ctx, &tampered),
                "bit flip at {flip_idx} must fail verification"
            );
        }
    }

    // 5. NIST SP 800-38D AES-256-GCM Test Cases 14 and 16: aws-lc-rs == pure-scalar AES-256-GCM.
    let gcm_vectors = [
        (
            "0000000000000000000000000000000000000000000000000000000000000000",
            "000000000000000000000000",
            "",
            "00000000000000000000000000000000",
            "cea7403d4d606b6e074ec5d3baf39d18",
            "d0d1c8a799996bf0265b98b5d48ab919",
        ),
        (
            "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
            "cafebabefacedbaddecaf888",
            "feedfacedeadbeeffeedfacedeadbeefabaddad2",
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa\
             8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
            "76fc6ece0f4e1768cddf8853bb2d551b",
        ),
    ];
    for (key_hex, iv_hex, aad_hex, pt_hex, ct_hex, tag_hex) in gcm_vectors {
        let key_bytes: [u8; 32] = hex_decode(key_hex).try_into().unwrap();
        let iv_bytes: [u8; 12] = hex_decode(iv_hex).try_into().unwrap();
        let aad = hex_decode(aad_hex);
        let pt = hex_decode(pt_hex);
        let expected_ct = hex_decode(ct_hex);
        let expected_tag = hex_decode(tag_hex);

        let (sw_ct, sw_tag) = scalar_aes256_gcm_seal(&key_bytes, &iv_bytes, &aad, &pt);
        assert_eq!(sw_ct, expected_ct, "scalar AES-256-GCM ct");
        assert_eq!(
            sw_tag.as_slice(),
            expected_tag.as_slice(),
            "scalar AES-256-GCM tag"
        );

        let hw_key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &key_bytes).unwrap());
        let mut buf = pt.clone();
        let hw_tag = hw_key
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(iv_bytes),
                Aad::from(aad.as_slice()),
                &mut buf,
            )
            .unwrap();
        assert_eq!(buf, expected_ct, "aws-lc AES-256-GCM ct");
        assert_eq!(
            hw_tag.as_ref(),
            expected_tag.as_slice(),
            "aws-lc AES-256-GCM tag"
        );

        // Tampered tag must be rejected.
        let mut combined = buf.clone();
        combined.extend_from_slice(hw_tag.as_ref());
        let last = combined.len() - 1;
        combined[last] ^= 0x01;
        assert!(hw_key
            .open_in_place(
                Nonce::assume_unique_for_key(iv_bytes),
                Aad::from(aad.as_slice()),
                &mut combined,
            )
            .is_err());
    }
}
