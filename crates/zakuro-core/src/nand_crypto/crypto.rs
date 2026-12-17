//! Minimal fixed-size AES-128 and RSA-2048 helpers for local NAND import.
//!
//! These implementations cover only the operations needed to verify a
//! user's own LocalFriendCodeSeed_B and to derive the 3DS CTRNAND key from
//! a user-supplied Boot9 dump and the OTP record in their NAND essentials.
//! No key material is stored in this file except public algorithm constants.

use sha2::Digest;

#[rustfmt::skip]
const SBOX: [u8; 256] = [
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

const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

fn xtime(value: u8) -> u8 {
    let shifted = value << 1;
    if value & 0x80 != 0 { shifted ^ 0x1b } else { shifted }
}

fn mul_gf(value: u8, factor: u8) -> u8 {
    let mut result = 0;
    let mut a = value;
    let mut b = factor;
    while b != 0 {
        if b & 1 != 0 {
            result ^= a;
        }
        a = xtime(a);
        b >>= 1;
    }
    result
}

fn expand_key(key: &[u8; 16]) -> [[u8; 16]; 11] {
    let mut words = [0u32; 44];
    for (index, chunk) in key.chunks_exact(4).enumerate() {
        words[index] = u32::from_be_bytes(chunk.try_into().unwrap());
    }
    for index in 4..44 {
        let mut temp = words[index - 1];
        if index % 4 == 0 {
            temp = temp.rotate_left(8);
            temp = u32::from_be_bytes([
                SBOX[(temp >> 24) as usize],
                SBOX[((temp >> 16) & 0xff) as usize],
                SBOX[((temp >> 8) & 0xff) as usize],
                SBOX[(temp & 0xff) as usize],
            ]);
            temp ^= (RCON[index / 4 - 1] as u32) << 24;
        }
        words[index] = words[index - 4] ^ temp;
    }
    let mut round_keys = [[0u8; 16]; 11];
    for round in 0..11 {
        for column in 0..4 {
            round_keys[round][column * 4..column * 4 + 4]
                .copy_from_slice(&words[round * 4 + column].to_be_bytes());
        }
    }
    round_keys
}

fn add_round_key(state: &mut [u8; 16], round_key: &[u8; 16]) {
    for (byte, key) in state.iter_mut().zip(round_key) {
        *byte ^= *key;
    }
}

fn shift_rows(state: &mut [u8; 16]) {
    let old = *state;
    for row in 1..4 {
        for column in 0..4 {
            state[column * 4 + row] = old[((column + row) % 4) * 4 + row];
        }
    }
}

fn invert_shift_rows(state: &mut [u8; 16]) {
    let old = *state;
    for row in 1..4 {
        for column in 0..4 {
            state[column * 4 + row] = old[((column + 4 - row) % 4) * 4 + row];
        }
    }
}

fn mix_columns(state: &mut [u8; 16]) {
    for column in 0..4 {
        let i = column * 4;
        let (a, b, c, d) = (state[i], state[i + 1], state[i + 2], state[i + 3]);
        state[i] = mul_gf(a, 2) ^ mul_gf(b, 3) ^ c ^ d;
        state[i + 1] = a ^ mul_gf(b, 2) ^ mul_gf(c, 3) ^ d;
        state[i + 2] = a ^ b ^ mul_gf(c, 2) ^ mul_gf(d, 3);
        state[i + 3] = mul_gf(a, 3) ^ b ^ c ^ mul_gf(d, 2);
    }
}

fn invert_mix_columns(state: &mut [u8; 16]) {
    for column in 0..4 {
        let i = column * 4;
        let (a, b, c, d) = (state[i], state[i + 1], state[i + 2], state[i + 3]);
        state[i] = mul_gf(a, 14) ^ mul_gf(b, 11) ^ mul_gf(c, 13) ^ mul_gf(d, 9);
        state[i + 1] = mul_gf(a, 9) ^ mul_gf(b, 14) ^ mul_gf(c, 11) ^ mul_gf(d, 13);
        state[i + 2] = mul_gf(a, 13) ^ mul_gf(b, 9) ^ mul_gf(c, 14) ^ mul_gf(d, 11);
        state[i + 3] = mul_gf(a, 11) ^ mul_gf(b, 13) ^ mul_gf(c, 9) ^ mul_gf(d, 14);
    }
}

pub fn aes128_encrypt_block(key: &[u8; 16], block: &mut [u8; 16]) {
    let round_keys = expand_key(key);
    add_round_key(block, &round_keys[0]);
    for round in 1..10 {
        for byte in block.iter_mut() {
            *byte = SBOX[*byte as usize];
        }
        shift_rows(block);
        mix_columns(block);
        add_round_key(block, &round_keys[round]);
    }
    for byte in block.iter_mut() {
        *byte = SBOX[*byte as usize];
    }
    shift_rows(block);
    add_round_key(block, &round_keys[10]);
}

pub fn aes128_decrypt_block(key: &[u8; 16], block: &mut [u8; 16]) {
    let mut inverse_sbox = [0u8; 256];
    for (index, value) in SBOX.iter().enumerate() {
        inverse_sbox[*value as usize] = index as u8;
    }
    let round_keys = expand_key(key);
    add_round_key(block, &round_keys[10]);
    for round in (1..10).rev() {
        invert_shift_rows(block);
        for byte in block.iter_mut() {
            *byte = inverse_sbox[*byte as usize];
        }
        add_round_key(block, &round_keys[round]);
        invert_mix_columns(block);
    }
    invert_shift_rows(block);
    for byte in block.iter_mut() {
        *byte = inverse_sbox[*byte as usize];
    }
    add_round_key(block, &round_keys[0]);
}

pub fn aes128_cbc_encrypt(key: &[u8; 16], iv: &[u8; 16], data: &mut [u8]) {
    let mut previous = *iv;
    for chunk in data.chunks_exact_mut(16) {
        for (byte, prev) in chunk.iter_mut().zip(&previous) {
            *byte ^= *prev;
        }
        let block: &mut [u8; 16] = chunk.try_into().unwrap();
        aes128_encrypt_block(key, block);
        previous = *block;
    }
}

pub fn aes128_cbc_decrypt(key: &[u8; 16], iv: &[u8; 16], data: &mut [u8]) {
    let mut previous = *iv;
    for chunk in data.chunks_exact_mut(16) {
        let mut block: [u8; 16] = chunk.try_into().unwrap();
        let cipher = block;
        aes128_decrypt_block(key, &mut block);
        for (byte, prev) in block.iter_mut().zip(&previous) {
            *byte ^= *prev;
        }
        chunk.copy_from_slice(&block);
        previous = cipher;
    }
}

/// XOR `data` with the AES-128-CTR keystream starting at big-endian
/// `counter`. The low 64 bits increment, matching the 3DS AES engine's
/// counter arithmetic for the ranges used here.
pub fn aes128_ctr_xor(key: &[u8; 16], counter: &mut [u8; 16], data: &mut [u8]) {
    let round_keys = expand_key(key);
    for chunk in data.chunks_mut(16) {
        let mut keystream = *counter;
        add_round_key(&mut keystream, &round_keys[0]);
        for round in 1..10 {
            for byte in keystream.iter_mut() {
                *byte = SBOX[*byte as usize];
            }
            shift_rows(&mut keystream);
            mix_columns(&mut keystream);
            add_round_key(&mut keystream, &round_keys[round]);
        }
        for byte in keystream.iter_mut() {
            *byte = SBOX[*byte as usize];
        }
        shift_rows(&mut keystream);
        add_round_key(&mut keystream, &round_keys[10]);
        for (byte, stream) in chunk.iter_mut().zip(&keystream) {
            *byte ^= *stream;
        }
        increment_counter(counter);
    }
}

fn increment_counter(counter: &mut [u8; 16]) {
    for byte in counter.iter_mut().rev() {
        let (next, overflow) = byte.overflowing_add(1);
        *byte = next;
        if !overflow {
            break;
        }
    }
}

pub fn increment_counter_by(counter: &mut [u8; 16], blocks: u64) {
    let low = u64::from_be_bytes(counter[8..16].try_into().unwrap());
    let (sum, carry) = low.overflowing_add(blocks);
    counter[8..16].copy_from_slice(&sum.to_be_bytes());
    if carry {
        let high = u64::from_be_bytes(counter[0..8].try_into().unwrap());
        counter[0..8].copy_from_slice(&high.wrapping_add(1).to_be_bytes());
    }
}

/// The 3DS hardware key generator for ordinary keyslots.
pub fn keygen_3ds(key_x: &[u8; 16], key_y: &[u8; 16]) -> [u8; 16] {
    const CONSTANT: u128 = 0x1FF9_E9AA_C5FE_0408_0245_91DC_5D52_768A;
    let x = u128::from_be_bytes(*key_x);
    let y = u128::from_be_bytes(*key_y);
    let normal = (x.rotate_left(2) ^ y).wrapping_add(CONSTANT).rotate_left(87);
    normal.to_be_bytes()
}

const RSA_LIMBS: usize = 64;
type RsaLimbs = [u32; RSA_LIMBS];

fn limbs_from_be(bytes: &[u8; 256]) -> RsaLimbs {
    let mut limbs = [0u32; RSA_LIMBS];
    for (index, chunk) in bytes.chunks_exact(4).rev().enumerate() {
        limbs[index] = u32::from_be_bytes(chunk.try_into().unwrap());
    }
    limbs
}

fn limbs_to_be(limbs: &RsaLimbs) -> [u8; 256] {
    let mut bytes = [0u8; 256];
    for (index, limb) in limbs.iter().enumerate() {
        let start = 256 - (index + 1) * 4;
        bytes[start..start + 4].copy_from_slice(&limb.to_be_bytes());
    }
    bytes
}

fn limbs_ge(a: &RsaLimbs, b: &RsaLimbs) -> bool {
    for index in (0..RSA_LIMBS).rev() {
        if a[index] != b[index] {
            return a[index] > b[index];
        }
    }
    true
}

fn limbs_sub(a: &RsaLimbs, b: &RsaLimbs) -> RsaLimbs {
    let mut out = [0u32; RSA_LIMBS];
    let mut borrow = 0u64;
    for index in 0..RSA_LIMBS {
        let left = a[index] as u64;
        let right = b[index] as u64 + borrow;
        if left >= right {
            out[index] = (left - right) as u32;
            borrow = 0;
        } else {
            out[index] = (left + (1u64 << 32) - right) as u32;
            borrow = 1;
        }
    }
    out
}

/// Montgomery multiplication with the product-reduction form.
fn montgomery_mul(a: &RsaLimbs, b: &RsaLimbs, modulus: &RsaLimbs, n0_inv: u32) -> RsaLimbs {
    let mut product = [0u32; RSA_LIMBS * 2 + 2];
    for i in 0..RSA_LIMBS {
        let mut carry = 0u64;
        for j in 0..RSA_LIMBS {
            let sum = product[i + j] as u64 + a[i] as u64 * b[j] as u64 + carry;
            product[i + j] = sum as u32;
            carry = sum >> 32;
        }
        let mut k = i + RSA_LIMBS;
        while carry != 0 {
            let sum = product[k] as u64 + carry;
            product[k] = sum as u32;
            carry = sum >> 32;
            k += 1;
        }
    }
    for i in 0..RSA_LIMBS {
        let m = product[i].wrapping_mul(n0_inv);
        let mut carry = 0u64;
        for j in 0..RSA_LIMBS {
            let sum = product[i + j] as u64 + m as u64 * modulus[j] as u64 + carry;
            product[i + j] = sum as u32;
            carry = sum >> 32;
        }
        let mut k = i + RSA_LIMBS;
        while carry != 0 {
            let sum = product[k] as u64 + carry;
            product[k] = sum as u32;
            carry = sum >> 32;
            k += 1;
        }
    }
    let mut result = [0u32; RSA_LIMBS];
    result.copy_from_slice(&product[RSA_LIMBS..RSA_LIMBS * 2]);
    let overflow = product[RSA_LIMBS * 2] != 0;
    if overflow || limbs_ge(&result, modulus) {
        result = limbs_sub(&result, modulus);
    }
    result
}

fn montgomery_inverse_n0(modulus_low: u32) -> u32 {
    let mut inverse = 1u32;
    for _ in 0..5 {
        inverse = inverse.wrapping_mul(2u32.wrapping_sub(modulus_low.wrapping_mul(inverse)));
    }
    inverse.wrapping_neg()
}

fn double_mod(value: &RsaLimbs, modulus: &RsaLimbs) -> RsaLimbs {
    let mut out = [0u32; RSA_LIMBS];
    let mut carry = 0u32;
    for index in 0..RSA_LIMBS {
        let next = (value[index] >> 31) & 1;
        out[index] = (value[index] << 1) | carry;
        carry = next;
    }
    if carry != 0 || limbs_ge(&out, modulus) {
        out = limbs_sub(&out, modulus);
    }
    out
}

fn montgomery_constants(modulus: &RsaLimbs) -> (RsaLimbs, RsaLimbs) {
    let mut r = [0u32; RSA_LIMBS];
    r[0] = 1;
    for _ in 0..2048 {
        r = double_mod(&r, modulus);
    }
    let mut r2 = r;
    for _ in 0..2048 {
        r2 = double_mod(&r2, modulus);
    }
    (r, r2)
}

fn rsa_modpow_65537(signature: &RsaLimbs, modulus: &RsaLimbs) -> RsaLimbs {
    let n0_inv = montgomery_inverse_n0(modulus[0]);
    let (r_mod_n, r2_mod_n) = montgomery_constants(modulus);
    let base_mont = montgomery_mul(signature, &r2_mod_n, modulus, n0_inv);
    let mut result = r_mod_n;
    let exponent = 0x10001u32;
    for bit in (0..17).rev() {
        result = montgomery_mul(&result, &result, modulus, n0_inv);
        if (exponent >> bit) & 1 != 0 {
            result = montgomery_mul(&result, &base_mont, modulus, n0_inv);
        }
    }
    let mut one = [0u32; RSA_LIMBS];
    one[0] = 1;
    montgomery_mul(&result, &one, modulus, n0_inv)
}

/// Nintendo's public RSA-2048 modulus used for LocalFriendCodeSeed_B.
const LFCS_MODULUS_HEX: &str = "a3759a3546cfa7fe30ec55a1b64e08e9449d0c72fcd191fd610a288975bce6a9b21556e9c7670255adfc3cee5edb78259a4b221b71e7e9515b2a6793b21868ce5e5e12ffd86806af318d56f9549902346a17e7837496a05aaf6efde6bed686aafd7a65a8ebe11c983a15c17ab540c23d9b7cfdd463c5e6deb77824c629473335b2e937e054ee9fa53dd793ca3eae4db60f5a11e70cdfba03b21e2b31b65906db5f940bf76e74cad4ab55d940058f10fe06050c81bb422190ba4f5c5382e1e10fbc949f60695d1303aae2e0c108424c200b9baa552d55276e24e5d60457588ff75f0cec819f6d2d28f31055f83b7662d4e4a69369b5da6b4023af07eb9cbfa9c9";
const _: () = assert!(LFCS_MODULUS_HEX.len() == 512);

fn decode_hex_bytes(hex: &str, out: &mut [u8]) -> Result<(), String> {
    if hex.len() != out.len() * 2 {
        return Err("hex value has the wrong length".to_owned());
    }
    for (index, byte) in out.iter_mut().enumerate() {
        let high = (hex.as_bytes()[index * 2] as char).to_digit(16)
            .ok_or_else(|| "hex value contains invalid characters".to_owned())?;
        let low = (hex.as_bytes()[index * 2 + 1] as char).to_digit(16)
            .ok_or_else(|| "hex value contains invalid characters".to_owned())?;
        *byte = (high * 16 + low) as u8;
    }
    Ok(())
}

fn rsa_verify_pkcs1_sha256(modulus_hex: &str, message: &[u8], signature: &[u8]) -> Result<bool, String> {
    if signature.len() != 256 {
        return Ok(false);
    }
    let mut modulus_bytes = [0u8; 256];
    decode_hex_bytes(modulus_hex, &mut modulus_bytes)?;
    let modulus = limbs_from_be(&modulus_bytes);
    let signature_bytes: [u8; 256] = signature.try_into().unwrap();
    let signature = limbs_from_be(&signature_bytes);
    if limbs_ge(&signature, &modulus) {
        return Ok(false);
    }
    let decoded = limbs_to_be(&rsa_modpow_65537(&signature, &modulus));
    let digest = sha2::Sha256::digest(message);
    const PREFIX: [u8; 19] = [
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x05, 0x00, 0x04, 0x20,
    ];
    let mut expected = [0u8; 256];
    expected[0] = 0x00;
    expected[1] = 0x01;
    expected[2..204].fill(0xff);
    expected[204] = 0x00;
    expected[205..224].copy_from_slice(&PREFIX);
    expected[224..256].copy_from_slice(&digest);
    Ok(decoded == expected)
}

/// Verify the RSA-2048 PKCS#1 v1.5 SHA-256 signature over the 0x10-byte
/// body of a LocalFriendCodeSeed_B record.
pub fn verify_lfcs_seed(seed: &[u8]) -> Result<bool, String> {
    if seed.len() != 0x110 {
        return Err("LocalFriendCodeSeed_B must be exactly 0x110 bytes".to_owned());
    }
    rsa_verify_pkcs1_sha256(LFCS_MODULUS_HEX, &seed[0x100..0x110], &seed[..0x100])
}

const OTP_MAGIC: [u8; 4] = [0x0f, 0xb0, 0xad, 0xde];

fn normalize_boot9(boot9: &[u8]) -> Result<&[u8], String> {
    match boot9.len() {
        0x8000 => Ok(boot9),
        0x10000 => Ok(&boot9[0x8000..]),
        other => Err(format!("Boot9 must be 0x8000 or 0x10000 bytes, got {other:#X} bytes")),
    }
}

fn derive_ctrnand_key_with_offsets(
    boot9: &[u8],
    otp_record: &[u8],
    keyblob_offset: usize,
    otp_key_offset: usize,
) -> Result<[u8; 16], String> {
    if otp_record.len() != 0x100 {
        return Err("the NAND OTP record must be exactly 0x100 bytes".to_owned());
    }
    let otp_key: [u8; 16] = boot9[otp_key_offset..otp_key_offset + 16].try_into().unwrap();
    let otp_iv: [u8; 16] = boot9[otp_key_offset + 16..otp_key_offset + 32].try_into().unwrap();
    let keyblob = &boot9[keyblob_offset..keyblob_offset + 0x400];

    let mut otp = otp_record.to_vec();
    if otp[..4] != OTP_MAGIC {
        aes128_cbc_decrypt(&otp_key, &otp_iv, &mut otp);
    }
    if otp[..4] != OTP_MAGIC {
        return Err("the OTP record did not decrypt with this Boot9 dump".to_owned());
    }
    let digest = sha2::Sha256::digest(&otp[..0xE0]);
    if digest[..] != otp[0xE0..0x100] {
        return Err("the OTP record failed its SHA-256 hash check".to_owned());
    }

    let mut console_material = Vec::with_capacity(0x1C + 0x24);
    console_material.extend_from_slice(&otp[0x90..0xAC]);
    console_material.extend_from_slice(&keyblob[..0x24]);
    let console_key_xy = sha2::Sha256::digest(&console_material);
    let boot9_internal = keygen_3ds(
        &console_key_xy[..16].try_into().unwrap(),
        &console_key_xy[16..32].try_into().unwrap(),
    );

    // The first console-unique keygen block yields keyX for slots 0x04..0x07.
    let extdata = &keyblob[..0x200];
    let mut decrypted = [0u8; 64];
    decrypted.copy_from_slice(&extdata[0x34..0x34 + 64]);
    let iv: [u8; 16] = extdata[0x24..0x34].try_into().unwrap();
    aes128_cbc_encrypt(&boot9_internal, &iv, &mut decrypted);
    let key_x: [u8; 16] = decrypted[..16].try_into().unwrap();
    let key_y: [u8; 16] = keyblob[0x1F0..0x200].try_into().unwrap();
    Ok(keygen_3ds(&key_x, &key_y))
}

/// Derive the Old 3DS CTRNAND normal key from a user-supplied Boot9 dump
/// and the encrypted OTP record from the same console's NAND essentials.
pub fn derive_ctrnand_key(boot9: &[u8], otp_record: &[u8], is_new_3ds: bool) -> Result<[u8; 16], String> {
    if is_new_3ds {
        return Err("New 3DS CTRNAND uses a keyY set by NATIVE_FIRM rather than Boot9; keep nand.fat16.xorpad in the ZIP for New 3DS consoles".to_owned());
    }
    let boot9 = normalize_boot9(boot9)?;
    if boot9.len() < 0x5C60 + 0x400 {
        return Err("Boot9 dump is too short for its keyblob".to_owned());
    }
    let mut last_error = None;
    for (keyblob_offset, otp_key_offset) in [(0x5860usize, 0x56E0usize), (0x5C60, 0x5700)] {
        match derive_ctrnand_key_with_offsets(boot9, otp_record, keyblob_offset, otp_key_offset) {
            Ok(key) => return Ok(key),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| "could not derive the CTRNAND key from Boot9".to_owned()))
}

/// Build the initial CTR counter for a NAND offset, matching the 3DS AES
/// engine: first 16 bytes of SHA-256(NAND CID), then add the block offset.
pub fn crtnand_ctr_counter(nand_cid: &[u8], nand_offset: u64) -> Result<[u8; 16], String> {
    if nand_cid.len() != 16 {
        return Err("the NAND CID record must be exactly 16 bytes".to_owned());
    }
    let digest = sha2::Sha256::digest(nand_cid);
    let mut counter: [u8; 16] = digest[..16].try_into().unwrap();
    let blocks = nand_offset / 16;
    increment_counter_by(&mut counter, blocks);
    Ok(counter)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nand_crypto::{decrypt_ctrnand_with_boot9, CtrNandLayout};

    #[test]
    fn aes128_matches_fips_197_vector() {
        let key: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let mut block: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        aes128_encrypt_block(&key, &mut block);
        assert_eq!(
            block,
            [0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a]
        );
        aes128_decrypt_block(&key, &mut block);
        assert_eq!(block, [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
    }

    #[test]
    fn aes128_cbc_and_ctr_round_trip() {
        let key = [0x2bu8; 16];
        let iv = [0x3cu8; 16];
        let original: Vec<u8> = (0..64).map(|index| index as u8).collect();
        let mut data = original.clone();
        aes128_cbc_encrypt(&key, &iv, &mut data);
        assert_ne!(data, original);
        aes128_cbc_decrypt(&key, &iv, &mut data);
        assert_eq!(data, original);

        let mut encrypted = original.clone();
        let mut counter = [0u8; 16];
        counter[15] = 5;
        aes128_ctr_xor(&key, &mut counter, &mut encrypted);
        assert_ne!(encrypted, original);
        let mut counter = [0u8; 16];
        counter[15] = 5;
        aes128_ctr_xor(&key, &mut counter, &mut encrypted);
        assert_eq!(encrypted, original);
    }

    #[test]
    fn keygen_matches_reference_formula() {
        let key_x = [0x11u8; 16];
        let key_y = [0x22u8; 16];
        let generated = keygen_3ds(&key_x, &key_y);
        let x = u128::from_be_bytes(key_x);
        let y = u128::from_be_bytes(key_y);
        // Direct reference using the published 3DS key-scrambler expression.
        let expected = ((x.rotate_left(2) ^ y).wrapping_add(0x1FF9E9AAC5FE0408024591DC5D52768A)).rotate_left(87).to_be_bytes();
        assert_eq!(generated, expected);
    }

    #[test]
    fn rsa_verify_accepts_a_valid_pkcs1_sha256_signature() {
        const MODULUS: &str = "ADF73092AA36CA90088D6682A2D7E63C8EA111CAC3C6476AA7BC9D71EE92093CD2B144C181021CB0D9704C6406F7B1D7B04EF71F3C087C07DD1C413DD73B8FF9D63972C3DBC43583C470E068A66D7E5B442B237B2E1097E0DF8A6DF843B2BDC589A49871E3A3DF6B06C59ADBB5BD632E9AE856E4348E4B52DA35813D4F124F79EB181BBCFE3A1A5D10A60B32E31E4D8BFD87C8DDE208AC11002D730159E7D413D8F750E09429FB487999E746C810C062CFC76E976BBD4BED3319B21ABB034C133EADB3FE0CFD37B346C69A3B3EE1D43D56878EA5800787772A202EFAE2004F174BC8C28CD0759225FAFC88116D467B0E9FC1D0F3974359DC81087F6B6D6D20F9";
        const SIGNATURE: &str = "1c04adf68690f86c633196a0ecd9d0fd084aa98efc33b0be354bd3316af6dd11dd2fd07f3a62f25f9c0dfead1ef50c785a8a0239cd8499bb8c70fd060037d0bde50d710503371b670599e33cde5996f292c544e162126c9624cedfcd91e98e24c2236223f582725a770d0c02bfbf7e305d770824656d998254e0ad7039a4ce98eeb0e18303621cfcf7c1b464f8543b65ee5166e431773e20d832c01cdddeebd71ea47674892d1efdf3495a256aeb54e78d32f5779f259be600c86a37357ab1fd477943d8cd4051711aabd4ba2d3e7d90a0b9a7fbc3ffa0d3d7a8705cab830853a29b5edb581ced109060a92280e02e29ce70f787ed64e8408d1d688ec47e3704";
        let mut signature = [0u8; 256];
        decode_hex_bytes(SIGNATURE, &mut signature).unwrap();
        let message = b"mk7recomp lfcs test body";
        assert!(rsa_verify_pkcs1_sha256(MODULUS, message, &signature).unwrap());
        assert!(!rsa_verify_pkcs1_sha256(MODULUS, b"different message", &signature).unwrap());
        signature[10] ^= 1;
        assert!(!rsa_verify_pkcs1_sha256(MODULUS, message, &signature).unwrap());
    }

    #[test]
    fn lfcs_rejects_a_short_record() {
        assert!(verify_lfcs_seed(&[0u8; 0x100]).is_err());
    }

    #[test]
    fn rejects_non_canonical_lfcs_signature() {
        let mut seed = vec![0u8; 0x110];
        seed[..0x100].fill(0xff);
        assert_eq!(verify_lfcs_seed(&seed).unwrap(), false);
    }

    #[test]
    fn boot9_rejects_new_3ds_without_xorpad() {
        let error = derive_ctrnand_key(&vec![0u8; 0x8000], &vec![0u8; 0x100], true).unwrap_err();
        assert!(error.contains("New 3DS"));
    }

    #[test]
    fn boot9_rejects_otp_from_another_console() {
        let mut boot9 = vec![0u8; 0x8000];
        boot9[0x5860..0x5C60].fill(0x5a);
        boot9[0x56E0..0x5700].fill(0x33);
        let error = derive_ctrnand_key(&boot9, &vec![0u8; 0x100], false).unwrap_err();
        assert!(error.contains("OTP"));
    }

    fn synthetic_boot9_and_otp() -> (Vec<u8>, Vec<u8>, [u8; 16]) {
        let mut boot9 = vec![0u8; 0x8000];
        for (index, byte) in boot9.iter_mut().enumerate() {
            *byte = (index.wrapping_mul(37).wrapping_add(11) & 0xff) as u8;
        }
        let mut plaintext_otp = vec![0u8; 0x100];
        plaintext_otp[..4].copy_from_slice(&OTP_MAGIC);
        for (index, byte) in plaintext_otp[4..0xE0].iter_mut().enumerate() {
            *byte = (index.wrapping_mul(19).wrapping_add(3) & 0xff) as u8;
        }
        let digest = sha2::Sha256::digest(&plaintext_otp[..0xE0]);
        plaintext_otp[0xE0..0x100].copy_from_slice(&digest);
        let otp_key: [u8; 16] = boot9[0x56E0..0x56F0].try_into().unwrap();
        let otp_iv: [u8; 16] = boot9[0x56F0..0x5700].try_into().unwrap();
        let mut encrypted_otp = plaintext_otp.clone();
        aes128_cbc_encrypt(&otp_key, &otp_iv, &mut encrypted_otp);

        // Explicitly compute the expected Old 3DS CTRNAND key from the
        // synthetic inputs using the documented Boot9 layout.
        let keyblob = &boot9[0x5860..0x5860 + 0x400];
        let mut material = Vec::new();
        material.extend_from_slice(&plaintext_otp[0x90..0xAC]);
        material.extend_from_slice(&keyblob[..0x24]);
        let xy = sha2::Sha256::digest(&material);
        let internal = keygen_3ds(&xy[..16].try_into().unwrap(), &xy[16..32].try_into().unwrap());
        let mut block = [0u8; 64];
        block.copy_from_slice(&keyblob[0x34..0x74]);
        aes128_cbc_encrypt(&internal, &keyblob[0x24..0x34].try_into().unwrap(), &mut block);
        let expected = keygen_3ds(&block[..16].try_into().unwrap(), &keyblob[0x1F0..0x200].try_into().unwrap());
        (boot9, encrypted_otp, expected)
    }

    #[test]
    fn boot9_derives_the_expected_old_3ds_ctrnand_key() {
        let (boot9, otp, expected) = synthetic_boot9_and_otp();
        let derived = derive_ctrnand_key(&boot9, &otp, false).unwrap();
        assert_eq!(derived, expected);
        // A full 0x10000 Boot9 dump uses its second (protected) half.
        let mut full = vec![0u8; 0x8000];
        full.extend_from_slice(&boot9);
        assert_eq!(derive_ctrnand_key(&full, &otp, false).unwrap(), expected);
        // A decrypted OTP record (magic already present) is accepted too.
        let mut plaintext_otp = vec![0u8; 0x100];
        plaintext_otp[..4].copy_from_slice(&OTP_MAGIC);
        for (index, byte) in plaintext_otp[4..0xE0].iter_mut().enumerate() {
            *byte = (index.wrapping_mul(19).wrapping_add(3) & 0xff) as u8;
        }
        let digest = sha2::Sha256::digest(&plaintext_otp[..0xE0]);
        plaintext_otp[0xE0..0x100].copy_from_slice(&digest);
        assert_eq!(derive_ctrnand_key(&boot9, &plaintext_otp, false).unwrap(), expected);
    }

    #[test]
    fn boot9_ctr_decryption_uses_nand_offset_in_the_counter() {
        let (boot9, otp, _) = synthetic_boot9_and_otp();
        let key = derive_ctrnand_key(&boot9, &otp, false).unwrap();
        let cid = [0x42u8; 16];
        let layout = CtrNandLayout { nand_offset: 0x20, xorpad_offset: 0, size: 0x40 };
        let plaintext: Vec<u8> = (0..0x40).map(|index| (index * 3 + 7) as u8).collect();
        let mut nand = vec![0u8; 0x20];
        let mut ciphertext = plaintext.clone();
        let mut counter = crtnand_ctr_counter(&cid, layout.nand_offset).unwrap();
        aes128_ctr_xor(&key, &mut counter, &mut ciphertext);
        nand.extend_from_slice(&ciphertext);
        let mut decrypted = Vec::new();
        decrypt_ctrnand_with_boot9(&mut std::io::Cursor::new(nand), &mut decrypted, layout, &key, &cid).unwrap();
        assert_eq!(decrypted, plaintext);
    }
}
