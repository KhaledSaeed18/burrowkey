//! TOTP codes (RFC 6238) for `otp` fields: HMAC-SHA-1, 30 s, 6 digits by
//! default. The seed is a base32 secret or an `otpauth://totp/...` URI
//! (`secret`, `digits` 6 to 8, `period`; `algorithm` must be SHA1).
//!
//! SHA-1 is written here (RFC 3174) rather than pulled in as a dependency;
//! it is used only for HMAC in TOTP, where its collision weakness does not
//! matter, and is checked against the RFC test vectors.

use zeroize::Zeroizing;

use crate::errors::{CliError, Result};

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Zeroizing::new(data.to_vec());
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    let mut w = [0u32; 80];
    for block in msg.chunks(64) {
        for (i, word) in block.chunks(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5A827999),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e]) {
            *x = x.wrapping_add(y);
        }
    }
    w.fill(0);
    let mut out = [0u8; 20];
    for (i, x) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&x.to_be_bytes());
    }
    out
}

fn hmac_sha1(key: &[u8], msg: &[u8]) -> [u8; 20] {
    let mut k = Zeroizing::new([0u8; 64]);
    if key.len() > 64 {
        k[..20].copy_from_slice(&sha1(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = Zeroizing::new(Vec::with_capacity(64 + msg.len()));
    inner.extend(k.iter().map(|b| b ^ 0x36));
    inner.extend_from_slice(msg);
    let ih = sha1(&inner);
    let mut outer = Zeroizing::new(Vec::with_capacity(84));
    outer.extend(k.iter().map(|b| b ^ 0x5c));
    outer.extend_from_slice(&ih);
    sha1(&outer)
}

fn base32_decode(s: &str) -> Option<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::new());
    let mut acc: u32 = 0;
    let mut bits = 0;
    for c in s.chars() {
        let v = match c.to_ascii_uppercase() {
            ' ' | '-' | '=' => continue,
            c @ 'A'..='Z' => c as u32 - 'A' as u32,
            c @ '2'..='7' => c as u32 - '2' as u32 + 26,
            _ => return None,
        };
        acc = (acc << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    (!out.is_empty()).then_some(out)
}

struct Params {
    secret: Zeroizing<Vec<u8>>,
    digits: u32,
    period: u64,
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let hexval = |c: u8| (c as char).to_digit(16);
            if let (Some(hi), Some(lo)) = (hexval(b[i + 1]), hexval(b[i + 2])) {
                out.push((hi * 16 + lo) as u8);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse(seed: &str) -> Result<Params> {
    let bad = || {
        CliError::fail(
            "The otp field does not hold a valid TOTP secret (base32, or an otpauth://totp/ URI).",
        )
    };
    let seed = seed.trim();
    let Some(rest) = seed.strip_prefix("otpauth://") else {
        return Ok(Params {
            secret: base32_decode(seed).ok_or_else(bad)?,
            digits: 6,
            period: 30,
        });
    };
    if !rest.to_ascii_lowercase().starts_with("totp/") {
        return Err(CliError::fail(
            "Only time-based codes (otpauth://totp/) are supported.",
        ));
    }
    let query = rest.split_once('?').map(|(_, q)| q).unwrap_or("");
    let mut p = Params {
        secret: Zeroizing::new(Vec::new()),
        digits: 6,
        period: 30,
    };
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let v = percent_decode(v);
        match k.to_ascii_lowercase().as_str() {
            "secret" => p.secret = base32_decode(&v).ok_or_else(bad)?,
            "digits" => {
                p.digits = v
                    .parse()
                    .ok()
                    .filter(|d| (6..=8).contains(d))
                    .ok_or_else(bad)?
            }
            "period" => {
                p.period = v
                    .parse()
                    .ok()
                    .filter(|s| (1..=3600).contains(s))
                    .ok_or_else(bad)?
            }
            "algorithm" if !v.eq_ignore_ascii_case("sha1") => {
                return Err(CliError::fail(
                    "Only SHA1 TOTP codes are supported in this build.",
                ))
            }
            _ => {}
        }
    }
    if p.secret.is_empty() {
        return Err(bad());
    }
    Ok(p)
}

fn hotp(key: &[u8], counter: u64, digits: u32) -> String {
    let mac = hmac_sha1(key, &counter.to_be_bytes());
    let off = usize::from(mac[19] & 0x0f);
    let bin = (u32::from(mac[off]) & 0x7f) << 24
        | u32::from(mac[off + 1]) << 16
        | u32::from(mac[off + 2]) << 8
        | u32::from(mac[off + 3]);
    let code = bin % 10u32.pow(digits);
    format!("{code:0width$}", width = digits as usize)
}

/// The current code and the seconds it stays valid.
pub fn code_now(seed: &str, now: u64) -> Result<(Zeroizing<String>, u64)> {
    let p = parse(seed)?;
    let code = hotp(&p.secret, now / p.period, p.digits);
    Ok((Zeroizing::new(code), p.period - now % p.period))
}

/// Whether a value would produce codes (checked when an otp field is set).
pub fn is_valid_seed(seed: &str) -> bool {
    parse(seed).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn sha1_vectors() {
        assert_eq!(
            hex(&sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(hex(&sha1(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(
            hex(&sha1(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
        let million = vec![b'a'; 1_000_000];
        assert_eq!(
            hex(&sha1(&million)),
            "34aa973cd4c4daa4f61eeb2bdbad27316534016f"
        );
    }

    #[test]
    fn hmac_vector() {
        // RFC 2202 test case 2.
        assert_eq!(
            hex(&hmac_sha1(b"Jefe", b"what do ya want for nothing?")),
            "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
        );
    }

    #[test]
    fn rfc6238_vectors() {
        // The RFC's SHA1 key "12345678901234567890", 8 digits.
        let key = b"12345678901234567890";
        for (t, want) in [
            (59u64, "94287082"),
            (1111111109, "07081804"),
            (1111111111, "14050471"),
            (1234567890, "89005924"),
            (2000000000, "69279037"),
            (20000000000, "65353130"),
        ] {
            assert_eq!(hotp(key, t / 30, 8), want, "t={t}");
        }
        // The same key in base32, through the seed parser.
        let b32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        let (code, left) = code_now(b32, 59).unwrap();
        assert_eq!(&*code, "287082");
        assert_eq!(left, 1);
        let uri = format!("otpauth://totp/Example:alice?secret={b32}&issuer=Example&digits=8");
        assert_eq!(&*code_now(&uri, 1111111109).unwrap().0, "07081804");
        assert!(code_now("otpauth://totp/x?secret=GEZD&algorithm=SHA256", 0).is_err());
        assert!(!is_valid_seed("not base32!"));
    }
}
