//! Generated passwords: 24 characters from letters, digits and a few
//! symbols that shells and most websites accept (about 150 bits).

use burrowkey_core::keys::fill_random;
use zeroize::Zeroizing;

use crate::errors::{CliError, Result};

pub const LENGTH: usize = 24;
const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
const DIGITS: &[u8] = b"23456789";
const SYMBOLS: &[u8] = b"-_.!@#%+=";

fn random_below(n: usize) -> Result<usize> {
    // Rejection sampling over one byte: uniform for n <= 256.
    let limit = 256 - (256 % n);
    loop {
        let mut b = [0u8; 1];
        fill_random(&mut b)
            .map_err(|_| CliError::fail("The system's random number source failed."))?;
        if usize::from(b[0]) < limit {
            return Ok(usize::from(b[0]) % n);
        }
    }
}

pub fn password() -> Result<Zeroizing<String>> {
    let all: Vec<u8> = [LOWER, UPPER, DIGITS, SYMBOLS].concat();
    loop {
        let mut out = Zeroizing::new(String::with_capacity(LENGTH));
        for _ in 0..LENGTH {
            out.push(char::from(all[random_below(all.len())?]));
        }
        let has = |set: &[u8]| out.bytes().any(|b| set.contains(&b));
        if has(LOWER) && has(UPPER) && has(DIGITS) && has(SYMBOLS) {
            return Ok(out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shape() {
        let a = password().unwrap();
        let b = password().unwrap();
        assert_eq!(a.len(), LENGTH);
        assert_ne!(*a, *b);
        assert!(a.bytes().all(|c| c.is_ascii_graphic()));
    }
}
