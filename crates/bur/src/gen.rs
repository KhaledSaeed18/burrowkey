//! Generated secrets.
//!
//! A password is 24 characters from letters, digits and a few symbols that
//! shells and most websites accept (about 150 bits). A passphrase
//! (`--words N`) is N words drawn from the EFF large wordlist, joined by
//! `-` (about 12.9 bits a word).
//!
//! The wordlist in `data/eff_large_wordlist.txt` is the Electronic Frontier
//! Foundation's "EFF Large Wordlist for Passphrases" (2016), unmodified,
//! from <https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt>,
//! licensed under Creative Commons Attribution 3.0 United States
//! (<https://creativecommons.org/licenses/by/3.0/us/>).

use burrowkey_core::keys::fill_random;
use zeroize::Zeroizing;

use crate::errors::{CliError, Result};

pub const LENGTH: usize = 24;
const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
const DIGITS: &[u8] = b"23456789";
const SYMBOLS: &[u8] = b"-_.!@#%+=";

/// One line a word: a five-digit dice roll, a tab, the word.
const WORDLIST: &str = include_str!("../data/eff_large_wordlist.txt");
const WORDLIST_LEN: usize = 7776;
const LONGEST_WORD: usize = 9;

/// Five words are about 64 bits. Four (about 52 bits) are within reach of
/// offline guessing when a site leaks its password hashes.
pub const MIN_WORDS: usize = 5;
pub const MAX_WORDS: usize = 32;

fn random_below(n: usize) -> Result<usize> {
    // Rejection sampling over 32 bits: values at or above the largest
    // multiple of n are drawn again, so every result is equally likely.
    let n = u32::try_from(n).expect("small ranges only");
    let limit = u32::MAX - (u32::MAX % n);
    loop {
        let mut b = Zeroizing::new([0u8; 4]);
        fill_random(&mut b[..])
            .map_err(|_| CliError::fail("The system's random number source failed."))?;
        let v = u32::from_le_bytes(*b);
        if v < limit {
            return Ok((v % n) as usize);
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

/// The value of `--words`: a count between [`MIN_WORDS`] and [`MAX_WORDS`].
pub fn parse_words(arg: &str) -> Result<usize> {
    let n: usize = arg.parse().map_err(|_| {
        CliError::usage(format!(
            "--words takes a number of words, for example --words 6 (got {arg:?})."
        ))
    })?;
    if n < MIN_WORDS {
        return Err(CliError::usage(format!(
            "--words {n} is too few: each word adds about 13 bits, and fewer than {MIN_WORDS} words (64 bits) can be guessed offline. Use {MIN_WORDS} or more; 6 is a good default."
        )));
    }
    if n > MAX_WORDS {
        return Err(CliError::usage(format!(
            "--words {n} is too many: the most is {MAX_WORDS}."
        )));
    }
    Ok(n)
}

fn word(index: usize) -> &'static str {
    WORDLIST
        .lines()
        .nth(index)
        .and_then(|line| line.split_once('\t'))
        .map(|(_, word)| word)
        .expect("the wordlist has 7776 lines of roll, tab, word")
}

/// `n` words chosen independently and uniformly, joined by `-`.
pub fn passphrase(n: usize) -> Result<Zeroizing<String>> {
    // Sized up front so the string never moves and leaves a copy behind.
    let mut out = Zeroizing::new(String::with_capacity(n * (LONGEST_WORD + 1)));
    for i in 0..n {
        if i > 0 {
            out.push('-');
        }
        out.push_str(word(random_below(WORDLIST_LEN)?));
    }
    Ok(out)
}

/// A generated value for `--generate`, and how to describe it.
pub fn generate(words: Option<usize>) -> Result<(Zeroizing<String>, String)> {
    match words {
        Some(n) => Ok((passphrase(n)?, format!("{n}-word"))),
        None => Ok((password()?, format!("{LENGTH}-character"))),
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

    #[test]
    fn random_below_stays_in_range_and_reaches_both_ends() {
        let mut seen = [false; 7];
        for _ in 0..2000 {
            seen[random_below(7).unwrap()] = true;
        }
        assert!(seen.iter().all(|s| *s));
        assert_eq!(random_below(1).unwrap(), 0);
    }

    #[test]
    fn wordlist_is_the_eff_large_list() {
        let hash = burrowkey_core::keys::sha256(WORDLIST.as_bytes());
        let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "addd35536511597a02fa0a9ff1e5284677b8883b83e986e43f15a3db996b903e"
        );
        let words: Vec<&str> = WORDLIST
            .lines()
            .map(|line| line.split_once('\t').unwrap().1)
            .collect();
        assert_eq!(words.len(), WORDLIST_LEN);
        assert_eq!((word(0), word(WORDLIST_LEN - 1)), ("abacus", "zoom"));
        assert!(words.windows(2).all(|w| w[0] < w[1]), "sorted, no repeats");
        assert!(words.iter().all(|w| (3..=LONGEST_WORD).contains(&w.len())
            && w.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')));
    }

    #[test]
    fn passphrase_shape() {
        let a = passphrase(6).unwrap();
        let b = passphrase(6).unwrap();
        assert_ne!(*a, *b);
        assert!(a.len() <= a.capacity());
        // A few list words hold a dash themselves, so count at least 6 parts.
        assert!(a.split('-').count() >= 6);
        assert!(a
            .split('-')
            .all(|part| !part.is_empty() && part.bytes().all(|c| c.is_ascii_lowercase())));
    }

    #[test]
    fn words_bounds() {
        assert_eq!(parse_words("6").unwrap(), 6);
        assert_eq!(parse_words("5").unwrap(), MIN_WORDS);
        for bad in ["4", "0", "33", "six", "-6", ""] {
            assert_eq!(parse_words(bad).unwrap_err().code, 2, "{bad}");
        }
        assert!(parse_words("4").unwrap_err().msg.contains("guessed"));
    }
}
