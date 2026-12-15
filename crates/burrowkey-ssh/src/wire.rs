//! The SSH wire encoding (RFC 4251 §5) of what the agent reads and writes:
//! bytes, big-endian 32-bit integers, booleans and length-prefixed strings.
//! Every read is bounds-checked and a malformed input is `None`, never a
//! panic.

/// Reads one message. Nothing it returns outlives the input.
pub(crate) struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) fn new(input: &'a [u8]) -> Self {
        Reader { rest: input }
    }

    pub(crate) fn byte(&mut self) -> Option<u8> {
        let (&b, rest) = self.rest.split_first()?;
        self.rest = rest;
        Some(b)
    }

    pub(crate) fn u32(&mut self) -> Option<u32> {
        let (word, rest) = self.rest.split_first_chunk::<4>()?;
        self.rest = rest;
        Some(u32::from_be_bytes(*word))
    }

    /// A boolean is one byte, 0 or 1. OpenSSH writes nothing else, so
    /// anything else is malformed rather than "true".
    pub(crate) fn bool(&mut self) -> Option<bool> {
        match self.byte()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }

    pub(crate) fn string(&mut self) -> Option<&'a [u8]> {
        let len = usize::try_from(self.u32()?).ok()?;
        if len > self.rest.len() {
            return None;
        }
        let (s, rest) = self.rest.split_at(len);
        self.rest = rest;
        Some(s)
    }

    /// The bytes not read yet, all of them.
    pub(crate) fn remaining(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.rest)
    }

    /// `value` if the whole input was read, `None` if anything is left.
    pub(crate) fn end<T>(self, value: T) -> Option<T> {
        self.rest.is_empty().then_some(value)
    }
}

pub(crate) fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

/// Appends a length-prefixed string. Callers only pass values bounded far
/// below 4 GiB (keys, signatures, comments of a message that must fit in
/// [`crate::proto::MAX_MESSAGE`]).
pub(crate) fn put_string(out: &mut Vec<u8>, s: &[u8]) {
    put_u32(out, u32::try_from(s.len()).expect("SSH string under 4 GiB"));
    out.extend_from_slice(s);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_what_it_is_given_and_no_further() {
        let mut buf = vec![7u8];
        put_u32(&mut buf, 0xdead_beef);
        put_string(&mut buf, b"abc");
        buf.push(1);
        let mut r = Reader::new(&buf);
        assert_eq!(r.byte(), Some(7));
        assert_eq!(r.u32(), Some(0xdead_beef));
        assert_eq!(r.string(), Some(&b"abc"[..]));
        assert_eq!(r.bool(), Some(true));
        assert_eq!(r.end(()), Some(()));
    }

    #[test]
    fn short_and_oversized_inputs_are_malformed() {
        assert_eq!(Reader::new(&[0, 0, 0]).u32(), None);
        assert_eq!(Reader::new(&[]).byte(), None);
        // A string that claims more bytes than there are.
        assert_eq!(Reader::new(&[0, 0, 0, 4, b'a', b'b']).string(), None);
        assert_eq!(Reader::new(&[0xff, 0xff, 0xff, 0xff]).string(), None);
        // A boolean that is neither 0 nor 1.
        assert_eq!(Reader::new(&[2]).bool(), None);
        // Trailing bytes.
        let mut r = Reader::new(&[1, 2]);
        r.byte();
        assert_eq!(r.end(()), None);
    }
}
