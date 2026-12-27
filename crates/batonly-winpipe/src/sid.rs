//! A user's security identifier (SID) as plain bytes, and the access list
//! of the connector's control pipe in SDDL (#387 PR E2c; ui-contract.md
//! § 5.1, *Windows named pipe*).
//!
//! Nothing here calls Windows: a SID read from a token is copied into a
//! [`UserSid`] by the Windows-only code ([`crate::pipe`]), and everything
//! decided about it (is it well formed, are two the same user, what text
//! names it, what access list the pipe gets) is plain Rust, tested on every
//! platform.

use std::fmt;

/// The most bytes a SID takes (`SECURITY_MAX_SID_SIZE`: 8 bytes and 15
/// sub-authorities of 4).
pub const SID_MAX_BYTES: usize = 68;

/// The most sub-authorities a SID holds (`SID_MAX_SUB_AUTHORITIES`).
const SUB_AUTHORITIES_MAX: usize = 15;

/// A SID in its binary form, checked to be well formed, held by value (so
/// it is `Send`, `Copy` and outlives the buffer it was read from). Two are
/// equal exactly when their bytes are, which is what `EqualSid` compares
/// (revision, authority, every sub-authority).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct UserSid {
    /// The SID's bytes, then zeros.
    bytes: [u8; SID_MAX_BYTES],
    /// How many of `bytes` are the SID (8 to 68).
    len: u8,
}

impl UserSid {
    /// A SID from exactly its bytes: revision 1, at most 15
    /// sub-authorities, and a length of 8 plus 4 per sub-authority. `None`
    /// for anything else.
    #[must_use]
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        let (&revision, rest) = b.split_first()?;
        let count = usize::from(*rest.first()?);
        if revision != 1 || count > SUB_AUTHORITIES_MAX || b.len() != 8 + 4 * count {
            return None;
        }
        let mut bytes = [0u8; SID_MAX_BYTES];
        bytes[..b.len()].copy_from_slice(b);
        Some(Self {
            bytes,
            len: u8::try_from(b.len()).ok()?,
        })
    }

    /// The SID that starts at byte `at` of `buf` (a buffer Windows filled,
    /// such as a `TOKEN_USER` and the SID it points into): `None` unless
    /// the whole SID, by its own sub-authority count, lies inside `buf`.
    #[must_use]
    pub fn within(buf: &[u8], at: usize) -> Option<Self> {
        let count = usize::from(*buf.get(at.checked_add(1)?)?);
        let end = at.checked_add(8)?.checked_add(count.checked_mul(4)?)?;
        Self::from_bytes(buf.get(at..end)?)
    }

    /// The SID's bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }

    /// The identifier authority: 6 bytes, big-endian.
    fn authority(&self) -> u64 {
        self.bytes[2..8]
            .iter()
            .fold(0u64, |a, b| (a << 8) | u64::from(*b))
    }

    /// The sub-authorities: 4 bytes each, little-endian.
    fn sub_authorities(&self) -> impl Iterator<Item = u32> + '_ {
        self.as_bytes()[8..]
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| u32::from_le_bytes(*c))
    }
}

/// The SID's string form, as `ConvertSidToStringSidW` writes it:
/// `S-1-<authority>-<sub>-…`, the authority in decimal when it fits in 32
/// bits, else as `0x` and 12 hex digits.
impl fmt::Display for UserSid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let auth = self.authority();
        if auth >> 32 == 0 {
            write!(f, "S-{}-{auth}", self.bytes[0])?;
        } else {
            write!(f, "S-{}-0x{auth:012X}", self.bytes[0])?;
        }
        for s in self.sub_authorities() {
            write!(f, "-{s}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for UserSid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "UserSid({self})")
    }
}

/// The security descriptor every instance of the control pipe is created
/// with, in SDDL: owned by `user`, and a protected access list (`P`: it
/// takes in nothing inherited) with one entry, full file access (`FA`) for
/// `user`. Nothing else: not the default list (which also lets
/// `SYSTEM`, the Administrators group and, for reading, `Everyone` in), no
/// group, and no `S:` part, so no system access list and no mandatory
/// label: a low-integrity label is never set.
#[must_use]
pub fn pipe_sddl(user: &UserSid) -> String {
    format!("O:{user}D:P(A;;FA;;;{user})")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `S-1-5-18` (`SYSTEM`).
    const SYSTEM: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];

    /// `S-1-5-21-1-2-3-1001`: a local user's shape.
    fn user(rid: u32) -> Vec<u8> {
        let mut b = vec![1, 5, 0, 0, 0, 0, 0, 5];
        for s in [21u32, 1, 2, 3, rid] {
            b.extend_from_slice(&s.to_le_bytes());
        }
        b
    }

    #[test]
    fn a_well_formed_sid_is_read_and_named_as_windows_names_it() {
        let sys = UserSid::from_bytes(&SYSTEM).unwrap();
        assert_eq!(sys.to_string(), "S-1-5-18");
        assert_eq!(sys.as_bytes(), SYSTEM);
        let u = UserSid::from_bytes(&user(1001)).unwrap();
        assert_eq!(u.to_string(), "S-1-5-21-1-2-3-1001");
        assert_eq!(format!("{u:?}"), "UserSid(S-1-5-21-1-2-3-1001)");
        // No sub-authority: `S-1-0` is 8 bytes.
        assert_eq!(
            UserSid::from_bytes(&[1, 0, 0, 0, 0, 0, 0, 0])
                .unwrap()
                .to_string(),
            "S-1-0"
        );
        // An authority past 32 bits is written in hex.
        let big = UserSid::from_bytes(&[1, 1, 0x12, 0x34, 0, 0, 0, 1, 7, 0, 0, 0]).unwrap();
        assert_eq!(big.to_string(), "S-1-0x123400000001-7");
        // The most sub-authorities a SID holds.
        let mut max = vec![1, 15, 0, 0, 0, 0, 0, 5];
        max.extend(std::iter::repeat_n(0u8, 60));
        assert_eq!(UserSid::from_bytes(&max).unwrap().as_bytes().len(), 68);
    }

    #[test]
    fn a_sid_that_is_not_well_formed_is_refused() {
        let good = user(1001);
        for bad in [
            &[][..],
            &[1][..],
            // Revision 2.
            &[2, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0][..],
            // One sub-authority said, none there.
            &[1, 1, 0, 0, 0, 0, 0, 5][..],
            // Bytes past the last sub-authority.
            &[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0, 0][..],
            // One byte short.
            &good[..good.len() - 1],
        ] {
            assert_eq!(UserSid::from_bytes(bad), None, "{bad:?}");
        }
        // 16 sub-authorities: more than a SID holds.
        let mut over = vec![1, 16, 0, 0, 0, 0, 0, 5];
        over.extend(std::iter::repeat_n(0u8, 64));
        assert_eq!(UserSid::from_bytes(&over), None);
    }

    /// The same-user decision: equal only when every byte is, whatever
    /// buffer each was read from.
    #[test]
    fn two_sids_are_the_same_user_only_when_every_part_is() {
        let a = UserSid::from_bytes(&user(1001)).unwrap();
        let again = UserSid::from_bytes(&user(1001)).unwrap();
        assert_eq!(a, again);
        assert_ne!(a, UserSid::from_bytes(&user(1002)).unwrap());
        assert_ne!(a, UserSid::from_bytes(&SYSTEM).unwrap());
        // The same sub-authorities under another authority.
        let mut other_auth = user(1001);
        other_auth[7] = 4;
        assert_ne!(a, UserSid::from_bytes(&other_auth).unwrap());
        // A SID that is a prefix of another is not the same.
        let short = UserSid::from_bytes(&[
            1, 4, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0,
        ])
        .unwrap();
        assert_ne!(a, short);
    }

    /// A SID read out of a buffer Windows filled must lie wholly inside it.
    #[test]
    fn a_sid_is_read_from_a_buffer_only_when_it_lies_inside() {
        let mut buf = vec![0xaau8; 16];
        buf.extend(user(1001));
        let at = 16;
        assert_eq!(
            UserSid::within(&buf, at).unwrap().to_string(),
            "S-1-5-21-1-2-3-1001"
        );
        // Cut short: the count says more than the buffer holds.
        assert_eq!(UserSid::within(&buf[..buf.len() - 1], at), None);
        // Past the end, or at an offset that overflows.
        assert_eq!(UserSid::within(&buf, buf.len()), None);
        assert_eq!(UserSid::within(&buf, usize::MAX), None);
        // Not a SID there.
        assert_eq!(UserSid::within(&buf, 0), None);
    }

    /// The pipe's access list: this user only, protected, owned by the
    /// user, no system list (so no integrity label), nothing for anyone
    /// else.
    #[test]
    fn the_pipe_access_list_names_the_user_only() {
        let u = UserSid::from_bytes(&user(1001)).unwrap();
        let sddl = pipe_sddl(&u);
        assert_eq!(
            sddl,
            "O:S-1-5-21-1-2-3-1001D:P(A;;FA;;;S-1-5-21-1-2-3-1001)"
        );
        assert!(!sddl.contains("S:"), "no system access list: {sddl}");
        assert!(!sddl.contains("ML"), "no mandatory label: {sddl}");
        assert_eq!(sddl.matches("(A;").count(), 1, "one allow entry");
        assert!(!sddl.contains("(D;"), "{sddl}");
        for other in ["WD", "AN", "SY", "BA", "AU", "IU", "NU", "LW", "OW", "CO"] {
            assert!(!sddl.contains(&format!(";{other})")), "{other}: {sddl}");
        }
    }
}
