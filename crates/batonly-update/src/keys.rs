//! The embedded release keys, and checking `SHA256SUMS.minisig` against them.

use minisign_verify::{PublicKey, Signature};

use crate::{Channel, UpdateError, Version};

/// The key files `build.rs` found, concatenated.
const EMBEDDED: &str = include_str!(concat!(env!("OUT_DIR"), "/release-keys.txt"));

const TRUSTED: &str = "trusted comment: ";
const UNTRUSTED: &str = "untrusted comment: ";

/// A minisign key ID: the eight ID bytes a public key and its signatures
/// carry. Shown, and kept in `update-seen.json`, as minisign prints it:
/// the bytes little-endian, sixteen uppercase hex digits (as
/// `scripts/release/keyset.py key-id` does).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KeyId([u8; 8]);

impl KeyId {
    /// Parse the printed form: exactly sixteen uppercase hex digits.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        let b = s.as_bytes();
        if b.len() != 16
            || !b
                .iter()
                .all(|c| c.is_ascii_digit() || (b'A'..=b'F').contains(c))
        {
            return None;
        }
        let mut id = [0u8; 8];
        for (i, pair) in b.chunks(2).enumerate() {
            let hex = std::str::from_utf8(pair).ok()?;
            // Printed little-endian: the first pair is the last byte.
            id[7 - i] = u8::from_str_radix(hex, 16).ok()?;
        }
        Some(Self(id))
    }

    /// The ID of a minisign key or signature line (base64 of a two-byte
    /// algorithm, the eight ID bytes, then the rest). Not verified: for a
    /// signature it is only the ID the signature names.
    #[must_use]
    pub fn of_line(line: &str) -> Option<Self> {
        use base64::Engine as _;
        let raw = base64::engine::general_purpose::STANDARD
            .decode(line)
            .ok()?;
        let id: [u8; 8] = raw.get(2..10)?.try_into().ok()?;
        Some(Self(id))
    }
}

impl std::fmt::Display for KeyId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for b in self.0.iter().rev() {
            write!(f, "{b:02X}")?;
        }
        Ok(())
    }
}

impl std::fmt::Debug for KeyId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "KeyId({self})")
    }
}

/// A release signed by this build's standby key: the current key is
/// retired on this computer from now on (the key floor, #263). The caller
/// records [`Self::retired`] (`update-seen.json`) and tells the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyChange {
    /// The key no longer trusted: this build's current key.
    pub retired: KeyId,
    /// The key that signed the release: this build's standby key, the only
    /// one it trusts now.
    pub trusted: KeyId,
}

/// A signature file that verified ([`ReleaseKeys::verify_release`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// Its trusted comment.
    pub comment: String,
    /// The embedded key that signed it.
    pub signer: KeyId,
    /// Set when the signer is the standby key and the current key isn't
    /// retired yet.
    pub key_change: Option<KeyChange>,
}

/// The release public keys a signature may verify against: the current
/// key and the standby key (`minisign-next.pub`, #263; docs/dev/releases.md,
/// "Key rotation"), in that order, as `build.rs` embeds them.
pub struct ReleaseKeys {
    keys: Vec<(KeyId, PublicKey)>,
    /// Each key's `minisign.pub` text (its comment and key lines), in the
    /// same order, for [`Self::public_key_file`].
    files: Vec<String>,
}

impl std::fmt::Debug for ReleaseKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ReleaseKeys({:?})", self.ids())
    }
}

impl ReleaseKeys {
    /// The keys compiled into this binary.
    ///
    /// # Errors
    ///
    /// [`UpdateError::NoKey`] for a build without `minisign.pub`, or a
    /// malformed key file.
    pub fn embedded() -> Result<Self, UpdateError> {
        Self::parse(EMBEDDED)
    }

    /// Parse one or two `minisign.pub` files, concatenated: each is an
    /// `untrusted comment:` line followed by the key's base64 line. The
    /// first is the current key, the second (if any) the standby key. Lines
    /// are split on `\n` only, and a `\r` anywhere is refused.
    ///
    /// # Errors
    ///
    /// No keys ([`UpdateError::NoKey`]), more than two, the same key ID
    /// twice, or a malformed file.
    pub fn parse(text: &str) -> Result<Self, UpdateError> {
        if text.contains('\r') {
            return Err(UpdateError::BadKey("a carriage return".into()));
        }
        let mut lines: Vec<&str> = text.split('\n').collect();
        if lines.last() == Some(&"") {
            lines.pop();
        }
        if lines.is_empty() {
            return Err(UpdateError::NoKey);
        }
        if !lines.len().is_multiple_of(2) {
            return Err(UpdateError::BadKey(
                "each key needs a comment line and a key line".into(),
            ));
        }
        if lines.len() > 4 {
            return Err(UpdateError::BadKey(
                "more than two keys (the current and the standby key)".into(),
            ));
        }
        let mut keys: Vec<(KeyId, PublicKey)> = Vec::new();
        let mut files = Vec::new();
        for pair in lines.chunks(2) {
            if !pair[0].starts_with(UNTRUSTED) {
                return Err(UpdateError::BadKey(format!(
                    "expected an `untrusted comment:` line, got {:?}",
                    pair[0]
                )));
            }
            let key =
                PublicKey::from_base64(pair[1]).map_err(|e| UpdateError::BadKey(format!("{e}")))?;
            let id = KeyId::of_line(pair[1])
                .ok_or_else(|| UpdateError::BadKey("a key without a key ID".into()))?;
            if keys.iter().any(|(k, _)| *k == id) {
                return Err(UpdateError::BadKey(format!("key ID {id} is there twice")));
            }
            keys.push((id, key));
            files.push(format!("{}\n{}\n", pair[0], pair[1]));
        }
        Ok(Self { keys, files })
    }

    /// How many keys there are (one or two).
    #[must_use]
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Never true for a parsed set.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// The current key's ID (`minisign.pub`).
    #[must_use]
    pub fn current(&self) -> KeyId {
        self.keys[0].0
    }

    /// The standby key's ID (`minisign-next.pub`), if this build has one.
    #[must_use]
    pub fn standby(&self) -> Option<KeyId> {
        self.keys.get(1).map(|(id, _)| *id)
    }

    /// The key IDs, current first.
    #[must_use]
    pub fn ids(&self) -> Vec<KeyId> {
        self.keys.iter().map(|(id, _)| *id).collect()
    }

    /// The `minisign.pub` file of embedded key `id` (its `untrusted
    /// comment:` line and key line, each ending in `\n`), or `None` for a
    /// key this build doesn't embed. Public key material only: the desktop
    /// updater hands it (base64) to the updater plugin at run time, so the
    /// plugin verifies a package against the key that signed it.
    #[must_use]
    pub fn public_key_file(&self, id: KeyId) -> Option<&str> {
        let i = self.keys.iter().position(|(k, _)| *k == id)?;
        self.files.get(i).map(String::as_str)
    }

    /// The trust rules of [`Self::verify_release`] for the key a signature
    /// names, before anything is verified: a key in `retired` is refused
    /// ([`UpdateError::RetiredKey`]), and so is one this build doesn't
    /// embed ([`UpdateError::KeyUnknown`]). For an embedded key, the key
    /// change a verified signature by it proves: `Some` for the standby key
    /// while the current one isn't retired yet. The caller acts on it only
    /// once the signature verified under [`Self::public_key_file`]'s key.
    ///
    /// # Errors
    ///
    /// [`UpdateError::RetiredKey`], [`UpdateError::KeyUnknown`].
    pub fn trusted_signer(
        &self,
        signer: KeyId,
        retired: &[KeyId],
    ) -> Result<Option<KeyChange>, UpdateError> {
        if retired.contains(&signer) {
            return Err(UpdateError::RetiredKey(signer));
        }
        let Some(position) = self.keys.iter().position(|(id, _)| *id == signer) else {
            return Err(UpdateError::KeyUnknown {
                signer,
                trusted: self.describe(),
            });
        };
        let current = self.current();
        Ok(
            (position == 1 && !retired.contains(&current)).then_some(KeyChange {
                retired: current,
                trusted: signer,
            }),
        )
    }

    /// Verify `minisig` (a minisign signature file) over `data` against
    /// the embedded key it names, under the key floor (#263): `retired` is
    /// the list of key IDs this computer has seen retired
    /// (`update-seen.json`). The trust rules (docs/dev/releases.md, "Trust
    /// rules in the clients"):
    ///
    /// - A signature naming a key in `retired` is refused before any
    ///   verification, whether or not this build still embeds the key
    ///   ([`UpdateError::RetiredKey`]). There is no variant without the
    ///   list: a caller with no record passes `&[]`.
    /// - A signature by a key this build doesn't embed is refused
    ///   ([`UpdateError::KeyUnknown`]: it missed a rotation, or the release
    ///   isn't Batonly's).
    /// - Either embedded key may sign. A release signed by the standby key
    ///   retires the current one ([`Verified::key_change`]), unless it is
    ///   retired already; the caller records it, so the list only grows.
    ///
    /// The file must be exactly four lines split on `\n` (an optional final
    /// newline), with no `\r` anywhere, and its third line must be
    /// `trusted comment: ` followed by the comment the signature covers.
    /// So nothing outside the signed comment (the untrusted comment, a line
    /// ending) can pose as it: the same rule as
    /// `scripts/release/updater.py`'s `verified_comment`. Only prehashed
    /// signatures (minisign's default) are accepted.
    ///
    /// # Errors
    ///
    /// [`UpdateError::RetiredKey`], [`UpdateError::KeyUnknown`],
    /// [`UpdateError::BadSignature`].
    pub fn verify_release(
        &self,
        data: &[u8],
        minisig: &[u8],
        retired: &[KeyId],
    ) -> Result<Verified, UpdateError> {
        let bad = |why: &str| UpdateError::BadSignature(why.to_owned());
        let text = std::str::from_utf8(minisig).map_err(|_| bad("not UTF-8"))?;
        if text.contains('\r') {
            return Err(bad("a carriage return in the signature file"));
        }
        let mut lines: Vec<&str> = text.split('\n').collect();
        if lines.last() == Some(&"") {
            lines.pop();
        }
        if lines.len() != 4 || !lines[0].starts_with(UNTRUSTED) {
            return Err(bad("not a minisign signature file (four lines)"));
        }
        let sig = Signature::decode(text).map_err(|e| bad(&e.to_string()))?;
        let comment = sig.trusted_comment();
        if lines[2].strip_prefix(TRUSTED) != Some(comment) {
            return Err(bad(
                "the trusted comment isn't the signature file's third line",
            ));
        }
        let signer = KeyId::of_line(lines[1]).ok_or_else(|| bad("a signature without a key ID"))?;
        let key_change = self.trusted_signer(signer, retired)?;
        let (_, key) = self
            .keys
            .iter()
            .find(|(id, _)| *id == signer)
            .ok_or_else(|| bad("a signature by a key that isn't embedded"))?;
        key.verify(data, &sig, false)
            .map_err(|e| bad(&e.to_string()))?;
        Ok(Verified {
            comment: comment.to_owned(),
            signer,
            key_change,
        })
    }

    /// `A (current) and B (standby)`, for messages.
    fn describe(&self) -> String {
        match self.standby() {
            Some(standby) => format!("{} (current) and {standby} (standby)", self.current()),
            None => format!("{} (current)", self.current()),
        }
    }
}

/// The channel marker of a beta release's trusted comment (#404): the
/// field after the commit.
pub const BETA_MARKER: &str = "beta";

/// The label of the signing-time field, the last field of the trusted
/// comment (SC-07): `timestamp:<unix seconds>`, as in minisign's own
/// default comment and the desktop packages' signatures (`updater.py`).
pub const SIGNED_AT_LABEL: &str = "timestamp:";

/// No release was signed before this (2026-01-01T00:00:00Z, unix seconds):
/// a smaller signing time is refused as malformed.
pub const EARLIEST_SIGNING_TIME: u64 = 1_767_225_600;

/// What `SHA256SUMS`'s verified trusted comment says about a release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseComment {
    /// The release version.
    pub version: Version,
    /// The commit it was built from (lowercase hex).
    pub commit: String,
    /// When the release workflow signed it, unix seconds (UTC).
    pub signed_at: u64,
    /// The comment carries the `beta` marker: a beta-signed release. The
    /// caller records a beta-signed time in the `beta` record, and a
    /// stable-form one in `stable` (and, on the beta channel, where the feed
    /// names a stable release in graduation, in `beta` too): SC-07.
    pub beta: bool,
}

/// The release version, commit and signing time from `SHA256SUMS`'s
/// verified trusted comment, which the release workflow writes as
///
/// ```text
/// batonly vX.Y.Z <commit> timestamp:<unix seconds>        stable
/// batonly vX.Y.Z <commit> beta timestamp:<unix seconds>   beta
/// ```
///
/// (`.github/workflows/release.yml`, docs/dev/releases.md "Update
/// channels"). Exactly that: fields split on single spaces, the commit 40
/// (or 64) lowercase hex digits, the signing time last (SC-07), decimal,
/// no sign or leading zero, not before [`EARLIEST_SIGNING_TIME`]. Whether
/// the time is acceptable now is the caller's check
/// ([`crate::check_signing_time`]).
///
/// The fields before the signing time say which release it is: `batonly`,
/// the tag and the commit (the stable form), and `beta` after them for a
/// beta. On [`Channel::Stable`] only the stable form is taken, so a beta
/// release is refused even if it is served as GitHub's "latest" by
/// mistake. On [`Channel::Beta`] both are: the stable form (a stable
/// release, which the beta feed names to move testers to stable) or the one
/// with `beta` last. Any other field there is refused on both, and so is a
/// comment without the signing time.
///
/// # Errors
///
/// [`UpdateError::BetaOnStable`]: a well-formed beta comment on the stable
/// channel. [`UpdateError::BadComment`]: anything else malformed.
pub fn parse_release_comment(
    comment: &str,
    channel: Channel,
) -> Result<ReleaseComment, UpdateError> {
    let bad = || UpdateError::BadComment(comment.to_owned());
    let parts: Vec<&str> = comment.split(' ').collect();
    let (last, release) = parts.split_last().ok_or_else(bad)?;
    let signed_at = last
        .strip_prefix(SIGNED_AT_LABEL)
        .and_then(parse_signing_time)
        .ok_or_else(bad)?;
    let (name, tag, commit, beta) = match release {
        [name, tag, commit] => (*name, *tag, *commit, false),
        [name, tag, commit, BETA_MARKER] => (*name, *tag, *commit, true),
        _ => return Err(bad()),
    };
    if name != "batonly" {
        return Err(bad());
    }
    let version = tag
        .strip_prefix('v')
        .ok_or_else(bad)
        .and_then(|v| Version::parse(v).map_err(|_| bad()))?;
    let hex = commit
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !hex || !(commit.len() == 40 || commit.len() == 64) {
        return Err(bad());
    }
    if beta && channel == Channel::Stable {
        return Err(UpdateError::BetaOnStable(version));
    }
    Ok(ReleaseComment {
        version,
        commit: commit.to_owned(),
        signed_at,
        beta,
    })
}

/// A signing time: ASCII decimal digits only, no sign, no leading zero,
/// fitting a `u64`, and not before [`EARLIEST_SIGNING_TIME`]: the value of
/// a `timestamp:` field ([`SIGNED_AT_LABEL`]), in `SHA256SUMS`'s signed
/// comment and in the desktop packages' (SC-07).
#[must_use]
pub fn parse_signing_time(s: &str) -> Option<u64> {
    let digits = !s.is_empty() && s.len() <= 20 && s.bytes().all(|b| b.is_ascii_digit());
    if !digits || s.starts_with('0') {
        return None;
    }
    s.parse().ok().filter(|&t: &u64| t >= EARLIEST_SIGNING_TIME)
}
