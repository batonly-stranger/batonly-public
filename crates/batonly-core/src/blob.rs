//! Client-side blob encryption (#12), as specified in
//! [envelope.md § Large payloads and blobs](../../../docs/protocol/envelope.md#large-payloads-and-blobs).
//!
//! A blob is encrypted with its own random 32-byte key, in 65,536-byte
//! plaintext chunks, each sealed with XChaCha20-Poly1305 (the same AEAD as
//! envelopes). The stored object is a 24-byte header followed by the sealed
//! chunks:
//!
//! ```text
//! header  = "BTYB" || 0x01 || prefix            (prefix: 19 random bytes)
//! nonce_i = prefix || be32(i) || final_i        (final_i: 0x01 on the last chunk, else 0x00)
//! chunk_i = XChaCha20-Poly1305(key, nonce_i, aad = header, plaintext chunk i)
//! ```
//!
//! The chunk index and the final flag are in the nonce, so reordering,
//! dropping, duplicating or appending chunks, or cutting the stream at a
//! chunk boundary, all fail authentication. Every chunk but the last holds
//! exactly [`CHUNK`] bytes; the last holds 0 to [`CHUNK`] (one empty final
//! chunk for an empty blob), so the ciphertext length is a function of the
//! plaintext length ([`ciphertext_len`]).
//!
//! The key, `size` and `sha256` of the plaintext travel only inside the
//! sealed envelope, in a [`BlobRef`]. A reader checks every chunk's tag,
//! then `size` and `sha256`, before handing the content on. [`BlobOpener`]
//! streams: its output is provisional until [`BlobOpener::finish`]
//! succeeds, so a streaming caller writes to a temporary file and keeps it
//! only then.

use std::fmt;

use chacha20poly1305::aead::{AeadInOut as _, KeyInit as _};
use chacha20poly1305::{Tag, XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use zeroize::{Zeroize as _, Zeroizing};

use crate::a2a::{BLOB_SCHEME, Part, TASK_EXTENSION};
use crate::types::{Timestamp, Uuid7, b64u_decode, b64u_encode};

/// The `alg` of a blob reference.
pub const ALG: &str = "chunked-xchacha20poly1305-v1";

/// Plaintext bytes per chunk.
pub const CHUNK: usize = 65_536;

/// Poly1305 tag bytes per chunk.
pub const TAG: usize = 16;

/// Header bytes at the start of every stored object.
pub const HEADER_LEN: usize = 24;

/// The first five header bytes: magic and format version.
pub const MAGIC: [u8; 5] = *b"BTYB\x01";

const PREFIX_LEN: usize = HEADER_LEN - MAGIC.len();
const SEALED_CHUNK: usize = CHUNK + TAG;

/// Why a blob could not be sealed or opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum BlobCryptoError {
    /// The operating system's random number generator failed.
    #[error("random number generator failed")]
    Rng,
    /// The reference is malformed (bad key, hash, ID, `alg` or `chunk`).
    #[error("malformed blob reference: {0}")]
    Malformed(&'static str),
    /// The blob is larger than the caller allows, or than the format can hold.
    #[error("blob too large")]
    TooLarge,
    /// A chunk does not authenticate: wrong key, tampered, reordered or
    /// truncated ciphertext, or a bad header.
    #[error("blob does not decrypt")]
    Decrypt,
    /// Every chunk authenticated, but the plaintext's size or SHA-256
    /// differs from the reference.
    #[error("blob size or hash does not match its reference")]
    Integrity,
}

/// Ciphertext length of a blob of `size` plaintext bytes, or `None` if it
/// does not fit in a `u64` or needs more than 2^32 chunks.
#[must_use]
pub fn ciphertext_len(size: u64) -> Option<u64> {
    let chunk = CHUNK as u64;
    let chunks = size.div_ceil(chunk).max(1);
    if chunks > u64::from(u32::MAX) + 1 {
        return None;
    }
    (HEADER_LEN as u64)
        .checked_add(chunks.checked_mul(TAG as u64)?)?
        .checked_add(size)
}

fn nonce(header: &[u8; HEADER_LEN], index: u32, last: bool) -> XNonce {
    let mut n = [0u8; 24];
    n[..PREFIX_LEN].copy_from_slice(&header[MAGIC.len()..]);
    n[PREFIX_LEN..PREFIX_LEN + 4].copy_from_slice(&index.to_be_bytes());
    n[23] = u8::from(last);
    XNonce::from(n)
}

/// What the uploader puts in the [`BlobRef`]: the content key and the
/// plaintext's size and SHA-256. `Debug` never prints the key.
#[derive(Clone)]
pub struct BlobSecret {
    /// The random content key.
    pub key: Zeroizing<[u8; 32]>,
    /// Plaintext size, bytes.
    pub size: u64,
    /// SHA-256 of the plaintext.
    pub sha256: [u8; 32],
}

impl fmt::Debug for BlobSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlobSecret")
            .field("key", &"<redacted>")
            .field("size", &self.size)
            .field("sha256", &b64u_encode(self.sha256))
            .finish()
    }
}

impl BlobSecret {
    /// The reference to send inside an envelope, for the blob the relay
    /// stored as `id` until `expires_at`.
    #[must_use]
    pub fn to_ref(&self, id: &Uuid7, expires_at: Timestamp) -> BlobRef {
        BlobRef {
            id: id.as_str().to_owned(),
            size: self.size,
            sha256: b64u_encode(self.sha256),
            key: b64u_encode(self.key.as_slice()),
            alg: ALG.to_owned(),
            chunk: CHUNK as u64,
            expires_at,
        }
    }
}

/// Incremental encryption of one blob.
pub struct BlobSealer {
    cipher: XChaCha20Poly1305,
    key: Zeroizing<[u8; 32]>,
    header: [u8; HEADER_LEN],
    header_written: bool,
    index: u64,
    buf: Zeroizing<Vec<u8>>,
    hasher: Sha256,
    size: u64,
}

impl fmt::Debug for BlobSealer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlobSealer")
            .field("size", &self.size)
            .finish_non_exhaustive()
    }
}

impl BlobSealer {
    /// A sealer with a fresh random key and nonce prefix.
    ///
    /// # Errors
    ///
    /// [`BlobCryptoError::Rng`].
    pub fn new() -> Result<Self, BlobCryptoError> {
        let key = crate::crypto::random_bytes::<32>().map_err(|_| BlobCryptoError::Rng)?;
        let prefix =
            crate::crypto::random_bytes::<PREFIX_LEN>().map_err(|_| BlobCryptoError::Rng)?;
        Ok(Self::with_parts(&key, &prefix))
    }

    /// A sealer with a given key and nonce prefix, for reproducing test
    /// vectors. Only with the `test-vectors` feature (or in this crate's
    /// tests): a reused key and prefix breaks confidentiality.
    #[cfg(any(test, feature = "test-vectors"))]
    #[must_use]
    pub fn with_randomness(key: &[u8; 32], prefix: &[u8; 19]) -> Self {
        Self::with_parts(key, prefix)
    }

    fn with_parts(key: &[u8; 32], prefix: &[u8; PREFIX_LEN]) -> Self {
        let mut header = [0u8; HEADER_LEN];
        header[..MAGIC.len()].copy_from_slice(&MAGIC);
        header[MAGIC.len()..].copy_from_slice(prefix);
        Self {
            cipher: XChaCha20Poly1305::new_from_slice(key).expect("32-byte key"),
            key: Zeroizing::new(*key),
            header,
            header_written: false,
            index: 0,
            buf: Zeroizing::new(Vec::with_capacity(CHUNK + 1)),
            hasher: Sha256::new(),
            size: 0,
        }
    }

    fn seal_chunk(
        &mut self,
        plain: &[u8],
        last: bool,
        out: &mut Vec<u8>,
    ) -> Result<(), BlobCryptoError> {
        let index = u32::try_from(self.index).map_err(|_| BlobCryptoError::TooLarge)?;
        let start = out.len();
        out.extend_from_slice(plain);
        let tag = self
            .cipher
            .encrypt_inout_detached(
                &nonce(&self.header, index, last),
                &self.header,
                (&mut out[start..]).into(),
            )
            .map_err(|_| BlobCryptoError::TooLarge)?;
        out.extend_from_slice(&tag);
        self.index += 1;
        Ok(())
    }

    fn write_header(&mut self, out: &mut Vec<u8>) {
        if !self.header_written {
            out.extend_from_slice(&self.header);
            self.header_written = true;
        }
    }

    /// Add plaintext; appends the header (on the first call) and every chunk
    /// now known not to be the last to `out`.
    ///
    /// # Errors
    ///
    /// [`BlobCryptoError::TooLarge`] past 2^32 chunks.
    pub fn update(&mut self, mut data: &[u8], out: &mut Vec<u8>) -> Result<(), BlobCryptoError> {
        self.write_header(out);
        self.hasher.update(data);
        self.size = self
            .size
            .checked_add(data.len() as u64)
            .ok_or(BlobCryptoError::TooLarge)?;
        while !data.is_empty() {
            let take = (CHUNK + 1 - self.buf.len()).min(data.len());
            self.buf.extend_from_slice(&data[..take]);
            data = &data[take..];
            // A full chunk is sealed only once a byte after it arrives,
            // because the last chunk must carry the final flag.
            if self.buf.len() > CHUNK {
                let chunk: Zeroizing<Vec<u8>> = Zeroizing::new(self.buf[..CHUNK].to_vec());
                self.seal_chunk(&chunk, false, out)?;
                self.buf.drain(..CHUNK);
            }
        }
        Ok(())
    }

    /// Seal the last chunk and return the reference material.
    ///
    /// # Errors
    ///
    /// [`BlobCryptoError::TooLarge`] past 2^32 chunks.
    pub fn finish(mut self, out: &mut Vec<u8>) -> Result<BlobSecret, BlobCryptoError> {
        self.write_header(out);
        let last = std::mem::take(&mut *self.buf);
        let last = Zeroizing::new(last);
        self.seal_chunk(&last, true, out)?;
        Ok(BlobSecret {
            key: self.key.clone(),
            size: self.size,
            sha256: self.hasher.clone().finalize().into(),
        })
    }
}

/// Encrypt a whole blob. Returns the object to upload and the reference
/// material.
///
/// # Errors
///
/// [`BlobCryptoError::Rng`], or [`BlobCryptoError::TooLarge`].
pub fn seal(plaintext: &[u8]) -> Result<(Vec<u8>, BlobSecret), BlobCryptoError> {
    let len = ciphertext_len(plaintext.len() as u64).ok_or(BlobCryptoError::TooLarge)?;
    let mut out = Vec::with_capacity(usize::try_from(len).map_err(|_| BlobCryptoError::TooLarge)?);
    let mut s = BlobSealer::new()?;
    s.update(plaintext, &mut out)?;
    let secret = s.finish(&mut out)?;
    Ok((out, secret))
}

/// Incremental decryption and checking of one blob.
pub struct BlobOpener {
    cipher: XChaCha20Poly1305,
    want_size: u64,
    want_sha256: [u8; 32],
    want_ct: u64,
    seen_ct: u64,
    header: Option<[u8; HEADER_LEN]>,
    buf: Vec<u8>,
    index: u64,
    hasher: Sha256,
    size: u64,
    failed: bool,
}

impl fmt::Debug for BlobOpener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlobOpener")
            .field("want_size", &self.want_size)
            .field("seen_ct", &self.seen_ct)
            .finish_non_exhaustive()
    }
}

impl BlobOpener {
    /// An opener for the blob `r` describes, refusing anything over
    /// `max_size` plaintext bytes.
    ///
    /// # Errors
    ///
    /// [`BlobCryptoError::Malformed`] or [`BlobCryptoError::TooLarge`].
    pub fn new(r: &BlobRef, max_size: u64) -> Result<Self, BlobCryptoError> {
        let parts = r.check(max_size)?;
        Ok(Self {
            cipher: XChaCha20Poly1305::new_from_slice(parts.key.as_slice())
                .map_err(|_| BlobCryptoError::Malformed("key"))?,
            want_size: r.size,
            want_sha256: parts.sha256,
            want_ct: parts.ciphertext_len,
            seen_ct: 0,
            header: None,
            buf: Vec::with_capacity(SEALED_CHUNK + 1),
            index: 0,
            hasher: Sha256::new(),
            size: 0,
            failed: false,
        })
    }

    /// The exact ciphertext length this blob must have.
    #[must_use]
    pub fn ciphertext_len(&self) -> u64 {
        self.want_ct
    }

    fn open_chunk(
        &mut self,
        sealed: &[u8],
        last: bool,
        out: &mut Vec<u8>,
    ) -> Result<(), BlobCryptoError> {
        let header = self.header.ok_or(BlobCryptoError::Decrypt)?;
        let index = u32::try_from(self.index).map_err(|_| BlobCryptoError::Decrypt)?;
        let (ct, tag) = sealed.split_at(sealed.len() - TAG);
        let tag = Tag::try_from(tag).map_err(|_| BlobCryptoError::Decrypt)?;
        let start = out.len();
        out.extend_from_slice(ct);
        let ok = self
            .cipher
            .decrypt_inout_detached(
                &nonce(&header, index, last),
                &header,
                (&mut out[start..]).into(),
                &tag,
            )
            .is_ok();
        if !ok {
            out[start..].zeroize();
            out.truncate(start);
            return Err(BlobCryptoError::Decrypt);
        }
        self.hasher.update(&out[start..]);
        self.size += (out.len() - start) as u64;
        self.index += 1;
        Ok(())
    }

    /// Add ciphertext; appends every chunk that authenticated and is known
    /// not to be the last to `out`. The output is provisional until
    /// [`BlobOpener::finish`] succeeds. After any error the opener stays
    /// failed: every later call fails too.
    ///
    /// # Errors
    ///
    /// [`BlobCryptoError::Decrypt`] on a bad header or chunk, or more
    /// ciphertext than the reference allows.
    pub fn update(&mut self, data: &[u8], out: &mut Vec<u8>) -> Result<(), BlobCryptoError> {
        if self.failed {
            return Err(BlobCryptoError::Decrypt);
        }
        let r = self.update_inner(data, out);
        self.failed = r.is_err();
        r
    }

    fn update_inner(&mut self, mut data: &[u8], out: &mut Vec<u8>) -> Result<(), BlobCryptoError> {
        self.seen_ct = self.seen_ct.saturating_add(data.len() as u64);
        if self.seen_ct > self.want_ct {
            return Err(BlobCryptoError::Decrypt);
        }
        if self.header.is_none() {
            let take = (HEADER_LEN - self.buf.len()).min(data.len());
            self.buf.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.buf.len() < HEADER_LEN {
                return Ok(());
            }
            let mut h = [0u8; HEADER_LEN];
            h.copy_from_slice(&self.buf);
            if h[..MAGIC.len()] != MAGIC {
                return Err(BlobCryptoError::Decrypt);
            }
            self.header = Some(h);
            self.buf.clear();
        }
        while !data.is_empty() {
            let take = (SEALED_CHUNK + 1 - self.buf.len()).min(data.len());
            self.buf.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.buf.len() > SEALED_CHUNK {
                let chunk: Vec<u8> = self.buf.drain(..SEALED_CHUNK).collect();
                self.open_chunk(&chunk, false, out)?;
            }
        }
        Ok(())
    }

    /// Open the last chunk, then check `size` and `sha256`.
    ///
    /// # Errors
    ///
    /// [`BlobCryptoError::Decrypt`] (including a truncated stream) or
    /// [`BlobCryptoError::Integrity`].
    pub fn finish(mut self, out: &mut Vec<u8>) -> Result<(), BlobCryptoError> {
        if self.failed
            || self.seen_ct != self.want_ct
            || self.header.is_none()
            || self.buf.len() < TAG
        {
            return Err(BlobCryptoError::Decrypt);
        }
        let last = std::mem::take(&mut self.buf);
        self.open_chunk(&last, true, out)?;
        let sha: [u8; 32] = self.hasher.finalize().into();
        if self.size != self.want_size || !bool::from(sha.ct_eq(&self.want_sha256)) {
            return Err(BlobCryptoError::Integrity);
        }
        Ok(())
    }
}

/// Decrypt and check a whole blob against its reference.
///
/// # Errors
///
/// As [`BlobOpener::new`], [`BlobOpener::update`] and [`BlobOpener::finish`].
pub fn open(ciphertext: &[u8], r: &BlobRef, max_size: u64) -> Result<Vec<u8>, BlobCryptoError> {
    let mut o = BlobOpener::new(r, max_size)?;
    // Zeroised on drop, so a failure leaves no partial plaintext behind.
    let mut out = Zeroizing::new(Vec::with_capacity(
        usize::try_from(r.size).map_err(|_| BlobCryptoError::TooLarge)?,
    ));
    o.update(ciphertext, &mut out)?;
    o.finish(&mut out)?;
    Ok(std::mem::take(&mut *out))
}

/// The `blob` object of a blob reference part
/// ([envelope.md § Large payloads and blobs](../../../docs/protocol/envelope.md#large-payloads-and-blobs);
/// schema `docs/protocol/schemas/blob-ref.schema.json`). It travels only
/// inside a sealed envelope. `Debug` never prints the content key.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobRef {
    /// Blob ID (`UUIDv7`), as the relay assigned it.
    pub id: String,
    /// Plaintext size, bytes.
    pub size: u64,
    /// base64url SHA-256 of the plaintext.
    pub sha256: String,
    /// base64url 32-byte content key.
    pub key: String,
    /// [`ALG`].
    pub alg: String,
    /// Plaintext chunk size, [`CHUNK`].
    pub chunk: u64,
    /// When the relay deletes it.
    pub expires_at: Timestamp,
}

impl Drop for BlobRef {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl fmt::Debug for BlobRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlobRef")
            .field("id", &self.id)
            .field("size", &self.size)
            .field("sha256", &self.sha256)
            .field("key", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

struct Checked {
    key: Zeroizing<[u8; 32]>,
    sha256: [u8; 32],
    ciphertext_len: u64,
}

fn decode32(s: &str, what: &'static str) -> Result<Zeroizing<[u8; 32]>, BlobCryptoError> {
    let v = Zeroizing::new(b64u_decode(s).map_err(|_| BlobCryptoError::Malformed(what))?);
    let a: [u8; 32] = v
        .as_slice()
        .try_into()
        .map_err(|_| BlobCryptoError::Malformed(what))?;
    Ok(Zeroizing::new(a))
}

impl BlobRef {
    fn check(&self, max_size: u64) -> Result<Checked, BlobCryptoError> {
        if self.alg != ALG {
            return Err(BlobCryptoError::Malformed("alg"));
        }
        if self.chunk != CHUNK as u64 {
            return Err(BlobCryptoError::Malformed("chunk"));
        }
        if self.id.parse::<Uuid7>().is_err() {
            return Err(BlobCryptoError::Malformed("id"));
        }
        if self.size > max_size {
            return Err(BlobCryptoError::TooLarge);
        }
        let key = decode32(&self.key, "key")?;
        let sha256 = *decode32(&self.sha256, "sha256")?;
        let ciphertext_len = ciphertext_len(self.size).ok_or(BlobCryptoError::TooLarge)?;
        Ok(Checked {
            key,
            sha256,
            ciphertext_len,
        })
    }

    /// Check the reference's form and that it is at most `max_size`
    /// plaintext bytes.
    ///
    /// # Errors
    ///
    /// [`BlobCryptoError::Malformed`] or [`BlobCryptoError::TooLarge`].
    pub fn validate(&self, max_size: u64) -> Result<(), BlobCryptoError> {
        self.check(max_size).map(|_| ())
    }

    /// The ciphertext length the stored object must have, if `size` is
    /// representable.
    #[must_use]
    pub fn ciphertext_len(&self) -> Option<u64> {
        ciphertext_len(self.size)
    }

    /// The reference as an A2A part: `url` `batonly-blob:<id>`, the file
    /// name and media type, and this object under
    /// `metadata["https://batonly.ai/ext/task/v1"].blob`.
    ///
    /// # Panics
    ///
    /// Never: a blob reference always serialises.
    #[must_use]
    pub fn to_part(&self, filename: Option<String>, media_type: Option<String>) -> Part {
        let mut ext = Map::new();
        ext.insert(
            "blob".into(),
            serde_json::to_value(self).expect("blob ref serialises"),
        );
        let mut meta = Map::new();
        meta.insert(TASK_EXTENSION.into(), Value::Object(ext));
        Part {
            url: Some(format!("{BLOB_SCHEME}{}", self.id)),
            filename,
            media_type,
            metadata: Some(meta),
            ..Part::default()
        }
    }

    /// Read the reference from a `batonly-blob:` part. `None` if the part is
    /// not one, or its metadata does not match its URL. Call
    /// [`BlobRef::validate`] before using it.
    #[must_use]
    pub fn from_part(part: &Part) -> Option<Self> {
        let id = part.url.as_deref()?.strip_prefix(BLOB_SCHEME)?;
        let blob = part.batonly_metadata()?.get("blob")?;
        let r: Self = serde_json::from_value(blob.clone()).ok()?;
        (r.id == id).then_some(r)
    }
}

#[cfg(test)]
#[allow(clippy::cast_possible_truncation, clippy::assert_is_empty)]
mod tests {
    use super::*;

    const MAX: u64 = 1 << 30;
    const ID: &str = "019a7a3e-6000-7000-8000-0000000000b1";

    fn exp() -> Timestamp {
        Timestamp::from_unix_seconds(1_763_561_000)
    }

    fn sealed(len: usize) -> (Vec<u8>, Vec<u8>, BlobRef) {
        let plain: Vec<u8> = (0..len).map(|i| (i * 7 % 251) as u8).collect();
        let (ct, secret) = seal(&plain).unwrap();
        let r = secret.to_ref(&ID.parse().unwrap(), exp());
        (plain, ct, r)
    }

    #[test]
    fn round_trips_at_chunk_boundaries() {
        for len in [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK, 2 * CHUNK + 5] {
            let (plain, ct, r) = sealed(len);
            assert_eq!(
                ct.len() as u64,
                ciphertext_len(len as u64).unwrap(),
                "len {len}"
            );
            assert_eq!(open(&ct, &r, MAX).unwrap(), plain, "len {len}");
        }
    }

    #[test]
    fn streaming_in_odd_pieces_matches_whole() {
        let key = [7u8; 32];
        let prefix = [9u8; 19];
        let plain: Vec<u8> = (0..(3 * CHUNK + 123)).map(|i| (i % 256) as u8).collect();
        let mut whole = Vec::new();
        let mut s = BlobSealer::with_randomness(&key, &prefix);
        s.update(&plain, &mut whole).unwrap();
        let sec = s.finish(&mut whole).unwrap();
        let mut pieces = Vec::new();
        let mut s = BlobSealer::with_randomness(&key, &prefix);
        for p in plain.chunks(1000) {
            s.update(p, &mut pieces).unwrap();
        }
        s.finish(&mut pieces).unwrap();
        assert_eq!(whole, pieces);
        let r = sec.to_ref(&ID.parse().unwrap(), exp());
        let mut o = BlobOpener::new(&r, MAX).unwrap();
        let mut out = Vec::new();
        for p in whole.chunks(777) {
            o.update(p, &mut out).unwrap();
        }
        o.finish(&mut out).unwrap();
        assert_eq!(out, plain);
    }

    #[test]
    fn tampered_byte_fails_anywhere() {
        let (_, ct, r) = sealed(2 * CHUNK + 10);
        for pos in [0, 5, HEADER_LEN, HEADER_LEN + CHUNK + 3, ct.len() - 1] {
            let mut bad = ct.clone();
            bad[pos] ^= 1;
            assert_eq!(
                open(&bad, &r, MAX),
                Err(BlobCryptoError::Decrypt),
                "pos {pos}"
            );
        }
    }

    #[test]
    fn truncation_is_detected() {
        let (_, ct, r) = sealed(2 * CHUNK + 10);
        // Cut at a chunk boundary: the remaining stream is well-formed but
        // has no final chunk. The reference's size rejects it up front; a
        // reference claiming the shorter size still fails, on the final flag.
        let cut = HEADER_LEN + 2 * SEALED_CHUNK;
        assert_eq!(open(&ct[..cut], &r, MAX), Err(BlobCryptoError::Decrypt));
        let mut short = r.clone();
        short.size = 2 * CHUNK as u64;
        assert_eq!(open(&ct[..cut], &short, MAX), Err(BlobCryptoError::Decrypt));
        assert_eq!(
            open(&ct[..ct.len() - 1], &r, MAX),
            Err(BlobCryptoError::Decrypt)
        );
        assert_eq!(open(&ct[..10], &r, MAX), Err(BlobCryptoError::Decrypt));
    }

    #[test]
    fn extension_is_detected() {
        let (_, ct, r) = sealed(CHUNK);
        let mut longer = ct.clone();
        longer.extend_from_slice(&[0u8; TAG]);
        assert_eq!(open(&longer, &r, MAX), Err(BlobCryptoError::Decrypt));
        // Even with a reference that claims the longer size.
        let mut big = r.clone();
        big.size = CHUNK as u64 + 1;
        let mut longer = ct.clone();
        longer.extend_from_slice(&[0u8; TAG + 1]);
        assert_eq!(open(&longer, &big, MAX), Err(BlobCryptoError::Decrypt));
    }

    #[test]
    fn reordered_chunks_fail() {
        let (_, ct, r) = sealed(3 * CHUNK);
        let a = HEADER_LEN..HEADER_LEN + SEALED_CHUNK;
        let b = HEADER_LEN + SEALED_CHUNK..HEADER_LEN + 2 * SEALED_CHUNK;
        let mut bad = ct[..HEADER_LEN].to_vec();
        bad.extend_from_slice(&ct[b]);
        bad.extend_from_slice(&ct[a]);
        bad.extend_from_slice(&ct[HEADER_LEN + 2 * SEALED_CHUNK..]);
        assert_eq!(bad.len(), ct.len());
        assert_eq!(open(&bad, &r, MAX), Err(BlobCryptoError::Decrypt));
    }

    #[test]
    fn wrong_key_or_hash_or_size() {
        let (_, ct, r) = sealed(100);
        let mut k = r.clone();
        k.key = b64u_encode([1u8; 32]);
        assert_eq!(open(&ct, &k, MAX), Err(BlobCryptoError::Decrypt));
        let mut h = r.clone();
        h.sha256 = b64u_encode([0u8; 32]);
        assert_eq!(open(&ct, &h, MAX), Err(BlobCryptoError::Integrity));
        let (_, ct2, _) = sealed(100);
        // Another blob's ciphertext under this reference: other key.
        assert_eq!(open(&ct2, &r, MAX), Err(BlobCryptoError::Decrypt));
    }

    #[test]
    fn swapped_header_fails() {
        let (_, mut ct, r) = sealed(10);
        ct[MAGIC.len()] ^= 0x80; // the nonce prefix, which is also the AAD
        assert_eq!(open(&ct, &r, MAX), Err(BlobCryptoError::Decrypt));
    }

    #[test]
    fn reference_checks() {
        let (_, ct, r) = sealed(10);
        assert_eq!(open(&ct, &r, 9), Err(BlobCryptoError::TooLarge));
        for (f, what) in [
            (
                Box::new(|r: &mut BlobRef| r.alg = "secretstream-xchacha20poly1305".into())
                    as Box<dyn Fn(&mut BlobRef)>,
                "alg",
            ),
            (Box::new(|r: &mut BlobRef| r.chunk = 4096), "chunk"),
            (Box::new(|r: &mut BlobRef| r.id = "not-a-uuid".into()), "id"),
            (
                Box::new(|r: &mut BlobRef| r.key = b64u_encode([0u8; 31])),
                "key",
            ),
            (Box::new(|r: &mut BlobRef| r.sha256 = "!!".into()), "sha256"),
        ] {
            let mut bad = r.clone();
            f(&mut bad);
            assert_eq!(bad.validate(MAX), Err(BlobCryptoError::Malformed(what)));
        }
    }

    #[test]
    fn part_round_trip() {
        let (_, _, r) = sealed(5);
        let p = r.to_part(Some("a.txt".into()), Some("text/plain".into()));
        assert!(p.is_blob_ref());
        assert_eq!(BlobRef::from_part(&p), Some(r.clone()));
        let mut other = p.clone();
        other.url = Some(format!("{BLOB_SCHEME}019a7a3e-6000-7000-8000-0000000000b2"));
        assert_eq!(BlobRef::from_part(&other), None);
    }

    #[test]
    fn debug_never_prints_the_key() {
        let (_, _, r) = sealed(5);
        assert!(!format!("{r:?}").contains(&r.key));
        let (_, s) = seal(b"x").unwrap();
        assert!(!format!("{s:?}").contains(&b64u_encode(s.key.as_slice())));
    }

    #[test]
    fn opener_stays_failed_after_an_error() {
        let (_, ct, r) = sealed(2 * CHUNK + 3);
        let mut o = BlobOpener::new(&r, MAX).unwrap();
        let mut out = Vec::new();
        let mut bad = ct[..=HEADER_LEN + SEALED_CHUNK].to_vec();
        bad[HEADER_LEN] ^= 1;
        assert_eq!(o.update(&bad, &mut out), Err(BlobCryptoError::Decrypt));
        assert!(out.is_empty());
        // Feeding the genuine bytes afterwards does not revive it.
        assert_eq!(
            o.update(&ct[HEADER_LEN + SEALED_CHUNK + 1..], &mut out),
            Err(BlobCryptoError::Decrypt)
        );
        assert_eq!(o.finish(&mut out), Err(BlobCryptoError::Decrypt));
        assert!(out.is_empty());
    }

    #[test]
    fn length_formula() {
        assert_eq!(ciphertext_len(0), Some(40));
        assert_eq!(ciphertext_len(CHUNK as u64), Some((24 + 16 + CHUNK) as u64));
        assert_eq!(
            ciphertext_len(CHUNK as u64 + 1),
            Some((24 + 32 + CHUNK + 1) as u64)
        );
        assert_eq!(ciphertext_len(u64::MAX), None);
    }
}
