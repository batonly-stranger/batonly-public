//! The stream's byte layouts ([mode3.md § 3.1–3.2]): the stream ID, the
//! per-direction keys, frame sealing and the inner frames.
//!
//! ```text
//! sid   = BLAKE2b-256(key = stream_secret,
//!                     "batonly-stream-id-v1"  || 0x00 || tunnel_id (16) || be32(conn))
//! k     = BLAKE2b-256(key = stream_secret,
//!                     "batonly-stream-key-v1" || 0x00 || tunnel_id (16) || be32(conn)
//!                                             || sender device ID (32 raw bytes))
//! frame = nonce (24 random bytes)
//!         || XChaCha20-Poly1305(k, nonce, aad = "batonly-stream-v1" || sid, inner)
//! inner = type (1) || be64(offset) || be64(ack) || payload
//! ```
//!
//! `BLAKE2b` here is keyed (libsodium `crypto_generichash` with the 32-byte
//! secret as key, 32-byte output). `tunnel_id` is the 16 bytes of the UUID.
//! The integers are big-endian, like every other length or counter in the
//! protocol (`be32(conn)`, the blob nonce). Test vector:
//! `docs/protocol/examples/stream.vector.json`.
//!
//! [mode3.md § 3.1–3.2]: ../../../../docs/protocol/mode3.md

use std::fmt;
use std::str::FromStr;

use batonly_core::mode3::StreamSecret;
use batonly_core::types::{DeviceId, Uuid7};
use blake2::Blake2bMac;
use blake2::digest::consts::U32;
use blake2::digest::{FixedOutput as _, KeyInit as _, Update as _};
use chacha20poly1305::aead::AeadInOut as _;
use chacha20poly1305::{Tag, XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

/// Context of the stream ID derivation.
pub const SID_CONTEXT: &[u8] = b"batonly-stream-id-v1";
/// Context of the key derivation.
pub const KEY_CONTEXT: &[u8] = b"batonly-stream-key-v1";
/// Prefix of every frame's associated data (followed by the `sid`).
pub const AAD_CONTEXT: &[u8] = b"batonly-stream-v1";
/// Random nonce at the start of every frame.
pub const NONCE_LEN: usize = 24;
/// Poly1305 tag at the end of every frame.
pub const TAG_LEN: usize = 16;
/// `type || offset || ack`.
pub const INNER_HEADER_LEN: usize = 17;
/// Largest DATA payload, bytes.
pub const MAX_PAYLOAD: usize = 65_536;
/// Smallest sealed frame: an inner frame with no payload.
pub const MIN_FRAME: usize = NONCE_LEN + INNER_HEADER_LEN + TAG_LEN;
/// Largest sealed frame: a full DATA frame (65,593 bytes, within the relay's
/// default `stream_frame_max` of 65,600).
pub const MAX_FRAME: usize = MIN_FRAME + MAX_PAYLOAD;

/// A tunnel's ID as the 16 bytes of its UUID (`tunnel.offer`'s
/// `tunnel_id`, a `UUIDv7`).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct TunnelId([u8; 16]);

impl TunnelId {
    /// From raw bytes.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// The 16 raw bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl From<&Uuid7> for TunnelId {
    fn from(u: &Uuid7) -> Self {
        u.as_str().parse().expect("a Uuid7 is a hyphenated UUID")
    }
}

impl FromStr for TunnelId {
    type Err = FrameError;

    /// A hyphenated UUID (`8-4-4-4-12` hex digits, either case).
    fn from_str(s: &str) -> Result<Self, FrameError> {
        let b = s.as_bytes();
        if b.len() != 36 || [8, 13, 18, 23].iter().any(|&i| b[i] != b'-') {
            return Err(FrameError::TunnelId);
        }
        let hex: Vec<u8> = b.iter().copied().filter(|&c| c != b'-').collect();
        if hex.len() != 32 {
            return Err(FrameError::TunnelId);
        }
        let nib = |c: u8| match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            b'A'..=b'F' => Ok(c - b'A' + 10),
            _ => Err(FrameError::TunnelId),
        };
        let mut out = [0u8; 16];
        for (i, pair) in hex.as_chunks::<2>().0.iter().enumerate() {
            out[i] = (nib(pair[0])? << 4) | nib(pair[1])?;
        }
        Ok(Self(out))
    }
}

impl fmt::Debug for TunnelId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TunnelId(")?;
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        write!(f, ")")
    }
}

/// Keyed `BLAKE2b-256` of the concatenation of `parts`.
fn mac(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <Blake2bMac<U32>>::new_from_slice(key).expect("32-byte key fits BLAKE2b");
    for p in parts {
        m.update(p);
    }
    m.finalize_fixed().into()
}

/// The stream ID of connection `conn` (§ 3.1). The relay pairs the two ends
/// by it and never learns `tunnel_id` or `conn`.
#[must_use]
pub fn sid(secret: &StreamSecret, tunnel_id: &TunnelId, conn: u32) -> [u8; 32] {
    mac(
        secret.as_bytes(),
        &[SID_CONTEXT, &[0], tunnel_id.as_bytes(), &conn.to_be_bytes()],
    )
}

/// The key `sender` seals its frames of connection `conn` with (§ 3.2): one
/// key per direction and connection.
#[must_use]
pub fn stream_key(
    secret: &StreamSecret,
    tunnel_id: &TunnelId,
    conn: u32,
    sender: &DeviceId,
) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(mac(
        secret.as_bytes(),
        &[
            KEY_CONTEXT,
            &[0],
            tunnel_id.as_bytes(),
            &conn.to_be_bytes(),
            &sender.to_bytes(),
        ],
    ))
}

/// A frame or inner frame that is not what § 3.2 allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum FrameError {
    /// The frame did not authenticate (wrong key, wrong `sid`, tampered,
    /// truncated). A transport failure, not a reason for RST (§ 3.2).
    #[error("frame does not decrypt")]
    Undecryptable,
    /// An authenticated inner frame with an unknown type.
    #[error("unknown inner frame type {0}")]
    UnknownType(u8),
    /// An authenticated inner frame shorter than its 17-byte header.
    #[error("inner frame too short")]
    Short,
    /// DATA with no payload or more than 65,536 bytes.
    #[error("DATA payload of {0} bytes (must be 1 to 65,536)")]
    DataLength(usize),
    /// A non-DATA frame with a payload.
    #[error("{0:?} frame with a payload")]
    Payload(Kind),
    /// A DATA payload above [`MAX_PAYLOAD`] given to the sealer.
    #[error("payload too large to seal")]
    TooLarge,
    /// No randomness for a nonce.
    #[error("no randomness for a nonce")]
    Rng,
    /// Not a hyphenated UUID.
    #[error("tunnel_id is not a UUID")]
    TunnelId,
}

/// Inner frame types (§ 3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// 1: `payload` is the sender's bytes from `offset`.
    Data = 1,
    /// 2: acknowledgement and keepalive, no payload.
    Ack = 2,
    /// 3: the first frame after every attach; `ack` is the bytes received.
    Resume = 3,
    /// 4: the sender's side closed cleanly at `offset`.
    Fin = 4,
    /// 5: the connection is dead.
    Rst = 5,
}

impl Kind {
    fn from_byte(b: u8) -> Result<Self, FrameError> {
        Ok(match b {
            1 => Self::Data,
            2 => Self::Ack,
            3 => Self::Resume,
            4 => Self::Fin,
            5 => Self::Rst,
            _ => return Err(FrameError::UnknownType(b)),
        })
    }
}

/// An inner (plaintext) frame.
///
/// `offset` means something only for DATA (where the payload starts) and
/// FIN (where the sender's bytes end); this implementation sends 0 in the
/// others and ignores it on receipt. `ack` is in every frame: the bytes the
/// sender has delivered to its local socket.
#[derive(Clone, PartialEq, Eq)]
pub struct Inner {
    /// The type.
    pub kind: Kind,
    /// Stream offset (DATA, FIN).
    pub offset: u64,
    /// Bytes received and delivered.
    pub ack: u64,
    /// DATA bytes; empty for the other types.
    pub payload: Vec<u8>,
}

impl fmt::Debug for Inner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Inner")
            .field("kind", &self.kind)
            .field("offset", &self.offset)
            .field("ack", &self.ack)
            .field("payload_len", &self.payload.len())
            .finish()
    }
}

impl Inner {
    /// A frame with no payload.
    #[must_use]
    pub fn control(kind: Kind, offset: u64, ack: u64) -> Self {
        Self {
            kind,
            offset,
            ack,
            payload: Vec::new(),
        }
    }

    /// The bytes: `type || be64(offset) || be64(ack) || payload`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(INNER_HEADER_LEN + self.payload.len() + TAG_LEN);
        out.push(self.kind as u8);
        out.extend_from_slice(&self.offset.to_be_bytes());
        out.extend_from_slice(&self.ack.to_be_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    /// Parse and check an inner frame: a known type, DATA with 1 to 65,536
    /// bytes, every other type with none.
    ///
    /// # Errors
    ///
    /// The [`FrameError`] for the first rule broken.
    pub fn decode(bytes: &[u8]) -> Result<Self, FrameError> {
        if bytes.len() < INNER_HEADER_LEN {
            return Err(FrameError::Short);
        }
        let kind = Kind::from_byte(bytes[0])?;
        let be64 = |b: &[u8]| {
            let mut a = [0u8; 8];
            a.copy_from_slice(b);
            u64::from_be_bytes(a)
        };
        let offset = be64(&bytes[1..9]);
        let ack = be64(&bytes[9..17]);
        let payload = &bytes[INNER_HEADER_LEN..];
        match kind {
            Kind::Data if payload.is_empty() || payload.len() > MAX_PAYLOAD => {
                return Err(FrameError::DataLength(payload.len()));
            }
            Kind::Data => {}
            _ if !payload.is_empty() => return Err(FrameError::Payload(kind)),
            _ => {}
        }
        Ok(Self {
            kind,
            offset,
            ack,
            payload: payload.to_vec(),
        })
    }
}

fn aad(sid: &[u8; 32]) -> [u8; 49] {
    let mut a = [0u8; 49];
    a[..AAD_CONTEXT.len()].copy_from_slice(AAD_CONTEXT);
    a[AAD_CONTEXT.len()..].copy_from_slice(sid);
    a
}

/// Seals this end's frames of one connection.
pub struct Sealer {
    cipher: XChaCha20Poly1305,
    aad: [u8; 49],
}

impl fmt::Debug for Sealer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Sealer(<key>)")
    }
}

impl Sealer {
    /// For frames under `key` in the stream `sid`.
    ///
    /// # Panics
    ///
    /// Never: the key is 32 bytes.
    #[must_use]
    pub fn new(key: &[u8; 32], sid: &[u8; 32]) -> Self {
        Self {
            cipher: XChaCha20Poly1305::new_from_slice(key).expect("32-byte key"),
            aad: aad(sid),
        }
    }

    /// Seal `inner` with a fresh random nonce.
    ///
    /// # Errors
    ///
    /// [`FrameError::Rng`], or [`FrameError::TooLarge`] for a payload above
    /// [`MAX_PAYLOAD`].
    pub fn seal(&self, inner: &Inner) -> Result<Vec<u8>, FrameError> {
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce).map_err(|_| FrameError::Rng)?;
        self.seal_with_nonce(inner, &nonce)
    }

    /// Seal `inner` with `nonce`. Only for test vectors: a real sender
    /// never chooses its nonce.
    ///
    /// # Errors
    ///
    /// [`FrameError::TooLarge`] for a payload above [`MAX_PAYLOAD`].
    pub fn seal_with_nonce(
        &self,
        inner: &Inner,
        nonce: &[u8; NONCE_LEN],
    ) -> Result<Vec<u8>, FrameError> {
        if inner.payload.len() > MAX_PAYLOAD {
            return Err(FrameError::TooLarge);
        }
        let mut out = Vec::with_capacity(MIN_FRAME + inner.payload.len());
        out.extend_from_slice(nonce);
        out.extend_from_slice(&inner.encode());
        let tag = self
            .cipher
            .encrypt_inout_detached(
                &XNonce::from(*nonce),
                &self.aad,
                (&mut out[NONCE_LEN..]).into(),
            )
            .map_err(|_| FrameError::TooLarge)?;
        out.extend_from_slice(&tag);
        Ok(out)
    }
}

/// Opens the peer's frames of one connection.
pub struct Opener {
    cipher: XChaCha20Poly1305,
    aad: [u8; 49],
}

impl fmt::Debug for Opener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Opener(<key>)")
    }
}

impl Opener {
    /// For frames under `key` (the peer's) in the stream `sid`.
    ///
    /// # Panics
    ///
    /// Never: the key is 32 bytes.
    #[must_use]
    pub fn new(key: &[u8; 32], sid: &[u8; 32]) -> Self {
        Self {
            cipher: XChaCha20Poly1305::new_from_slice(key).expect("32-byte key"),
            aad: aad(sid),
        }
    }

    /// Open and parse a frame.
    ///
    /// # Errors
    ///
    /// [`FrameError::Undecryptable`] when the frame is outside the size
    /// bounds or does not authenticate (a transport failure); any other
    /// [`FrameError`] when it authenticated but is not a valid inner frame
    /// (a protocol error: the peer sent it).
    pub fn open(&self, frame: &[u8]) -> Result<Inner, FrameError> {
        if frame.len() < MIN_FRAME || frame.len() > MAX_FRAME {
            return Err(FrameError::Undecryptable);
        }
        let (nonce, rest) = frame.split_at(NONCE_LEN);
        let (ct, tag) = rest.split_at(rest.len() - TAG_LEN);
        let tag = Tag::try_from(tag).map_err(|_| FrameError::Undecryptable)?;
        let mut n = [0u8; NONCE_LEN];
        n.copy_from_slice(nonce);
        let mut buf = ct.to_vec();
        self.cipher
            .decrypt_inout_detached(&XNonce::from(n), &self.aad, buf.as_mut_slice().into(), &tag)
            .map_err(|_| FrameError::Undecryptable)?;
        Inner::decode(&buf)
    }
}

#[cfg(test)]
#[allow(clippy::many_single_char_names)]
mod tests {
    use super::*;

    fn secret() -> StreamSecret {
        StreamSecret::from_bytes([7; 32])
    }

    fn tid() -> TunnelId {
        "019a7a3e-7400-7000-8000-0000000000f1".parse().unwrap()
    }

    fn dev(n: u8) -> DeviceId {
        batonly_core::types::b64u_encode([n; 32]).parse().unwrap()
    }

    #[test]
    fn tunnel_id_parses_uuids_only() {
        let t = tid();
        assert_eq!(t.as_bytes()[0], 0x01);
        assert_eq!(t.as_bytes()[15], 0xf1);
        let u: Uuid7 = "019a7a3e-7400-7000-8000-0000000000f1".parse().unwrap();
        assert_eq!(TunnelId::from(&u), t);
        assert_eq!(
            "019A7A3E-7400-7000-8000-0000000000F1"
                .parse::<TunnelId>()
                .unwrap(),
            t
        );
        for bad in [
            "",
            "019a7a3e740070008000000000000000f1",
            "019a7a3e-7400-7000-8000-0000000000fg",
            "019a7a3e-7400-7000-8000-0000000000f",
            "019a7a3e-7400-7000-8000+0000000000f1",
            "019a7a3e-7400-7000-8000-0000000000f1-",
        ] {
            assert!(bad.parse::<TunnelId>().is_err(), "{bad}");
        }
    }

    #[test]
    fn derivations_separate_conn_tunnel_direction_and_secret() {
        let s = secret();
        let a = sid(&s, &tid(), 0);
        assert_ne!(a, sid(&s, &tid(), 1));
        assert_ne!(a, sid(&StreamSecret::from_bytes([8; 32]), &tid(), 0));
        assert_ne!(a, sid(&s, &TunnelId::from_bytes([0; 16]), 0));
        let k = stream_key(&s, &tid(), 0, &dev(1));
        assert_ne!(*k, *stream_key(&s, &tid(), 0, &dev(2)));
        assert_ne!(*k, *stream_key(&s, &tid(), 1, &dev(1)));
        assert_ne!(*k, a, "the key is not the sid");
        // The same inputs give the same outputs.
        assert_eq!(a, sid(&s, &tid(), 0));
    }

    #[test]
    fn inner_frames_round_trip_and_are_checked() {
        let data = Inner {
            kind: Kind::Data,
            offset: 5,
            ack: 9,
            payload: vec![1, 2, 3],
        };
        let b = data.encode();
        assert_eq!(b[0], 1);
        assert_eq!(&b[1..9], &5u64.to_be_bytes());
        assert_eq!(&b[9..17], &9u64.to_be_bytes());
        assert_eq!(Inner::decode(&b).unwrap(), data);
        for k in [Kind::Ack, Kind::Resume, Kind::Fin, Kind::Rst] {
            let f = Inner::control(k, 1, 2);
            assert_eq!(Inner::decode(&f.encode()).unwrap(), f);
            let mut with_payload = f.encode();
            with_payload.push(0);
            assert_eq!(
                Inner::decode(&with_payload).unwrap_err(),
                FrameError::Payload(k)
            );
        }
        assert_eq!(
            Inner::decode(&Inner::control(Kind::Data, 0, 0).encode()).unwrap_err(),
            FrameError::DataLength(0)
        );
        let mut big = Inner::control(Kind::Ack, 0, 0).encode();
        big[0] = 1;
        big.extend(std::iter::repeat_n(0, MAX_PAYLOAD + 1));
        assert_eq!(
            Inner::decode(&big).unwrap_err(),
            FrameError::DataLength(MAX_PAYLOAD + 1)
        );
        big.pop();
        assert!(Inner::decode(&big).is_ok());
        for t in [0u8, 6, 255] {
            let mut f = Inner::control(Kind::Ack, 0, 0).encode();
            f[0] = t;
            assert_eq!(Inner::decode(&f).unwrap_err(), FrameError::UnknownType(t));
        }
        assert_eq!(Inner::decode(&[2; 16]).unwrap_err(), FrameError::Short);
    }

    fn pair(conn: u32) -> (Sealer, Opener) {
        let s = secret();
        let id = sid(&s, &tid(), conn);
        let k = stream_key(&s, &tid(), conn, &dev(1));
        (Sealer::new(&k, &id), Opener::new(&k, &id))
    }

    #[test]
    fn seal_open_round_trip_with_fresh_nonces() {
        let (s, o) = pair(0);
        let f = Inner {
            kind: Kind::Data,
            offset: 0,
            ack: 0,
            payload: vec![42; MAX_PAYLOAD],
        };
        let a = s.seal(&f).unwrap();
        let b = s.seal(&f).unwrap();
        assert_eq!(a.len(), MAX_FRAME);
        assert_eq!(MAX_FRAME, 65_593);
        assert_ne!(a[..NONCE_LEN], b[..NONCE_LEN], "a fresh nonce per frame");
        assert_eq!(o.open(&a).unwrap(), f);
        assert_eq!(o.open(&b).unwrap(), f);
        let ack = s.seal(&Inner::control(Kind::Ack, 0, 3)).unwrap();
        assert_eq!(ack.len(), MIN_FRAME);
        assert_eq!(o.open(&ack).unwrap().ack, 3);
    }

    #[test]
    fn tampering_and_the_wrong_key_sid_or_conn_do_not_open() {
        let (s, o) = pair(0);
        let f = s
            .seal(&Inner {
                kind: Kind::Data,
                offset: 0,
                ack: 0,
                payload: b"hello".to_vec(),
            })
            .unwrap();
        for i in [0, NONCE_LEN, NONCE_LEN + 1, f.len() - 1] {
            let mut t = f.clone();
            t[i] ^= 1;
            assert_eq!(o.open(&t).unwrap_err(), FrameError::Undecryptable, "{i}");
        }
        assert_eq!(
            o.open(&f[..f.len() - 1]).unwrap_err(),
            FrameError::Undecryptable
        );
        assert_eq!(o.open(&f[..10]).unwrap_err(), FrameError::Undecryptable);
        let mut long = f.clone();
        long.push(0);
        assert_eq!(o.open(&long).unwrap_err(), FrameError::Undecryptable);
        // Another connection: other sid and key.
        let (_, o1) = pair(1);
        assert_eq!(o1.open(&f).unwrap_err(), FrameError::Undecryptable);
        // The same key under another sid, and another key under the same sid.
        let s0 = secret();
        let k = stream_key(&s0, &tid(), 0, &dev(1));
        let wrong_sid = Opener::new(&k, &sid(&s0, &tid(), 1));
        assert_eq!(wrong_sid.open(&f).unwrap_err(), FrameError::Undecryptable);
        let other_dir = Opener::new(&stream_key(&s0, &tid(), 0, &dev(2)), &sid(&s0, &tid(), 0));
        assert_eq!(other_dir.open(&f).unwrap_err(), FrameError::Undecryptable);
        assert_eq!(o.open(&f).unwrap().payload, b"hello");
    }

    #[test]
    fn an_authenticated_bad_inner_frame_is_a_protocol_error_not_a_transport_one() {
        let (s, o) = pair(0);
        let f = s.seal(&Inner::control(Kind::Data, 0, 0)).unwrap();
        assert_eq!(o.open(&f).unwrap_err(), FrameError::DataLength(0));
        assert!(
            s.seal(&Inner {
                kind: Kind::Data,
                offset: 0,
                ack: 0,
                payload: vec![0; MAX_PAYLOAD + 1],
            })
            .is_err()
        );
    }
}
