//! Mode 3 wire types ([mode3.md](../../../docs/protocol/mode3.md) § 2): the
//! `mode3` block of A's task sidecar and the `tunnel.request`,
//! `tunnel.offer` and `tunnel.close` payload bodies.
//!
//! A's `mode3` block travels untyped in [`crate::a2a::TaskSidecar::mode3`]:
//! admission reads it with [`Mode3Request::from_sidecar`] and turns any
//! error into `mode3_mismatch`, so a badly shaped block rejects the task
//! instead of making the whole request malformed.
//!
//! Like [`crate::grant`], deserialising checks the shape: closed field sets
//! (`deny_unknown_fields`, since these fields drive what A's sandbox runs
//! and what B's SSH client trusts), the closed enums, and every scalar's
//! format (keys, the stream secret, the image reference, egress entries,
//! IDs). The `validate` methods check the remaining structural rules
//! (ranges, duplicates, which fields go with which `reason`). Comparing the
//! block with the Agent Card (admission rule 4a, `mode3_mismatch`) and
//! binding a message to its task and sender are the connector's and A's
//! app's job, not this module's.

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use serde_json::Value;

use crate::crypto::{self, CryptoError};
use crate::jcs::MAX_SAFE_INTEGER;
use crate::types::{Timestamp, Uuid7, b64u_decode, b64u_encode};

/// Payload type B sends to ask A for a sandbox.
pub const TUNNEL_REQUEST: &str = "tunnel.request";
/// Payload type A answers a [`TUNNEL_REQUEST`] with.
pub const TUNNEL_OFFER: &str = "tunnel.offer";
/// Payload type either side sends when the tunnel ends.
pub const TUNNEL_CLOSE: &str = "tunnel.close";

/// Largest `keep_s` (24 hours).
pub const MAX_KEEP_S: u64 = 86_400;

/// Default start window, seconds (§ 5): how long B waits for an offer.
pub const DEFAULT_START_WINDOW_S: u64 = 3600;

/// How much shorter than the start window a `tunnel.request`'s TTL is.
pub const REQUEST_TTL_MARGIN_S: u64 = 300;

/// TTL of a `tunnel.offer`, seconds: A destroys a sandbox no stream
/// attached to within this time.
pub const OFFER_TTL_S: u64 = 600;

/// TTL of a `tunnel.close`, seconds (7 days).
pub const CLOSE_TTL_S: u64 = 7 * 24 * 3600;

/// Smallest `memory_mib` and `disk_mib` (as in the Agent Card).
pub const MIN_SIZE_MIB: u64 = 128;

/// Most egress entries in a `mode3` block (and a card's `sandbox.egress`).
pub const MAX_EGRESS: usize = 64;

/// Longest `tunnel.close` `detail` code, in characters. A code matches
/// `^[a-z][a-z0-9_]{0,63}$` (mode3.md § 2.2); see [`detail`].
pub const MAX_DETAIL_CHARS: usize = 64;

/// Longest image reference, bytes.
pub const MAX_IMAGE_LEN: usize = 255;

/// Largest `mode3` block a sidecar carries, as compact JSON bytes. A larger
/// one makes the request malformed rather than being kept untyped.
pub const MAX_SIDECAR_BYTES: usize = 16_384;

/// Reserved and special-use name suffixes that never name a public
/// service but can resolve on A's own network: `localhost`, `localdomain`,
/// `local` (mDNS), `internal` (e.g. `host.microsandbox.internal`, A's host
/// gateway inside a guest, and cloud metadata), `lan`, `home`, `corp`,
/// `mail`, `intranet`, `private`, `arpa` (`home.arpa` and reverse-lookup
/// names), `test`, `example`, `invalid`, `alt`, `onion`, and `svc`
/// (Kubernetes). A static name check is defence in depth: A's runtime
/// blocks local, link-local and metadata addresses after resolution
/// (`mode3.md` § 4.3), which also covers public names that resolve to
/// private addresses.
pub const LOCAL_SUFFIXES: &str = "localhost|localdomain|local|internal|lan|home|corp|mail|intranet|private|arpa|test|example|invalid|alt|onion|svc";

/// Image references whose registry is on a local network, refused because
/// A's app pulls the image over A's own network (`mode3.md` § 4.2): a
/// registry host that is `localhost`, an IP literal (its last label starts
/// with a digit), a single label with a port, or a name under one of the
/// reserved suffixes (`LOCAL_SUFFIXES`). A first path component without
/// `.` or `:` is a Docker Hub namespace, not a registry. The card schema's
/// `$defs/image` uses this string in a `not` (a test checks they are equal,
/// and another that it is built from `LOCAL_SUFFIXES`).
pub const LOCAL_REGISTRY_PATTERN: &str = r"^(?:localhost(?::[0-9]+)?|[^/@]*\.(?:localhost|localdomain|local|internal|lan|home|corp|mail|intranet|private|arpa|test|example|invalid|alt|onion|svc)(?::[0-9]+)?|[^/@.]*:[0-9]+|[^/@]*\.[0-9][^/@.:]*(?::[0-9]+)?)/";

/// The image reference pattern, shared with `$defs/image` in
/// `agent-card-extension.schema.json` (a test checks they are equal): the
/// OCI reference grammar with a lowercase registry host, an optional port
/// and tag, and a mandatory `sha256` digest.
pub const IMAGE_PATTERN: &str = r"^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*(?::[0-9]{1,5})?/)?[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?@sha256:[0-9a-f]{64}$";

/// Egress hosts on a local network, refused (`mode3.md` § 4.3): names under
/// one of the reserved suffixes (`LOCAL_SUFFIXES`), the same list as
/// [`LOCAL_REGISTRY_PATTERN`] uses for image registries. The card schema's
/// `$defs/egress_entry` uses this string in a `not`.
pub const LOCAL_EGRESS_PATTERN: &str = r"(?:^|\.)(?:localhost|localdomain|local|internal|lan|home|corp|mail|intranet|private|arpa|test|example|invalid|alt|onion|svc):443$";

/// The egress entry pattern, shared with `$defs/egress_entry` in
/// `agent-card-extension.schema.json`: two or more DNS labels, the last
/// starting with a letter (so no IPv4 literal), then `:443`. Local-network
/// names are refused separately ([`LOCAL_EGRESS_PATTERN`]).
pub const EGRESS_PATTERN: &str =
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?:443$";

/// The TTL of a `tunnel.request` for a start window of `start_window_s`:
/// the window minus 5 minutes, but at least the envelope minimum, and
/// never more than the window itself (nor the envelope maximum). A window
/// below [`crate::envelope::TTL_MIN`] gives a TTL the envelope refuses, so
/// B's start window must be at least that.
#[must_use]
pub fn tunnel_request_ttl(start_window_s: u64) -> u64 {
    start_window_s
        .saturating_sub(REQUEST_TTL_MARGIN_S)
        .max(crate::envelope::TTL_MIN)
        .min(start_window_s)
        .min(crate::envelope::TTL_MAX)
}

/// Why a Mode 3 value was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Mode3Error {
    /// Not base64url of a well-formed 32-byte Ed25519 public key.
    #[error("invalid Ed25519 public key {0:?}")]
    Key(String),
    /// Not base64url of 32 bytes (the value is not echoed).
    #[error("invalid stream secret")]
    StreamSecret,
    /// Not an image reference pinned by an `@sha256:` digest.
    #[error("invalid image reference {0:?}: must be <name>@sha256:<64 hex>")]
    Image(String),
    /// Not a `host:443` egress entry.
    #[error("invalid egress entry {0:?}: must be <host>:443")]
    Egress(String),
    /// An egress entry is listed twice.
    #[error("duplicate egress entry {0:?}")]
    DuplicateEgress(String),
    /// A resource is below its minimum or above 2^53 − 1.
    #[error("resource {0} out of range")]
    Resource(&'static str),
    /// More than [`MAX_EGRESS`] egress entries.
    #[error("more than {MAX_EGRESS} egress entries")]
    TooManyEgress,
    /// The `mode3` block is not shaped as the spec says: not an object, a
    /// missing or unknown field, or a value of the wrong type or format.
    #[error("malformed mode3 block: {0}")]
    Shape(String),
    /// `keep_s` is over [`MAX_KEEP_S`].
    #[error("keep_s {0} is over {MAX_KEEP_S}")]
    KeepS(u64),
    /// `task_id` is empty.
    #[error("empty task_id")]
    TaskId,
    /// `prev_tunnel_id` equals `tunnel_id`.
    #[error("prev_tunnel_id equals tunnel_id")]
    PrevTunnelId,
    /// `detail` is not a code: it must match `^[a-z][a-z0-9_]{0,63}$`.
    #[error("detail is not a code (^[a-z][a-z0-9_]{{0,63}}$)")]
    DetailNotCode,
    /// A `tunnel.close` has, or lacks, a field its `reason` decides.
    #[error("tunnel.close with reason {reason}: {problem}")]
    Close {
        /// The close reason.
        reason: CloseReason,
        /// What is wrong.
        problem: &'static str,
    },
}

// ---------- scalars ----------

/// A raw 32-byte Ed25519 public key (B's per-attempt SSH client key, or the
/// sandbox sshd's host key), base64url without padding on the wire. Each
/// side encodes it into OpenSSH format itself. Parsing rejects anything
/// that is not 32 bytes, not a curve point, or a small-order (weak) point.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ed25519PublicKey([u8; 32]);

impl Ed25519PublicKey {
    /// A key from raw bytes.
    ///
    /// # Errors
    ///
    /// [`Mode3Error::Key`] when the bytes are not a valid, non-weak point.
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, Mode3Error> {
        match VerifyingKey::from_bytes(&bytes) {
            Ok(k) if !k.is_weak() => Ok(Self(bytes)),
            _ => Err(Mode3Error::Key(b64u_encode(bytes))),
        }
    }

    /// The raw 32 bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The key as base64url.
    #[must_use]
    pub fn to_b64u(&self) -> String {
        b64u_encode(self.0)
    }
}

impl FromStr for Ed25519PublicKey {
    type Err = Mode3Error;
    fn from_str(s: &str) -> Result<Self, Mode3Error> {
        let bytes = b64u_decode(s).map_err(|_| Mode3Error::Key(bounded(s)))?;
        let bytes: [u8; 32] = bytes.try_into().map_err(|_| Mode3Error::Key(bounded(s)))?;
        Self::from_bytes(bytes)
    }
}

impl fmt::Debug for Ed25519PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Ed25519PublicKey({})", self.to_b64u())
    }
}

impl fmt::Display for Ed25519PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_b64u())
    }
}

impl Serialize for Ed25519PublicKey {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_b64u())
    }
}

impl<'de> Deserialize<'de> for Ed25519PublicKey {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// The tunnel's `stream_secret`: 32 random bytes from A, from which both
/// ends derive the stream IDs and keys. Zeroised on drop; `Debug` never
/// prints it, and equality is constant-time. Keep it in the OS key store,
/// never in logs, checkpoints or a runtime's config.
#[derive(Clone)]
pub struct StreamSecret(Zeroizing<[u8; 32]>);

impl StreamSecret {
    /// A fresh secret from the OS CSPRNG.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Rng`].
    pub fn generate() -> Result<Self, CryptoError> {
        Ok(Self(crypto::random_bytes::<32>()?))
    }

    /// A secret from known bytes (test vectors, or the OS key store).
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// The raw bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// base64url, as on the wire.
    #[must_use]
    pub fn to_b64u(&self) -> Zeroizing<String> {
        Zeroizing::new(b64u_encode(self.0.as_slice()))
    }
}

impl PartialEq for StreamSecret {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.as_slice().ct_eq(other.0.as_slice()))
    }
}

impl Eq for StreamSecret {}

impl fmt::Debug for StreamSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StreamSecret(<redacted>)")
    }
}

impl Serialize for StreamSecret {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_b64u())
    }
}

impl<'de> Deserialize<'de> for StreamSecret {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = Zeroizing::new(String::deserialize(d)?);
        let bytes = Zeroizing::new(
            b64u_decode(&s).map_err(|_| serde::de::Error::custom(Mode3Error::StreamSecret))?,
        );
        let arr: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| serde::de::Error::custom(Mode3Error::StreamSecret))?;
        Ok(Self::from_bytes(arr))
    }
}

macro_rules! validated_string {
    ($name:ident, $check:path) => {
        impl $name {
            /// The value as a string.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl FromStr for $name {
            type Err = Mode3Error;
            fn from_str(s: &str) -> Result<Self, Mode3Error> {
                $check(s)?;
                Ok(Self(s.to_owned()))
            }
        }

        impl TryFrom<String> for $name {
            type Error = Mode3Error;
            fn try_from(s: String) -> Result<Self, Mode3Error> {
                $check(&s)?;
                Ok(Self(s))
            }
        }

        impl From<$name> for String {
            fn from(v: $name) -> String {
                v.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

/// A container image pinned by digest, in the OCI reference grammar:
/// an optional lowercase registry host with an optional port, lowercase
/// path components (with `.`, `_`, `__` or `-` inside), an optional tag,
/// and a mandatory `@sha256:<64 lowercase hex>`. At most
/// [`MAX_IMAGE_LEN`] bytes. It never starts with `-`, so it can't be read
/// as an option, and its registry is never on a local network
/// ([`LOCAL_REGISTRY_PATTERN`]). See [`IMAGE_PATTERN`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ImageRef(String);

impl ImageRef {
    /// The repository part (registry, path and tag), before `@`.
    #[must_use]
    pub fn name(&self) -> &str {
        self.0.split_once('@').map_or("", |(n, _)| n)
    }

    /// The 64 hex digits of the `sha256` digest.
    #[must_use]
    pub fn digest_hex(&self) -> &str {
        self.0.split_once("@sha256:").map_or("", |(_, d)| d)
    }
}

fn check_image(s: &str) -> Result<(), Mode3Error> {
    static RE: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new(IMAGE_PATTERN).expect("valid"));
    static LOCAL: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new(LOCAL_REGISTRY_PATTERN).expect("valid"));
    if s.len() <= MAX_IMAGE_LEN && RE.is_match(s) && !LOCAL.is_match(s) {
        Ok(())
    } else {
        Err(Mode3Error::Image(bounded(s)))
    }
}
validated_string!(ImageRef, check_image);

/// One egress allowlist entry: `<host>:443`, where `<host>` is a lowercase
/// DNS name of two or more labels (1 to 63 letters, digits and inner
/// hyphens each, at most 253 characters), the last starting with a letter.
/// No other port, no wildcard, no trailing dot, no IP literal (v4 or v6),
/// and no host on a local network ([`LOCAL_EGRESS_PATTERN`]: `.localhost`,
/// `.local`, `.internal`, `.lan`, `.home.arpa`). See [`EGRESS_PATTERN`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct EgressEntry(String);

impl EgressEntry {
    /// The host part.
    #[must_use]
    pub fn host(&self) -> &str {
        self.0.strip_suffix(":443").unwrap_or(&self.0)
    }
}

fn check_egress(s: &str) -> Result<(), Mode3Error> {
    static RE: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new(EGRESS_PATTERN).expect("valid"));
    static LOCAL: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new(LOCAL_EGRESS_PATTERN).expect("valid"));
    let ok = s.len() <= 257 && RE.is_match(s) && !LOCAL.is_match(s);
    if ok {
        Ok(())
    } else {
        Err(Mode3Error::Egress(bounded(s)))
    }
}
validated_string!(EgressEntry, check_egress);

/// The sandbox platform. Closed: the sandbox runs natively, so only these
/// two exist.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Platform {
    /// Apple Silicon, Windows ARM.
    #[serde(rename = "linux/arm64")]
    LinuxArm64,
    /// Windows `x86_64`, E2B.
    #[serde(rename = "linux/amd64")]
    LinuxAmd64,
}

impl Platform {
    /// The platform as on the wire.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LinuxArm64 => "linux/arm64",
            Self::LinuxAmd64 => "linux/amd64",
        }
    }
}

// ---------- the sidecar block ----------

/// The sandbox size A approved (no larger than the card's).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resources {
    /// Virtual CPUs.
    #[serde(deserialize_with = "safe_u64")]
    pub vcpus: u64,
    /// Memory, MiB.
    #[serde(deserialize_with = "safe_u64")]
    pub memory_mib: u64,
    /// Disk, MiB.
    #[serde(deserialize_with = "safe_u64")]
    pub disk_mib: u64,
}

impl Resources {
    /// `vcpus` is at least 1, `memory_mib` and `disk_mib` at least
    /// [`MIN_SIZE_MIB`], and none is above 2^53 − 1.
    ///
    /// # Errors
    ///
    /// [`Mode3Error::Resource`] naming the first resource out of range.
    pub fn validate(&self) -> Result<(), Mode3Error> {
        for (name, v, min) in [
            ("vcpus", self.vcpus, 1),
            ("memory_mib", self.memory_mib, MIN_SIZE_MIB),
            ("disk_mib", self.disk_mib, MIN_SIZE_MIB),
        ] {
            if !(min..=MAX_SAFE_INTEGER).contains(&v) {
                return Err(Mode3Error::Resource(name));
            }
        }
        Ok(())
    }
}

/// The `mode3` block of A's task sidecar (mode3.md § 2.1): what A approved
/// for this task. B checks it against the card at admission (rule 4a).
///
/// The field set is closed: B can't honour a field it doesn't understand,
/// so an unknown field is a mismatch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mode3Request {
    /// The card's image, pinned by digest.
    pub image: ImageRef,
    /// A's platform.
    pub platform: Platform,
    /// The sandbox size.
    pub resources: Resources,
    /// Allowed egress: a subset of the card's list.
    pub egress: Vec<EgressEntry>,
    /// How long A keeps a stopped sandbox for a resubmission, seconds
    /// (0 to [`MAX_KEEP_S`]).
    #[serde(deserialize_with = "safe_u64")]
    pub keep_s: u64,
}

impl Mode3Request {
    /// Reads A's untyped `mode3` sidecar block ([`crate::a2a::TaskSidecar::mode3`])
    /// and checks it: the shape (a closed object, every field's type and
    /// format) and [`Mode3Request::validate`]. Admission maps any error to
    /// `mode3_mismatch`.
    ///
    /// # Errors
    ///
    /// [`Mode3Error::Shape`] for a badly shaped block, or the first
    /// [`Mode3Request::validate`] rule broken.
    pub fn from_sidecar(value: &Value) -> Result<Self, Mode3Error> {
        if !value.is_object() {
            return Err(Mode3Error::Shape("not an object".into()));
        }
        let m = Self::deserialize(value).map_err(|e| Mode3Error::Shape(bounded(&e.to_string())))?;
        m.validate()?;
        Ok(m)
    }

    /// The structural rules deserialising does not check: resources within
    /// range, `keep_s` within range, at most [`MAX_EGRESS`] egress entries
    /// and none twice.
    ///
    /// # Errors
    ///
    /// The first rule broken.
    pub fn validate(&self) -> Result<(), Mode3Error> {
        self.resources.validate()?;
        if self.keep_s > MAX_KEEP_S {
            return Err(Mode3Error::KeepS(self.keep_s));
        }
        if self.egress.len() > MAX_EGRESS {
            return Err(Mode3Error::TooManyEgress);
        }
        let mut seen = BTreeSet::new();
        for e in &self.egress {
            if !seen.insert(e) {
                return Err(Mode3Error::DuplicateEgress(e.to_string()));
            }
        }
        Ok(())
    }
}

// ---------- the card's sandbox block ----------

/// The `resources` a card's Mode 3 entry asks for: each field optional
/// (absent means A's own setting decides).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CardResources {
    /// Virtual CPUs.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub vcpus: Option<u64>,
    /// Memory, MiB.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub memory_mib: Option<u64>,
    /// Disk, MiB.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub disk_mib: Option<u64>,
}

/// The tool tunnel a card offers. Closed: `mcp` waits for #23.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolTunnel {
    /// B's runtime reaches the sandbox over SSH (mode3.md § 7.3).
    #[default]
    Ssh,
}

/// The `sandbox` of an Agent Card's Mode 3 entry (agent-card.md § Mode 3):
/// what B's template runs in. `image`, `size_mib` and `platforms` are
/// required; a card without a platform gives A nothing to run on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CardSandbox {
    /// The image, pinned by its index digest.
    pub image: ImageRef,
    /// The image's uncompressed size, MiB: A's pull stops beyond it.
    #[serde(deserialize_with = "safe_u64")]
    pub size_mib: u64,
    /// The platforms the image runs on natively; at least one.
    pub platforms: Vec<Platform>,
    /// What B asks for; A grants no more than its own settings.
    #[serde(default)]
    pub resources: CardResources,
    /// The most A may allow the sandbox to reach.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub egress: Vec<EgressEntry>,
    /// How B's runtime reaches the sandbox.
    #[serde(default)]
    pub tool_tunnel: ToolTunnel,
}

impl CardSandbox {
    /// The sandbox of the Mode 3 entry in a card's `modes` array: `None`
    /// when the card lists no Mode 3, an error when it lists Mode 3 more
    /// than once (the schema refuses it too), otherwise the entry's
    /// `sandbox`, checked by [`CardSandbox::from_card`].
    ///
    /// # Errors
    ///
    /// [`Mode3Error::Shape`] when `modes` is not an array, the card lists
    /// Mode 3 more than once, or the entry has no sandbox, and any error of
    /// [`CardSandbox::from_card`].
    pub fn from_modes(modes: &Value) -> Result<Option<Self>, Mode3Error> {
        let Some(entries) = modes.as_array() else {
            return Err(Mode3Error::Shape("modes is not an array".into()));
        };
        let mut found = entries
            .iter()
            .filter(|m| m.get("mode").and_then(Value::as_u64) == Some(3));
        let Some(entry) = found.next() else {
            return Ok(None);
        };
        if found.next().is_some() {
            return Err(Mode3Error::Shape("more than one mode 3 entry".into()));
        }
        let Some(sandbox) = entry.get("sandbox") else {
            return Err(Mode3Error::Shape("sandbox is missing".into()));
        };
        Self::from_card(sandbox).map(Some)
    }

    /// Reads and checks the `sandbox` of a card's Mode 3 entry: the shape,
    /// `size_mib` at least 1, `platforms` not empty and without repeats,
    /// resources in range, at most [`MAX_EGRESS`] egress entries and none
    /// twice.
    ///
    /// # Errors
    ///
    /// [`Mode3Error::Shape`] for a badly shaped value, or the first rule
    /// broken.
    pub fn from_card(value: &Value) -> Result<Self, Mode3Error> {
        if !value.is_object() {
            return Err(Mode3Error::Shape("sandbox is not an object".into()));
        }
        let s = Self::deserialize(value).map_err(|e| Mode3Error::Shape(bounded(&e.to_string())))?;
        s.validate()?;
        Ok(s)
    }

    /// The rules deserialising does not check (see [`CardSandbox::from_card`]).
    /// B runs this on its own card before it publishes it.
    ///
    /// # Errors
    ///
    /// The first rule broken.
    pub fn validate(&self) -> Result<(), Mode3Error> {
        if self.size_mib == 0 {
            return Err(Mode3Error::Resource("size_mib"));
        }
        if self.platforms.is_empty() {
            return Err(Mode3Error::Shape("platforms is empty".into()));
        }
        for (i, p) in self.platforms.iter().enumerate() {
            if self.platforms[..i].contains(p) {
                return Err(Mode3Error::Shape(format!("platform {} twice", p.as_str())));
            }
        }
        for (name, v, min) in [
            ("vcpus", self.resources.vcpus, 1),
            ("memory_mib", self.resources.memory_mib, MIN_SIZE_MIB),
            ("disk_mib", self.resources.disk_mib, MIN_SIZE_MIB),
        ] {
            if v.is_some_and(|v| !(min..=MAX_SAFE_INTEGER).contains(&v)) {
                return Err(Mode3Error::Resource(name));
            }
        }
        if self.egress.len() > MAX_EGRESS {
            return Err(Mode3Error::TooManyEgress);
        }
        let mut seen = BTreeSet::new();
        for e in &self.egress {
            if !seen.insert(e) {
                return Err(Mode3Error::DuplicateEgress(e.to_string()));
            }
        }
        Ok(())
    }
}

// ---------- tunnel.* bodies ----------

/// `tunnel.request` body (B → A): B is ready to run the task and asks for
/// its sandbox. TTL: [`tunnel_request_ttl`] of B's start window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunnelRequest {
    /// B's task ID.
    pub task_id: String,
    /// The public half of B's per-attempt SSH client key.
    pub client_key: Ed25519PublicKey,
}

impl TunnelRequest {
    /// `task_id` is not empty.
    ///
    /// # Errors
    ///
    /// [`Mode3Error::TaskId`].
    pub fn validate(&self) -> Result<(), Mode3Error> {
        check_task_id(&self.task_id)
    }
}

/// `tunnel.offer` body (A → B): the sandbox is up. TTL: [`OFFER_TTL_S`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunnelOffer {
    /// B's task ID, from the request.
    pub task_id: String,
    /// This attempt's tunnel, minted by A; never reused.
    pub tunnel_id: Uuid7,
    /// The previous attempt's tunnel, only when this attempt reuses a kept
    /// sandbox. Absent, never `null`.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub prev_tunnel_id: Option<Uuid7>,
    /// The secret both ends derive the stream from. `Debug` redacts it.
    pub stream_secret: StreamSecret,
    /// The sandbox sshd's host key, which B pins.
    pub host_key: Ed25519PublicKey,
    /// The sandbox's hard end.
    pub expires_at: Timestamp,
}

impl TunnelOffer {
    /// `task_id` is not empty and `prev_tunnel_id` differs from
    /// `tunnel_id`.
    ///
    /// # Errors
    ///
    /// The first rule broken.
    pub fn validate(&self) -> Result<(), Mode3Error> {
        check_task_id(&self.task_id)?;
        if self.prev_tunnel_id.as_ref() == Some(&self.tunnel_id) {
            return Err(Mode3Error::PrevTunnelId);
        }
        Ok(())
    }
}

impl fmt::Debug for TunnelOffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelOffer")
            .field("task_id", &self.task_id)
            .field("tunnel_id", &self.tunnel_id)
            .field("prev_tunnel_id", &self.prev_tunnel_id)
            .field("stream_secret", &self.stream_secret)
            .field("host_key", &self.host_key)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Why a tunnel closed. Closed enum: an unknown reason is rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloseReason {
    /// The task ended (either side), or A refuses a request for a task it
    /// has seen end.
    TaskEnded,
    /// B: no offer within the start window.
    StartTimeout,
    /// B: the stream was detached for 60 s during a turn.
    Unreachable,
    /// A: the sandbox crashed or was destroyed.
    SandboxLost,
    /// Either side; `detail` says what.
    Error,
}

impl CloseReason {
    /// The reason as on the wire.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TaskEnded => "task_ended",
            Self::StartTimeout => "start_timeout",
            Self::Unreachable => "unreachable",
            Self::SandboxLost => "sandbox_lost",
            Self::Error => "error",
        }
    }

    /// Whether a close for this reason always names a tunnel: these happen
    /// only after an offer.
    #[must_use]
    pub fn needs_tunnel_id(self) -> bool {
        matches!(self, Self::Unreachable | Self::SandboxLost)
    }
}

impl fmt::Display for CloseReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Whether `s` is a well-formed `tunnel.close` `detail` code:
/// `^[a-z][a-z0-9_]{0,63}$`. A receiver that sees anything else refuses the
/// message; one that sees an unknown but well-formed code logs it escaped
/// and treats it as `error`, never showing it as text.
#[must_use]
pub fn is_detail_code(s: &str) -> bool {
    let mut bytes = s.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_lowercase())
        && s.len() <= MAX_DETAIL_CHARS
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// The `detail` codes each side sends (mode3.md § 2.2). Core enforces only
/// the pattern ([`is_detail_code`]); these lists are what the senders use.
/// A sends [`detail::A`], B sends [`detail::B`]; neither puts backend,
/// registry, resolver or guest text in `detail`.
pub mod detail {
    /// The image could not be pulled.
    pub const PULL_FAILED: &str = "pull_failed";
    /// The image is larger than the card said.
    pub const IMAGE_TOO_LARGE: &str = "image_too_large";
    /// No room for the sandbox disk.
    pub const DISK_FULL: &str = "disk_full";
    /// The sandbox backend failed.
    pub const BACKEND_ERROR: &str = "backend_error";
    /// An input file was refused.
    pub const INPUT_REFUSED: &str = "input_refused";
    /// B did not attach within the offer's life.
    pub const NO_ATTACH: &str = "no_attach";
    /// The stream was replaced too often.
    pub const CHURN_LIMIT: &str = "churn_limit";
    /// A could not save its own record.
    pub const PERSIST_FAILED: &str = "persist_failed";
    /// The attempt's deadline passed.
    pub const DEADLINE: &str = "deadline";
    /// Copying `out/` failed.
    pub const COPY_FAILED: &str = "copy_failed";
    /// Every sandbox slot of A stayed taken for the whole slot wait.
    pub const NO_SANDBOX_SLOT: &str = "no_sandbox_slot";
    /// Codes A sends.
    pub const A: [&str; 11] = [
        PULL_FAILED,
        IMAGE_TOO_LARGE,
        DISK_FULL,
        BACKEND_ERROR,
        INPUT_REFUSED,
        NO_ATTACH,
        CHURN_LIMIT,
        PERSIST_FAILED,
        DEADLINE,
        COPY_FAILED,
        NO_SANDBOX_SLOT,
    ];
    /// Codes B sends.
    pub const B: [&str; 6] = [
        "gateway_failed",
        "home_check_failed",
        "ssh_failed",
        "master_lost",
        "limit_exceeded",
        "internal",
    ];

    /// A `detail` code A may send: the type A's code builds a close from,
    /// so no backend, registry or guest word can reach the wire (F14).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum ADetail {
        PullFailed,
        ImageTooLarge,
        DiskFull,
        BackendError,
        InputRefused,
        NoAttach,
        ChurnLimit,
        PersistFailed,
        Deadline,
        CopyFailed,
        NoSandboxSlot,
    }

    impl ADetail {
        /// Every code, in the order of [`A`].
        pub const ALL: [Self; 11] = [
            Self::PullFailed,
            Self::ImageTooLarge,
            Self::DiskFull,
            Self::BackendError,
            Self::InputRefused,
            Self::NoAttach,
            Self::ChurnLimit,
            Self::PersistFailed,
            Self::Deadline,
            Self::CopyFailed,
            Self::NoSandboxSlot,
        ];

        /// The code as on the wire.
        #[must_use]
        pub const fn as_str(self) -> &'static str {
            match self {
                Self::PullFailed => PULL_FAILED,
                Self::ImageTooLarge => IMAGE_TOO_LARGE,
                Self::DiskFull => DISK_FULL,
                Self::BackendError => BACKEND_ERROR,
                Self::InputRefused => INPUT_REFUSED,
                Self::NoAttach => NO_ATTACH,
                Self::ChurnLimit => CHURN_LIMIT,
                Self::PersistFailed => PERSIST_FAILED,
                Self::Deadline => DEADLINE,
                Self::CopyFailed => COPY_FAILED,
                Self::NoSandboxSlot => NO_SANDBOX_SLOT,
            }
        }

        /// The code A sends for `s`, if it is one of A's.
        #[must_use]
        pub fn parse(s: &str) -> Option<Self> {
            Self::ALL.into_iter().find(|d| d.as_str() == s)
        }
    }
}

/// Why A closes a tunnel: the reasons and codes A sends (mode3.md § 2.2),
/// as a type, so a `tunnel.close` A builds can only carry one of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ACloseReason {
    /// The task ended, A withdrew, or A refuses a request for a task that
    /// has ended.
    TaskEnded,
    /// The sandbox crashed or was destroyed behind A's back.
    SandboxLost,
    /// Anything else, as one of A's codes.
    Error(detail::ADetail),
}

impl TunnelClose {
    /// A's `tunnel.close` for `task_id` (and `tunnel_id`, once an offer
    /// exists; required for `SandboxLost`). Valid by construction, or
    /// the error says which rule failed.
    ///
    /// # Errors
    ///
    /// As [`TunnelClose::validate`].
    pub fn from_a(
        task_id: &str,
        tunnel_id: Option<&Uuid7>,
        why: ACloseReason,
    ) -> Result<Self, Mode3Error> {
        let (reason, detail) = match why {
            ACloseReason::TaskEnded => (CloseReason::TaskEnded, None),
            ACloseReason::SandboxLost => (CloseReason::SandboxLost, None),
            ACloseReason::Error(d) => (CloseReason::Error, Some(d.as_str().to_owned())),
        };
        let close = Self {
            task_id: task_id.to_owned(),
            tunnel_id: tunnel_id.cloned(),
            reason,
            detail,
        };
        close.validate()?;
        Ok(close)
    }
}

/// `tunnel.close` body (either side). TTL: [`CLOSE_TTL_S`].
///
/// `tunnel_id` is absent when no offer was made or received (B's
/// `start_timeout`; A refusing a request with `task_ended`), and required
/// for `unreachable` and `sandbox_lost`. `detail` goes with `error` only,
/// and is required there.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunnelClose {
    /// B's task ID.
    pub task_id: String,
    /// The tunnel, once an offer exists. Absent, never `null`.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub tunnel_id: Option<Uuid7>,
    /// Why.
    pub reason: CloseReason,
    /// For `error`, a short code matching `^[a-z][a-z0-9_]{0,63}$`, never
    /// text from a backend or the guest (see [`detail`] for the codes each
    /// side sends). Absent, never `null`.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub detail: Option<String>,
}

impl TunnelClose {
    /// `task_id` is not empty; `tunnel_id` is present for `unreachable`
    /// and `sandbox_lost`; `detail` is present for `error` and is a code
    /// (see [`is_detail_code`]), and absent otherwise.
    ///
    /// # Errors
    ///
    /// The first rule broken.
    pub fn validate(&self) -> Result<(), Mode3Error> {
        check_task_id(&self.task_id)?;
        let reason = self.reason;
        let fail = |problem| Err(Mode3Error::Close { reason, problem });
        if self.detail.as_deref().is_some_and(|d| !is_detail_code(d))
            && reason == CloseReason::Error
        {
            return Err(Mode3Error::DetailNotCode);
        }
        if reason.needs_tunnel_id() && self.tunnel_id.is_none() {
            return fail("tunnel_id is required");
        }
        match (reason, self.detail.as_deref()) {
            (CloseReason::Error, None | Some("")) => fail("detail is required"),
            (CloseReason::Error, Some(_)) | (_, None) => Ok(()),
            (_, Some(_)) => fail("detail goes with reason error only"),
        }
    }
}

/// The longest text of a peer's value kept in an error, in bytes.
const MAX_ERROR_TEXT: usize = 256;

/// A peer's text made safe to put in an error: control and format
/// characters escaped, cut near [`MAX_ERROR_TEXT`] bytes (a `~` marks the cut). Callers still show
/// a fixed reason, never this text, to the peer's user.
fn bounded(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars().flat_map(char::escape_debug) {
        if out.len() + c.len_utf8() > MAX_ERROR_TEXT {
            out.push('~');
            break;
        }
        out.push(c);
    }
    out
}

/// An optional field that, when present, must hold a value: `null` is
/// refused, as the schemas refuse it.
fn present<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(d).map(Some)
}

/// An integer within the protocol's safe range (at most 2^53 − 1).
fn safe_u64<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
    let n = u64::deserialize(d)?;
    if n > MAX_SAFE_INTEGER {
        return Err(serde::de::Error::custom("integer above 2^53 - 1"));
    }
    Ok(n)
}

fn check_task_id(task_id: &str) -> Result<(), Mode3Error> {
    if task_id.is_empty() {
        Err(Mode3Error::TaskId)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests;
