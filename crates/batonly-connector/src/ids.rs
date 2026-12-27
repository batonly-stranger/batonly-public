//! Connector-minted IDs: A-facing task IDs, runtime context IDs, message
//! IDs and outbox entry IDs, all `UUIDv7`.

/// A new `UUIDv7`, lowercase and hyphenated.
#[must_use]
pub fn new_id() -> String {
    uuid::Uuid::now_v7().to_string()
}

/// A `UUIDv7`-shaped ID derived from `parts`, the same every time: the
/// first 16 bytes of SHA-256 over the domain and the length-prefixed parts,
/// with the version and variant bits set. For a payload that must be queued
/// once however often its step is repeated (`grant.issue`, #980). Its time
/// field is not a time; nothing reads it.
#[must_use]
pub fn derived_id(domain: &str, parts: &[&str]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"batonly-derived-id\0");
    h.update(domain.as_bytes());
    for p in parts {
        h.update((p.len() as u64).to_be_bytes());
        h.update(p.as_bytes());
    }
    let digest = h.finalize();
    let mut b = [0u8; 16];
    b.copy_from_slice(&digest[..16]);
    b[6] = (b[6] & 0x0f) | 0x70;
    b[8] = (b[8] & 0x3f) | 0x80;
    uuid::Uuid::from_bytes(b).to_string()
}

#[cfg(test)]
mod tests {
    use batonly_core::types::Uuid7;

    #[test]
    fn ids_are_uuid7() {
        let a = super::new_id();
        assert!(a.parse::<Uuid7>().is_ok(), "{a}");
        assert_ne!(a, super::new_id());
    }

    #[test]
    fn a_derived_id_is_uuid7_stable_and_tells_its_parts_apart() {
        let a = super::derived_id("d", &["ab", "c"]);
        assert!(a.parse::<Uuid7>().is_ok(), "{a}");
        assert_eq!(a, super::derived_id("d", &["ab", "c"]));
        assert_ne!(a, super::derived_id("d", &["a", "bc"]));
        assert_ne!(a, super::derived_id("e", &["ab", "c"]));
    }
}
