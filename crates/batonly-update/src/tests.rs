//! Tests with throwaway minisign keys and a mocked HTTP layer: no network.

use std::cell::RefCell;
use std::collections::HashMap;
use std::io::Write as _;
use std::time::Instant;

use base64::Engine as _;
use ed25519_dalek::Signer as _;

use super::*;
use crate::fetch::{FEEDS, check_feed_redirect, check_feed_url, check_url, fetch_feed};

// ---- throwaway minisign keys --------------------------------------------

/// A minisign key pair, signing the way `minisign -S` does (prehashed).
struct TestKey {
    sk: ed25519_dalek::SigningKey,
    id: [u8; 8],
}

impl TestKey {
    fn new(seed: u8) -> Self {
        Self {
            sk: ed25519_dalek::SigningKey::from_bytes(&[seed; 32]),
            id: [seed, 1, 2, 3, 4, 5, 6, 7],
        }
    }

    /// The `minisign.pub` file.
    fn public(&self) -> String {
        let mut b = b"Ed".to_vec();
        b.extend_from_slice(&self.id);
        b.extend_from_slice(self.sk.verifying_key().as_bytes());
        format!(
            "untrusted comment: minisign public key {}\n{}\n",
            hex(&self.id),
            b64(&b)
        )
    }

    /// A `.minisig` file over `data` with `comment` as its trusted comment.
    fn sign(&self, data: &[u8], comment: &str) -> String {
        self.sign_with(data, comment, "signature from minisign secret key")
    }

    fn sign_with(&self, data: &[u8], comment: &str, untrusted: &str) -> String {
        let hash = blake2::Blake2b512::digest(data);
        let sig = self.sk.sign(&hash).to_bytes();
        let mut line = b"ED".to_vec();
        line.extend_from_slice(&self.id);
        line.extend_from_slice(&sig);
        let mut global = sig.to_vec();
        global.extend_from_slice(comment.as_bytes());
        let gsig = self.sk.sign(&global).to_bytes();
        format!(
            "untrusted comment: {untrusted}\n{}\ntrusted comment: {comment}\n{}\n",
            b64(&line),
            b64(&gsig)
        )
    }
}

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

fn keys(k: &TestKey) -> ReleaseKeys {
    ReleaseKeys::parse(&k.public()).unwrap()
}

const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

fn v(s: &str) -> Version {
    Version::parse(s).unwrap()
}

/// When the test releases were signed (2026-11-18T11:06:40Z), unix
/// seconds: in the past for any test run, and checked against
/// [`SIGNED_NOW`] where the time matters.
const SIGNED: u64 = 1_795_000_000;
/// A clock a day after [`SIGNED`].
const SIGNED_NOW: u64 = SIGNED + 86_400;

/// A stable release's trusted comment, signed at [`SIGNED`].
fn comment(version: &str) -> String {
    comment_at(version, SIGNED)
}

fn comment_at(version: &str, signed_at: u64) -> String {
    format!("batonly v{version} {COMMIT} timestamp:{signed_at}")
}

/// A beta release's trusted comment (#404): ` beta` after the commit,
/// before the signing time.
fn beta_comment(version: &str) -> String {
    beta_comment_at(version, SIGNED)
}

fn beta_comment_at(version: &str, signed_at: u64) -> String {
    format!("batonly v{version} {COMMIT} beta timestamp:{signed_at}")
}

// ---- archives -----------------------------------------------------------

const BINARY: &[u8] = b"\x7fELF new batonly";

/// A `.tar.gz` like package.py's: the root folder, then regular files.
fn tar_gz(entries: &[(&str, tar::EntryType, &[u8])]) -> Vec<u8> {
    let mut b = tar::Builder::new(Vec::new());
    for (path, kind, data) in entries {
        let mut h = tar::Header::new_ustar();
        // Raw name bytes, so a test can write names `set_path` would refuse.
        let name = &mut h.as_old_mut().name;
        name.fill(0);
        name[..path.len()].copy_from_slice(path.as_bytes());
        h.set_entry_type(*kind);
        h.set_mode(0o755);
        h.set_size(if kind.is_file() { data.len() as u64 } else { 0 });
        if kind.is_symlink() || kind.is_hard_link() {
            h.set_link_name_literal(data).unwrap();
        }
        h.set_cksum();
        let body: &[u8] = if kind.is_file() { data } else { &[] };
        b.append(&h, body).unwrap();
    }
    let tar = b.into_inner().unwrap();
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(&tar).unwrap();
    gz.finish().unwrap()
}

fn good_tar(version: &str) -> Vec<u8> {
    let root = format!("batonly-{version}-macos-universal");
    tar_gz(&[
        (&root, tar::EntryType::Directory, b""),
        (
            &format!("{root}/BUILDINFO.txt"),
            tar::EntryType::Regular,
            b"info",
        ),
        (&format!("{root}/batonly"), tar::EntryType::Regular, BINARY),
        (
            &format!("{root}/batonly-connector"),
            tar::EntryType::Regular,
            b"c",
        ),
    ])
}

/// A Windows release archive, as `package.py` writes it.
fn good_zip(version: &str) -> Vec<u8> {
    let root = format!("batonly-{version}-windows-x86_64");
    zip_of(|z| {
        z.start_file(format!("{root}/BUILDINFO.txt"), opts())
            .unwrap();
        z.write_all(b"info").unwrap();
        z.start_file(format!("{root}/batonly.exe"), opts()).unwrap();
        z.write_all(BINARY).unwrap();
    })
}

fn zip_of(build: impl FnOnce(&mut zip::ZipWriter<std::io::Cursor<Vec<u8>>>)) -> Vec<u8> {
    let mut z = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    build(&mut z);
    z.finish().unwrap().into_inner()
}

fn opts() -> zip::write::SimpleFileOptions {
    zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .unix_permissions(0o755)
}

// ---- the mocked HTTP layer ----------------------------------------------

#[derive(Default)]
struct Mock {
    routes: HashMap<String, Response>,
    /// URLs whose host can't be reached.
    down: Vec<String>,
    seen: RefCell<Vec<String>>,
}

impl Mock {
    fn ok(&mut self, url: &str, body: impl Into<Vec<u8>>) {
        self.routes.insert(
            url.to_owned(),
            Response {
                status: 200,
                location: None,
                body: body.into(),
            },
        );
    }

    fn redirect(&mut self, from: &str, to: &str) {
        self.routes.insert(
            from.to_owned(),
            Response {
                status: 302,
                location: Some(to.to_owned()),
                body: Vec::new(),
            },
        );
    }

    /// Serve `name` of release `version` the way GitHub does: the
    /// `latest/download` (if `latest`) and `download/v<version>` URLs
    /// redirect to the asset host.
    fn asset(&mut self, version: &str, name: &str, body: impl Into<Vec<u8>>, latest: bool) {
        let base = "https://github.com/rehatch-ai/batonly-releases/releases";
        let tagged = format!("{base}/download/v{version}/{name}");
        let cdn = format!(
            "https://release-assets.githubusercontent.com/github-production-release-asset/1/{version}-{name}?sig=x"
        );
        if latest {
            self.redirect(&format!("{base}/latest/download/{name}"), &tagged);
        }
        self.redirect(&tagged, &cdn);
        self.ok(&cdn, body);
    }

    /// A whole release: signed SHA256SUMS listing `archive`.
    fn release(&mut self, key: &TestKey, version: &str, archive: &[u8]) {
        let name = format!("batonly-{version}-macos-universal.tar.gz");
        let sums = format!(
            "{}  Batonly_{version}_universal.dmg\n{}  {name}\n",
            "a".repeat(64),
            hex(&Sha256::digest(archive))
        );
        self.sums(
            version,
            &sums,
            &key.sign(sums.as_bytes(), &comment(version)),
        );
        self.asset(version, &name, archive, false);
    }

    fn sums(&mut self, version: &str, sums: &str, sig: &str) {
        self.asset(version, "SHA256SUMS", sums, true);
        self.asset(version, "SHA256SUMS.minisig", sig, true);
    }

    /// A beta release: published like any other, but not GitHub's
    /// "latest", and named by the beta feed.
    fn beta_release(&mut self, key: &TestKey, version: &str, archive: &[u8]) {
        let name = format!("batonly-{version}-macos-universal.tar.gz");
        self.beta_release_of(key, version, &name, archive);
    }

    /// [`Self::beta_release`] with one archive named `name`.
    fn beta_release_of(&mut self, key: &TestKey, version: &str, name: &str, archive: &[u8]) {
        let sums = format!("{}  {name}\n", hex(&Sha256::digest(archive)));
        let sig = key.sign(sums.as_bytes(), &beta_comment(version));
        self.asset(version, "SHA256SUMS", sums, false);
        self.asset(version, "SHA256SUMS.minisig", sig, false);
        self.asset(version, name, archive, false);
        self.beta_feed(version);
    }

    /// `latest-beta.json` naming `version`, served like a release asset
    /// of the fixed `beta` release. The feed host isn't served here (a
    /// `404`, so the feed is read from the releases repository);
    /// [`Mock::feed_host_redirects`] adds it.
    fn beta_feed(&mut self, version: &str) {
        self.redirect(BETA_FEED.github, BETA_FEED_CDN);
        self.ok(BETA_FEED_CDN, feed_json(version));
    }

    /// The feed host as it is set up: each feed's URL answers with a
    /// redirect to the feed's file in the releases repository.
    fn feed_host_redirects(&mut self) {
        for feed in FEEDS {
            self.redirect(feed.url, feed.github);
        }
    }
}

/// Where GitHub sends a request for the beta feed's file.
const BETA_FEED_CDN: &str = "https://release-assets.githubusercontent.com/github-production-release-asset/1/beta-latest-beta.json?sig=x";

/// A feed naming `version`, as `updater.py` writes it.
fn feed_json(version: &str) -> String {
    format!(
        r#"{{"version": "{version}", "notes": "Batonly {version}", "pub_date": "2026-11-19T00:00:00Z", "platforms": {{}}}}"#
    )
}

impl Transport for Mock {
    fn get(&self, url: &str, max_body: u64, _: Instant) -> Result<Response, UpdateError> {
        self.seen.borrow_mut().push(url.to_owned());
        if self.down.iter().any(|d| d == url) {
            return Err(UpdateError::Network(format!("cannot download {url}")));
        }
        let res = self.routes.get(url).cloned().unwrap_or_else(|| Response {
            status: 404,
            location: None,
            body: Vec::new(),
        });
        if res.body.len() as u64 > max_body {
            return Err(UpdateError::TooLarge {
                what: url.to_owned(),
                limit: max_body,
            });
        }
        Ok(res)
    }
}

fn beta<'a>(m: &'a Mock, k: &'a ReleaseKeys, current: &str) -> Updater<'a, Mock> {
    Updater::new(
        m,
        k,
        v(current),
        Target::MACOS,
        Channel::Beta,
        None,
        Vec::new(),
    )
}

fn updater<'a>(m: &'a Mock, k: &'a ReleaseKeys, current: &str) -> Updater<'a, Mock> {
    Updater::new(
        m,
        k,
        v(current),
        Target::MACOS,
        Channel::Stable,
        None,
        Vec::new(),
    )
}

/// [`updater`] whose newest signing time seen on stable is `seen`.
fn updater_seen<'a>(
    m: &'a Mock,
    k: &'a ReleaseKeys,
    current: &str,
    seen: u64,
) -> Updater<'a, Mock> {
    Updater::new(
        m,
        k,
        v(current),
        Target::MACOS,
        Channel::Stable,
        Some(seen),
        Vec::new(),
    )
}

// ---- good updates -------------------------------------------------------

#[test]
fn a_newer_signed_release_is_downloaded_and_verified() {
    let key = TestKey::new(1);
    let k = keys(&key);
    let mut m = Mock::default();
    m.release(&key, "0.2.0", &good_tar("0.2.0"));

    let u = updater(&m, &k, "0.1.0");
    let check = u.check().unwrap();
    assert_eq!((check.current, check.latest), (v("0.1.0"), v("0.2.0")));
    assert_eq!(check.commit, COMMIT);
    let p = check.pending.unwrap();
    assert_eq!(p.archive, "batonly-0.2.0-macos-universal.tar.gz");
    assert_eq!(
        p.url,
        "https://github.com/rehatch-ai/batonly-releases/releases/download/v0.2.0/batonly-0.2.0-macos-universal.tar.gz"
    );
    assert_eq!(u.fetch_binary(&p).unwrap(), BINARY);
}

#[test]
fn a_windows_zip_release_gives_batonly_exe() {
    let key = TestKey::new(1);
    let k = keys(&key);
    let archive = good_zip("0.2.0");
    let name = "batonly-0.2.0-windows-x86_64.zip";
    let sums = format!("{}  {name}\n", hex(&Sha256::digest(&archive)));
    let mut m = Mock::default();
    m.sums(
        "0.2.0",
        &sums,
        &key.sign(sums.as_bytes(), &comment("0.2.0")),
    );
    m.asset("0.2.0", name, archive, false);

    let u = Updater::new(
        &m,
        &k,
        v("0.1.0"),
        Target::WINDOWS_X86_64,
        Channel::Stable,
        None,
        Vec::new(),
    );
    let p = u.check().unwrap().pending.unwrap();
    assert_eq!(u.fetch_binary(&p).unwrap(), BINARY);
}

#[test]
fn the_next_key_of_a_rotation_is_accepted() {
    let (old, new) = (TestKey::new(1), TestKey::new(2));
    let k = ReleaseKeys::parse(&format!("{}{}", old.public(), new.public())).unwrap();
    assert_eq!(k.len(), 2);
    let mut m = Mock::default();
    m.release(&new, "0.2.0", &good_tar("0.2.0"));
    assert!(updater(&m, &k, "0.1.0").check().unwrap().pending.is_some());
}

#[test]
fn the_embedded_key_is_the_release_key() {
    // The repository has scripts/release/minisign.pub, so this build embeds it.
    // Two once the standby key (minisign-next.pub) is committed, #263; one
    // before that. Never a retired key (build.rs).
    let k = ReleaseKeys::embedded().unwrap();
    assert!((1..=2).contains(&k.len()));
}

#[test]
fn no_key_means_no_updates() {
    assert!(matches!(ReleaseKeys::parse(""), Err(UpdateError::NoKey)));
    assert!(ReleaseKeys::parse("untrusted comment: x\n").is_err());
    assert!(ReleaseKeys::parse("untrusted comment: x\r\nRWQ=\r\n").is_err());
}

// ---- refused releases ---------------------------------------------------

#[test]
fn a_bad_signature_is_refused() {
    let (key, other) = (TestKey::new(1), TestKey::new(2));
    let k = keys(&key);

    // Signed by a key this build doesn't trust.
    let mut m = Mock::default();
    m.release(&other, "0.2.0", &good_tar("0.2.0"));
    let e = updater(&m, &k, "0.1.0").check().unwrap_err();
    assert!(matches!(e, UpdateError::KeyUnknown { .. }), "{e}");

    // The right key, but SHA256SUMS changed after signing.
    let sums = format!("{}  batonly-0.2.0-macos-universal.tar.gz\n", "b".repeat(64));
    let sig = key.sign(sums.as_bytes(), &comment("0.2.0"));
    let mut m = Mock::default();
    m.sums("0.2.0", &sums.replace('b', "c"), &sig);
    let e = updater(&m, &k, "0.1.0").check().unwrap_err();
    assert!(matches!(e, UpdateError::BadSignature(_)), "{e}");

    // The trusted comment changed after signing (same key ID, so it's the
    // global signature that fails).
    let mut m = Mock::default();
    m.sums("0.2.0", &sums, &sig.replace("v0.2.0", "v9.0.0"));
    let e = updater(&m, &k, "0.1.0").check().unwrap_err();
    assert!(matches!(e, UpdateError::BadSignature(_)), "{e}");

    // Garbage.
    let mut m = Mock::default();
    m.sums("0.2.0", &sums, "not a signature\n");
    let e = updater(&m, &k, "0.1.0").check().unwrap_err();
    assert!(matches!(e, UpdateError::BadSignature(_)), "{e}");
}

#[test]
fn a_downgrade_is_not_offered_or_installed() {
    let key = TestKey::new(1);
    let k = keys(&key);
    let mut m = Mock::default();
    m.release(&key, "0.0.9", &good_tar("0.0.9"));
    let u = updater(&m, &k, "0.1.0");
    let check = u.check().unwrap();
    assert_eq!(check.latest, v("0.0.9"));
    assert_eq!(check.pending, None);

    // Even a hand-made Pending for an older release isn't fetched.
    let p = Pending {
        version: v("0.0.9"),
        archive: "batonly-0.0.9-macos-universal.tar.gz".into(),
        sha256: hex(&Sha256::digest(good_tar("0.0.9"))),
        url: "https://github.com/rehatch-ai/batonly-releases/releases/download/v0.0.9/batonly-0.0.9-macos-universal.tar.gz".into(),
    };
    assert!(u.fetch_binary(&p).is_err());
    // Compared as numbers, not strings.
    assert!(v("0.10.0") > v("0.9.0"));
}

#[test]
fn a_replayed_release_is_not_offered() {
    let key = TestKey::new(1);
    let k = keys(&key);
    // The validly signed release this binary already is.
    let mut m = Mock::default();
    m.release(&key, "0.2.0", &good_tar("0.2.0"));
    let check = updater(&m, &k, "0.2.0").check().unwrap();
    assert_eq!(check.pending, None);
    // And the archive was never requested.
    assert!(!m.seen.borrow().iter().any(|u| u.contains(".tar.gz")));
}

#[test]
fn a_trusted_comment_forged_with_a_carriage_return_is_refused() {
    let key = TestKey::new(1);
    let k = keys(&key);
    let sums = format!(
        "{}  batonly-9.0.0-macos-universal.tar.gz\n",
        hex(&Sha256::digest(good_tar("9.0.0")))
    );
    let forged = format!("trusted comment: {}", comment("9.0.0"));

    // An old, validly signed release whose unsigned comment carries a
    // "trusted comment" after a \r: a parser splitting on \r would see it.
    let sig = key.sign_with(sums.as_bytes(), &comment("0.1.0"), &format!("x\r{forged}"));
    assert!(matches!(
        k.verify_release(sums.as_bytes(), sig.as_bytes(), &[])
            .map(|v| v.comment),
        Err(UpdateError::BadSignature(_))
    ));

    // CRLF line endings (minisign-verify alone would accept these).
    let sig = key
        .sign(sums.as_bytes(), &comment("0.2.0"))
        .replace('\n', "\r\n");
    assert!(matches!(
        k.verify_release(sums.as_bytes(), sig.as_bytes(), &[])
            .map(|v| v.comment),
        Err(UpdateError::BadSignature(_))
    ));

    // A \r inside the signed comment: validly signed, still refused.
    let sig = key.sign(
        sums.as_bytes(),
        &format!("{}\r{}", comment("0.1.0"), comment("9.0.0")),
    );
    let mut m = Mock::default();
    m.sums("9.0.0", &sums, &sig);
    let e = updater(&m, &k, "0.1.0").check().unwrap_err();
    assert!(matches!(e, UpdateError::BadSignature(_)), "{e}");

    // A fifth line.
    let sig = format!("{}{forged}\n", key.sign(sums.as_bytes(), &comment("0.1.0")));
    assert!(
        k.verify_release(sums.as_bytes(), sig.as_bytes(), &[])
            .map(|v| v.comment)
            .is_err()
    );
}

#[test]
fn only_the_exact_comment_format_is_accepted() {
    let t = format!("timestamp:{SIGNED}");
    for ok in [
        comment("0.2.0"),
        format!("batonly v1.0.0 {} {t}", "f".repeat(64)),
        // The earliest signing time accepted, and the largest u64.
        comment_at("0.2.0", keys::EARLIEST_SIGNING_TIME),
        comment_at("0.2.0", u64::MAX),
    ] {
        for channel in [Channel::Stable, Channel::Beta] {
            parse_release_comment(&ok, channel).unwrap();
        }
    }
    for bad in [
        format!("batonly 0.2.0 {COMMIT} {t}"),
        format!("batonly v0.2.0-dryrun.abc {COMMIT} {t}"),
        format!("batonly v0.2.0 {COMMIT} {t} (DRY RUN KEY)"),
        format!("batonly  v0.2.0 {COMMIT} {t}"),
        format!("batonly v0.2.0 {} {t}", COMMIT.to_uppercase()),
        format!("batonly v0.2.0 {COMMIT} {t}\n"),
        format!("batonly v02.0.0 {COMMIT} {t}"),
        "timestamp:1795000000\tfile:x\tversion:0.2.0".to_owned(),
        format!("other v0.2.0 {COMMIT} {t}"),
        String::new(),
        // A field other than exactly `beta` before the time, on either
        // channel.
        format!("batonly v0.2.0 {COMMIT} stable {t}"),
        format!("batonly v0.2.0 {COMMIT} Beta {t}"),
        format!("batonly v0.2.0 {COMMIT} beta  {t}"),
        format!("batonly v0.2.0 {COMMIT}  beta {t}"),
        format!("batonly v0.2.0 {COMMIT}\tbeta {t}"),
        format!("batonly v0.2.0 {COMMIT} beta beta {t}"),
        format!("batonly v0.2.0 beta {COMMIT} {t}"),
        // The signing time is the last field, after `beta`.
        format!("batonly v0.2.0 {COMMIT} {t} beta"),
        format!("batonly v0.2.0 {COMMIT} beta {t} beta"),
        // The beta marker doesn't excuse a bad version or commit.
        format!("batonly v0.2 {COMMIT} beta {t}"),
        format!("batonly v0.2.0 {} beta {t}", COMMIT.to_uppercase()),
    ] {
        for channel in [Channel::Stable, Channel::Beta] {
            let e = parse_release_comment(&bad, channel).unwrap_err();
            assert!(matches!(e, UpdateError::BadComment(_)), "{bad:?} {e}");
        }
    }
}

/// SC-07: the signing time is required, and taken strictly: the
/// `timestamp:` label, then decimal digits with no sign, no leading zero,
/// nothing after, fitting a u64, not before 2026. On both channels.
#[test]
fn the_signing_time_is_required_and_strict() {
    let missing = [
        format!("batonly v0.2.0 {COMMIT}"),
        format!("batonly v0.2.0 {COMMIT} beta"),
        format!("batonly v0.2.0 {COMMIT} "),
        format!("batonly v0.2.0 {COMMIT} beta "),
        format!("batonly v0.2.0 {COMMIT} (DRY RUN KEY)"),
    ];
    let malformed = [
        "timestamp:",
        "timestamp:0",
        "timestamp:00",
        "timestamp:01795000000",
        "timestamp:+1795000000",
        "timestamp:-1795000000",
        "timestamp:1795000000.5",
        "timestamp:1795000000s",
        "timestamp:1795000000 ",
        "timestamp:1795000000\n",
        "timestamp: 1795000000",
        "timestamp:1_795_000_000",
        "timestamp:0x6afd5a80",
        "timestamp:\u{0661}795000000",
        "timestamp:18446744073709551616",
        "timestamp:99999999999999999999",
        // Before 2026.
        "timestamp:1",
        "timestamp:1767225599",
        "Timestamp:1795000000",
        "timestamp=1795000000",
        "timestamp1795000000",
        "1795000000",
        "time:1795000000",
        "timestamp:1795000000 timestamp:1795000000",
    ];
    let mut bad: Vec<String> = missing.to_vec();
    for field in malformed {
        bad.push(format!("batonly v0.2.0 {COMMIT} {field}"));
        bad.push(format!("batonly v0.2.0 {COMMIT} beta {field}"));
    }
    for comment in &bad {
        for channel in [Channel::Stable, Channel::Beta] {
            let e = parse_release_comment(comment, channel).unwrap_err();
            assert!(matches!(e, UpdateError::BadComment(_)), "{comment:?} {e}");
        }
    }
    let ok = parse_release_comment(&comment_at("0.2.0", 1_767_225_600), Channel::Stable).unwrap();
    assert_eq!(ok.signed_at, 1_767_225_600);
}

/// #404: a beta is signed `batonly vX.Y.Z <commit> beta timestamp:<t>`.
/// The beta channel takes it; the stable channel refuses it, so a beta
/// wrongly marked "latest" never reaches stable installs. Both channels
/// read the same signing time.
#[test]
fn the_signed_beta_marker_decides_the_channel() {
    let got = parse_release_comment(&beta_comment("0.9.3"), Channel::Beta).unwrap();
    assert_eq!(
        got,
        ReleaseComment {
            version: v("0.9.3"),
            commit: COMMIT.to_owned(),
            signed_at: SIGNED,
            beta: true,
        }
    );
    let e = parse_release_comment(&beta_comment("0.9.3"), Channel::Stable).unwrap_err();
    assert!(
        matches!(e, UpdateError::BetaOnStable(x) if x == v("0.9.3")),
        "{e}"
    );
    assert!(e.to_string().contains("signed as a beta"), "{e}");
    for channel in [Channel::Stable, Channel::Beta] {
        let got = parse_release_comment(&comment_at("0.9.3", SIGNED + 7), channel).unwrap();
        assert_eq!(got.signed_at, SIGNED + 7);
        assert!(!got.beta, "the stable form is not beta-signed");
    }
}

// ---- signing time (SC-07) ----------------------------------------------

/// The rule itself: the newest seen or later is fine, earlier is refused,
/// and so is a time past the clock by more than `MAX_CLOCK_SKEW`.
#[test]
fn signing_times_older_than_seen_or_in_the_future_are_refused() {
    let skew = MAX_CLOCK_SKEW.as_secs();
    assert_eq!(skew, 86_400);
    let now = SIGNED_NOW;
    // Nothing seen yet; the same time; a later one.
    check_signing_time(SIGNED, None, now).unwrap();
    check_signing_time(SIGNED, Some(SIGNED), now).unwrap();
    check_signing_time(SIGNED + 1, Some(SIGNED), now).unwrap();
    // Older than the newest seen, by a second or by a year.
    for older in [SIGNED - 1, SIGNED - 365 * 86_400] {
        let e = check_signing_time(older, Some(SIGNED), now).unwrap_err();
        assert!(
            matches!(e, UpdateError::SignedBeforeSeen { signed_at, newest } if signed_at == older && newest == SIGNED),
            "{e}"
        );
    }
    // Up to the skew past the clock is fine; one second more is not.
    check_signing_time(now + skew, None, now).unwrap();
    for future in [now + skew + 1, now + 3650 * 86_400, u64::MAX] {
        let e = check_signing_time(future, None, now).unwrap_err();
        assert!(matches!(e, UpdateError::SignedInFuture { .. }), "{e}");
        let e = check_signing_time(future, Some(SIGNED), now).unwrap_err();
        assert!(matches!(e, UpdateError::SignedInFuture { .. }), "{e}");
    }
    // A clock before 1970 reads as 0: every release is in its future.
    assert!(check_signing_time(SIGNED, None, 0).is_err());
}

/// `STALE_AFTER` is 90 days: a release signed exactly 90 days ago isn't
/// stale yet; one a second older is.
#[test]
fn a_release_signed_over_90_days_ago_is_stale() {
    assert_eq!(STALE_AFTER.as_secs(), 90 * 86_400);
    let days = |d: u64| d * 86_400;
    assert!(!signed_long_ago(SIGNED, SIGNED));
    assert!(!signed_long_ago(SIGNED, SIGNED + days(89)));
    assert!(!signed_long_ago(SIGNED, SIGNED + days(90)));
    assert!(signed_long_ago(SIGNED, SIGNED + days(90) + 1));
    assert!(signed_long_ago(SIGNED, SIGNED + days(400)));
    // A time ahead of the clock (within the skew) isn't stale.
    assert!(!signed_long_ago(SIGNED + 60, SIGNED));
}

#[test]
fn dates_in_messages_are_utc_days() {
    assert_eq!(utc_date(0), "1970-01-01");
    assert_eq!(utc_date(keys::EARLIEST_SIGNING_TIME), "2026-01-01");
    assert_eq!(utc_date(SIGNED), "2026-11-18");
    assert_eq!(utc_date(951_782_400), "2000-02-29");
    assert_eq!(utc_date(4_107_542_399), "2100-02-28");
    assert_eq!(utc_date(4_107_542_400), "2100-03-01");
}

/// Through the updater: the check reports the signing time, refuses a
/// release signed before the newest seen (even one that is "up to date",
/// or newer by version), and flags an old one as stale.
#[test]
fn the_check_enforces_the_newest_signing_time_seen() {
    let key = TestKey::new(1);
    let k = keys(&key);
    let mut m = Mock::default();
    m.release(&key, "0.2.0", &good_tar("0.2.0"));

    let check = updater(&m, &k, "0.1.0").check_at(SIGNED_NOW).unwrap();
    assert_eq!(check.signed_at, SIGNED);
    assert!(!check.stale);
    assert!(check.pending.is_some());
    // Seen at the same time: fine (the same release checked again).
    let again = updater_seen(&m, &k, "0.1.0", SIGNED)
        .check_at(SIGNED_NOW)
        .unwrap();
    assert_eq!(again.pending, check.pending);
    // A newer release seen before: this one, though newer than the running
    // version, is refused, and no archive is downloaded.
    let e = updater_seen(&m, &k, "0.1.0", SIGNED + 1)
        .check_at(SIGNED_NOW)
        .unwrap_err();
    assert!(matches!(e, UpdateError::SignedBeforeSeen { .. }), "{e}");
    assert!(e.to_string().contains("before the newest release"), "{e}");
    // And when the running version is the one served: refused too, not
    // "up to date".
    let e = updater_seen(&m, &k, "0.2.0", SIGNED + 1)
        .check_at(SIGNED_NOW)
        .unwrap_err();
    assert!(matches!(e, UpdateError::SignedBeforeSeen { .. }), "{e}");
    assert!(!m.seen.borrow().iter().any(|u| u.contains(".tar.gz")));

    // 91 days on, the same release is stale, but still offered.
    let late = updater(&m, &k, "0.1.0")
        .check_at(SIGNED + 91 * 86_400)
        .unwrap();
    assert!(late.stale);
    assert!(late.pending.is_some());
    // A clock more than a day behind the signing time refuses it.
    let e = updater(&m, &k, "0.1.0")
        .check_at(SIGNED - 86_401)
        .unwrap_err();
    assert!(matches!(e, UpdateError::SignedInFuture { .. }), "{e}");
    assert!(e.to_string().contains("check the system clock"), "{e}");
    // check() uses the real clock: SIGNED is in the past.
    assert_eq!(updater(&m, &k, "0.1.0").check().unwrap().signed_at, SIGNED);
}

/// A signed comment without the signing time, or with a malformed one,
/// is refused by the check on both channels.
#[test]
fn the_check_refuses_a_comment_without_a_signing_time() {
    let key = TestKey::new(1);
    let k = keys(&key);
    for signed in [
        format!("batonly v0.2.0 {COMMIT}"),
        format!("batonly v0.2.0 {COMMIT} timestamp:0"),
        format!("batonly v0.2.0 {COMMIT} timestamp:soon"),
    ] {
        let mut m = Mock::default();
        let sums = format!("{}  batonly-0.2.0-macos-universal.tar.gz\n", "a".repeat(64));
        m.sums("0.2.0", &sums, &key.sign(sums.as_bytes(), &signed));
        let e = updater(&m, &k, "0.1.0").check_at(SIGNED_NOW).unwrap_err();
        assert!(matches!(e, UpdateError::BadComment(_)), "{signed:?} {e}");
    }
    let beta_signed = [
        format!("batonly v0.9.3 {COMMIT} beta"),
        format!("batonly v0.9.3 {COMMIT} beta timestamp:"),
    ];
    for signed in beta_signed {
        let mut m = Mock::default();
        let name = "batonly-0.9.3-macos-universal.tar.gz";
        let sums = format!("{}  {name}\n", "a".repeat(64));
        m.asset("0.9.3", "SHA256SUMS", sums.clone(), false);
        m.asset(
            "0.9.3",
            "SHA256SUMS.minisig",
            key.sign(sums.as_bytes(), &signed),
            false,
        );
        m.beta_feed("0.9.3");
        let e = beta(&m, &k, "0.9.0").check_at(SIGNED_NOW).unwrap_err();
        assert!(matches!(e, UpdateError::BadComment(_)), "{signed:?} {e}");
    }
}

/// Each channel checks against its own newest time: the beta channel's
/// record is the caller's to pass, and a beta signed later than the
/// stable release doesn't hold stable back.
#[test]
fn the_newest_time_seen_is_per_channel() {
    let key = TestKey::new(1);
    let k = keys(&key);
    let mut m = Mock::default();
    m.release(&key, "1.0.0", &good_tar("1.0.0"));
    // A beta of 1.1.0 signed a week after 1.0.0.
    let archive = good_tar("1.1.0");
    let name = "batonly-1.1.0-macos-universal.tar.gz";
    let sums = format!("{}  {name}\n", hex(&Sha256::digest(&archive)));
    let week = SIGNED + 7 * 86_400;
    m.asset("1.1.0", "SHA256SUMS", sums.clone(), false);
    m.asset(
        "1.1.0",
        "SHA256SUMS.minisig",
        key.sign(sums.as_bytes(), &beta_comment_at("1.1.0", week)),
        false,
    );
    m.asset("1.1.0", name, archive, false);
    m.beta_feed("1.1.0");
    let now = week + 86_400;
    let b = Updater::new(
        &m,
        &k,
        v("1.0.0"),
        Target::MACOS,
        Channel::Beta,
        Some(SIGNED),
        Vec::new(),
    )
    .check_at(now)
    .unwrap();
    assert_eq!((b.latest, b.signed_at), (v("1.1.0"), week));
    // Signed as a beta, so the caller records it for the beta channel; the
    // stable one below is not (SC-07).
    assert!(b.beta_signed);
    // Stable, with its own record (SIGNED), still takes 1.0.0.
    let s = updater_seen(&m, &k, "0.9.0", SIGNED).check_at(now).unwrap();
    assert_eq!((s.latest, s.signed_at), (v("1.0.0"), SIGNED));
    assert!(!s.beta_signed);
    // Had the beta's time been passed for stable, 1.0.0 would be refused:
    // which is why the caller keeps one record per channel.
    assert!(updater_seen(&m, &k, "0.9.0", week).check_at(now).is_err());
}

/// A beta release served as GitHub's "latest" (the `--latest` flag set by
/// mistake): the stable channel refuses it before reading `SHA256SUMS`'s
/// entries, and downloads no archive.
#[test]
fn a_beta_marked_latest_by_mistake_is_refused_on_stable() {
    let key = TestKey::new(1);
    let k = keys(&key);
    let mut m = Mock::default();
    let archive = good_tar("0.9.3");
    let name = "batonly-0.9.3-macos-universal.tar.gz";
    let sums = format!("{}  {name}\n", hex(&Sha256::digest(&archive)));
    m.sums(
        "0.9.3",
        &sums,
        &key.sign(sums.as_bytes(), &beta_comment("0.9.3")),
    );
    m.asset("0.9.3", name, archive, true);
    let e = updater(&m, &k, "0.8.0").check().unwrap_err();
    assert!(matches!(e, UpdateError::BetaOnStable(_)), "{e}");
    assert!(!m.seen.borrow().iter().any(|u| u.contains(".tar.gz")));

    // The same release asked for on beta (the feed names it) installs.
    m.beta_feed("0.9.3");
    let check = beta(&m, &k, "0.8.0").check().unwrap();
    assert_eq!(check.pending.unwrap().version, v("0.9.3"));
}

/// Graduation (#404): the beta feed names a stable release (its manifest
/// copied as `latest-beta.json`), signed with the stable-form
/// comment (no `beta` marker). Beta installs take it and so reach stable; as stable builds
/// they follow stable from then on.
#[test]
fn the_beta_feed_can_name_a_stable_release() {
    let key = TestKey::new(1);
    let k = keys(&key);
    let mut m = Mock::default();
    m.release(&key, "1.0.0", &good_tar("1.0.0"));
    m.beta_feed("1.0.0");
    let u = beta(&m, &k, "0.9.7");
    let check = u.check().unwrap();
    assert_eq!((check.channel, check.latest), (Channel::Beta, v("1.0.0")));
    let p = check.pending.unwrap();
    assert_eq!(
        p.url,
        "https://github.com/rehatch-ai/batonly-releases/releases/download/v1.0.0/batonly-1.0.0-macos-universal.tar.gz"
    );
    assert_eq!(u.fetch_binary(&p).unwrap(), BINARY);
}

/// After graduation to 1.0.0 (T2), stable ships 1.0.1 (T5) while the beta
/// feed still names 1.0.0. A client that has seen 1.0.1 (on stable, so only
/// the stable record has T5; its beta record has T2) and checks beta gets
/// nothing to do, not a rollback alarm. The beta record alone decides: a
/// graduated release older than the beta record (T5 recorded there when
/// graduation was seen on beta) is still refused.
#[test]
fn a_beta_feed_on_the_graduated_release_after_a_stable_patch_is_not_an_alarm() {
    let key = TestKey::new(1);
    let k = keys(&key);
    let mut m = Mock::default();
    let (t2, t5) = (SIGNED + 200, SIGNED + 500);
    let archive = good_tar("1.0.0");
    let name = "batonly-1.0.0-macos-universal.tar.gz";
    let sums = format!("{}  {name}\n", hex(&Sha256::digest(&archive)));
    m.asset("1.0.0", "SHA256SUMS", sums.clone(), false);
    m.asset(
        "1.0.0",
        "SHA256SUMS.minisig",
        key.sign(sums.as_bytes(), &comment_at("1.0.0", t2)),
        false,
    );
    m.asset("1.0.0", name, archive, false);
    m.beta_feed("1.0.0");
    let now = t5 + 86_400;
    let beta_at = |current: &str, newest| {
        Updater::new(
            &m,
            &k,
            v(current),
            Target::MACOS,
            Channel::Beta,
            newest,
            Vec::new(),
        )
        .check_at(now)
    };
    // Running 1.0.1, beta record T2: 1.0.0 is not newer, nothing to do.
    let c = beta_at("1.0.1", Some(t2)).unwrap();
    assert!(c.pending.is_none());
    assert!(!c.beta_signed);
    // Running 0.9.7: the graduation installs.
    assert!(beta_at("0.9.7", Some(t2)).unwrap().pending.is_some());
    // The beta record has T5 (a later release seen on beta): refused.
    let e = beta_at("0.9.7", Some(t5)).unwrap_err();
    assert!(
        matches!(e, UpdateError::SignedBeforeSeen { signed_at, newest } if signed_at == t2 && newest == t5),
        "{e}"
    );
}

/// Beta 0.9.9 (T3), graduation to 1.0.0 (T5) seen on beta: the caller then
/// has T5 in the beta record, so the feed pointed back at 0.9.9 is refused.
/// A later-signed beta (T4 here, past a beta record of T3) is taken.
#[test]
fn a_feed_pointed_back_from_a_graduated_release_to_a_beta_is_refused() {
    fn on_beta(
        m: &Mock,
        k: &ReleaseKeys,
        now: u64,
        newest: Option<u64>,
    ) -> Result<Check, UpdateError> {
        Updater::new(
            m,
            k,
            v("0.9.0"),
            Target::MACOS,
            Channel::Beta,
            newest,
            Vec::new(),
        )
        .check_at(now)
    }
    let key = TestKey::new(1);
    let k = keys(&key);
    let mut m = Mock::default();
    let (t3, t4, t5) = (SIGNED + 300, SIGNED + 400, SIGNED + 500);
    for (ver, at) in [("0.9.9", t3), ("0.9.8", t4)] {
        let archive = good_tar(ver);
        let name = format!("batonly-{ver}-macos-universal.tar.gz");
        let sums = format!("{}  {name}\n", hex(&Sha256::digest(&archive)));
        m.asset(ver, "SHA256SUMS", sums.clone(), false);
        m.asset(
            ver,
            "SHA256SUMS.minisig",
            key.sign(sums.as_bytes(), &beta_comment_at(ver, at)),
            false,
        );
        m.asset(ver, &name, archive, false);
    }
    let now = t5 + 86_400;
    m.beta_feed("0.9.9");
    // Before the graduation: fine.
    assert!(on_beta(&m, &k, now, None).unwrap().beta_signed);
    // After it (beta record T5): refused.
    let e = on_beta(&m, &k, now, Some(t5)).unwrap_err();
    assert!(
        matches!(e, UpdateError::SignedBeforeSeen { signed_at, newest } if signed_at == t3 && newest == t5),
        "{e}"
    );
    m.beta_feed("0.9.8");
    assert!(on_beta(&m, &k, now, Some(t3)).unwrap().beta_signed);
}

use crate::keys::{ReleaseComment, parse_release_comment};

#[test]
fn a_hash_mismatch_is_refused() {
    let key = TestKey::new(1);
    let k = keys(&key);
    let mut m = Mock::default();
    m.release(&key, "0.2.0", &good_tar("0.2.0"));
    // Swap the archive the CDN serves for another (valid-looking) one.
    let cdn = "https://release-assets.githubusercontent.com/github-production-release-asset/1/0.2.0-batonly-0.2.0-macos-universal.tar.gz?sig=x";
    let mut evil = good_tar("0.2.0");
    evil.extend_from_slice(b"\0");
    m.ok(cdn, evil);
    let u = updater(&m, &k, "0.1.0");
    let p = u.check().unwrap().pending.unwrap();
    assert!(matches!(
        u.fetch_binary(&p),
        Err(UpdateError::HashMismatch(_))
    ));
}

#[test]
fn a_newer_release_without_this_platform_is_an_error() {
    let key = TestKey::new(1);
    let k = keys(&key);
    let mut m = Mock::default();
    m.release(&key, "0.2.0", &good_tar("0.2.0"));
    let u = Updater::new(
        &m,
        &k,
        v("0.1.0"),
        Target::LINUX_X86_64,
        Channel::Stable,
        None,
        Vec::new(),
    );
    assert!(matches!(u.check(), Err(UpdateError::BadSums(_))));
}

#[test]
fn malicious_archives_are_refused() {
    use tar::EntryType::{Directory, Link, Regular, Symlink};
    let root = "batonly-0.2.0-macos-universal";
    let file = |n: &str| format!("{root}/{n}");
    let cases: Vec<(&str, Vec<u8>)> = vec![
        (
            "traversal",
            tar_gz(&[
                (&file("../../../usr/local/bin/batonly"), Regular, BINARY),
                (&file("batonly"), Regular, BINARY),
            ]),
        ),
        (
            "absolute path",
            tar_gz(&[("/usr/local/bin/batonly", Regular, BINARY)]),
        ),
        ("nested", tar_gz(&[(&file("sub/batonly"), Regular, BINARY)])),
        ("another root", tar_gz(&[("batonly", Regular, BINARY)])),
        (
            "symlink binary",
            tar_gz(&[(&file("batonly"), Symlink, b"/bin/sh")]),
        ),
        (
            "symlink beside it",
            tar_gz(&[
                (&file("batonly"), Regular, BINARY),
                (&file("evil"), Symlink, b"/etc/passwd"),
            ]),
        ),
        ("hard link", tar_gz(&[(&file("batonly"), Link, b"/bin/sh")])),
        (
            "root not a folder",
            tar_gz(&[(root, Regular, b"x"), (&file("batonly"), Regular, BINARY)]),
        ),
        (
            "two binaries",
            tar_gz(&[
                (&file("batonly"), Regular, BINARY),
                (&file("batonly"), Regular, b"second"),
            ]),
        ),
        ("no binary", tar_gz(&[(root, Directory, b"")])),
        ("not an archive", b"hello".to_vec()),
    ];
    for (what, data) in cases {
        let e = archive::extract(&data, false, root, "batonly", MAX_BINARY);
        assert!(
            matches!(e, Err(UpdateError::BadArchive(_))),
            "{what}: {e:?}"
        );
    }
    // Too large.
    let e = archive::extract(&good_tar("0.2.0"), false, root, "batonly", 4);
    assert!(matches!(e, Err(UpdateError::BadArchive(_))), "{e:?}");

    let root = "batonly-0.2.0-windows-x86_64";
    let zips: Vec<(&str, Vec<u8>)> = vec![
        (
            "zip symlink",
            zip_of(|z| {
                z.add_symlink(
                    format!("{root}/batonly.exe"),
                    "C:/Windows/notepad.exe",
                    opts(),
                )
                .unwrap();
            }),
        ),
        (
            "zip traversal",
            zip_of(|z| {
                z.start_file(format!("{root}/../evil.exe"), opts()).unwrap();
                z.write_all(BINARY).unwrap();
                z.start_file(format!("{root}/batonly.exe"), opts()).unwrap();
                z.write_all(BINARY).unwrap();
            }),
        ),
        (
            "zip backslash",
            zip_of(|z| {
                z.start_file(format!("{root}\\batonly.exe"), opts())
                    .unwrap();
                z.write_all(BINARY).unwrap();
            }),
        ),
    ];
    for (what, data) in zips {
        let e = archive::extract(&data, true, root, "batonly.exe", MAX_BINARY);
        assert!(
            matches!(e, Err(UpdateError::BadArchive(_))),
            "{what}: {e:?}"
        );
    }
}

#[test]
fn a_signed_malicious_archive_is_still_refused() {
    // Even listed in a validly signed SHA256SUMS (a compromised build).
    let key = TestKey::new(1);
    let k = keys(&key);
    let root = "batonly-0.2.0-macos-universal";
    let evil = tar_gz(&[(
        &format!("{root}/batonly"),
        tar::EntryType::Symlink,
        b"/bin/sh",
    )]);
    let mut m = Mock::default();
    m.release(&key, "0.2.0", &evil);
    let u = updater(&m, &k, "0.1.0");
    let p = u.check().unwrap().pending.unwrap();
    assert!(matches!(
        u.fetch_binary(&p),
        Err(UpdateError::BadArchive(_))
    ));
}

// ---- hosts and limits ---------------------------------------------------

#[test]
fn a_redirect_to_another_host_is_refused() {
    let key = TestKey::new(1);
    let k = keys(&key);
    for evil in [
        "https://evil.example.com/SHA256SUMS",
        "http://release-assets.githubusercontent.com/x",
        "https://github.com/someone/else/releases/download/v0.2.0/SHA256SUMS",
        "https://github.com:8443/rehatch-ai/batonly-releases/releases/x",
        "https://user@github.com/rehatch-ai/batonly-releases/releases/x",
        "//evil.example.com/SHA256SUMS",
        "https://github.com/rehatch-ai/batonly-releases/releases/../../other/x",
    ] {
        let mut m = Mock::default();
        m.release(&key, "0.2.0", &good_tar("0.2.0"));
        m.redirect(LATEST_SUMS_URL, evil);
        let e = updater(&m, &k, "0.1.0").check().unwrap_err();
        assert!(matches!(e, UpdateError::Url { .. }), "{evil}: {e}");
        assert!(
            !m.seen.borrow().iter().any(|u| u == evil),
            "{evil} was fetched"
        );
    }
}

#[test]
fn only_github_release_urls_are_allowed() {
    check_url(LATEST_SUMS_URL, false).unwrap();
    check_url(LATEST_SIG_URL, false).unwrap();
    check_url(
        "https://release-assets.githubusercontent.com/github-production-release-asset/1/x?a=b",
        true,
    )
    .unwrap();
    // The asset host only by redirect.
    assert!(check_url("https://release-assets.githubusercontent.com/x", false).is_err());
    for bad in [
        "http://github.com/rehatch-ai/batonly-releases/releases/latest/download/SHA256SUMS",
        "https://github.com.evil.example/rehatch-ai/batonly-releases/releases/x",
        "https://api.github.com/repos/rehatch-ai/batonly-releases/releases/latest",
        "https://github.com/sammyhuang/batonly/releases/latest/download/SHA256SUMS",
        "https://github.com/rehatch-ai/batonly-releases/releases/x y",
        "ftp://github.com/rehatch-ai/batonly-releases/releases/x",
        "not a url",
    ] {
        assert!(check_url(bad, true).is_err(), "{bad}");
    }
}

#[test]
fn too_many_redirects_fail() {
    let key = TestKey::new(1);
    let k = keys(&key);
    let mut m = Mock::default();
    m.redirect(LATEST_SUMS_URL, LATEST_SUMS_URL);
    let e = updater(&m, &k, "0.1.0").check().unwrap_err();
    assert!(matches!(e, UpdateError::Network(_)), "{e}");
    assert_eq!(m.seen.borrow().len(), fetch::MAX_REDIRECTS + 1);
}

#[test]
fn oversized_downloads_fail() {
    let key = TestKey::new(1);
    let k = keys(&key);
    let big = "a".repeat(usize::try_from(MAX_SUMS).unwrap() + 1);
    let mut m = Mock::default();
    m.sums("0.2.0", &big, &key.sign(big.as_bytes(), &comment("0.2.0")));
    let e = updater(&m, &k, "0.1.0").check().unwrap_err();
    assert!(matches!(e, UpdateError::TooLarge { .. }), "{e}");
}

#[test]
fn no_release_yet_is_a_clear_error() {
    let k = keys(&TestKey::new(1));
    let m = Mock::default();
    let e = updater(&m, &k, "0.1.0").check().unwrap_err();
    assert!(
        e.to_string().contains("has a release been published yet"),
        "{e}"
    );
}

// ---- the feed host --------------------------------------------------------

fn far() -> Instant {
    Instant::now() + TIME_LIMIT
}

fn read_feed(m: &Mock, feed: Feed) -> Result<Vec<u8>, UpdateError> {
    fetch_feed(m, feed, MAX_FEED, far(), "latest-beta.json")
}

/// What the feed host does in a test: a name for the case, and its setup.
type FeedHostSetup = (&'static str, fn(&mut Mock));

fn answers(m: &mut Mock, url: &str, status: u16) {
    m.routes.insert(
        url.to_owned(),
        Response {
            status,
            location: None,
            body: Vec::new(),
        },
    );
}

/// The feed host is asked for exactly the two feed files, over `https`,
/// and is not a place a release, its `SHA256SUMS`, a signature or an
/// archive is ever asked for or redirected to.
#[test]
fn the_feed_host_is_asked_for_the_feeds_only() {
    assert_eq!(FEED_HOST, "releases.batonly.ai");
    assert_eq!(
        STABLE_FEED.urls(),
        [
            "https://releases.batonly.ai/latest.json",
            "https://github.com/rehatch-ai/batonly-releases/releases/latest/download/latest.json"
        ]
    );
    assert_eq!(FEEDS, [STABLE_FEED, BETA_FEED]);
    for feed in FEEDS {
        assert_eq!(check_feed_url(feed.url).unwrap(), feed);
        assert!(check_url(feed.url, false).is_err(), "{}", feed.url);
        assert!(check_url(feed.url, true).is_err(), "{}", feed.url);
        // The feed's file in the releases repository is an ordinary
        // release download, and not on the feed host.
        check_url(feed.github, false).unwrap();
        assert!(check_feed_url(feed.github).is_err());
    }
    for bad in [
        "http://releases.batonly.ai/latest.json",
        "http://releases.batonly.ai/latest-beta.json",
        "https://releases.batonly.ai/",
        "https://releases.batonly.ai/latest.json?x=1",
        "https://releases.batonly.ai/latest.json#x",
        "https://releases.batonly.ai/latest.json/",
        "https://releases.batonly.ai//latest.json",
        "https://releases.batonly.ai:443/latest.json",
        "https://releases.example:8443/latest.json",
        "https://user@releases.batonly.ai/latest.json",
        "https://RELEASES.batonly.ai/latest.json",
        "https://releases.batonly.ai/beta/latest.json",
        "https://releases.batonly.ai/SHA256SUMS",
        "https://releases.batonly.ai/SHA256SUMS.minisig",
        "https://releases.batonly.ai/rehatch-ai/batonly-releases/releases/download/v1.0.0/batonly-1.0.0-macos-universal.tar.gz",
        "https://x.releases.batonly.ai/latest.json",
        "https://releases.batonly.ai.evil.example/latest.json",
        "https://batonly.ai/latest.json",
    ] {
        assert!(check_feed_url(bad).is_err(), "{bad}");
        assert!(check_url(bad, false).is_err(), "{bad}");
        assert!(check_url(bad, true).is_err(), "{bad}");
    }

    // A release download can't start on the feed host, even at a feed's
    // URL: nothing is requested.
    let mut m = Mock::default();
    m.ok(BETA_FEED.url, "x");
    let e = fetch::fetch(&m, BETA_FEED.url, MAX_ARCHIVE, far(), "an archive").unwrap_err();
    assert!(matches!(e, UpdateError::Url { .. }), "{e}");
    assert!(m.seen.borrow().is_empty());
    // Nor be redirected there.
    m.redirect(LATEST_SUMS_URL, BETA_FEED.url);
    let e = fetch::fetch(&m, LATEST_SUMS_URL, MAX_SUMS, far(), "SHA256SUMS").unwrap_err();
    assert!(matches!(e, UpdateError::Url { .. }), "{e}");
    assert_eq!(*m.seen.borrow(), [LATEST_SUMS_URL]);
}

/// The real transport holds the same line by itself: on the feed host it
/// asks for a feed's URL and nothing else. (Refused before any request.)
#[test]
fn the_real_transport_refuses_other_urls_on_the_feed_host() {
    let t = HttpsTransport::new().unwrap();
    for bad in [
        "https://releases.batonly.ai/SHA256SUMS",
        "http://releases.batonly.ai/latest.json",
        "https://releases.batonly.ai/latest.json?x=1",
        "https://example.com/latest.json",
    ] {
        let e = t.get(bad, MAX_FEED, far()).unwrap_err();
        assert!(matches!(e, UpdateError::Url { .. }), "{bad}: {e}");
    }
}

/// A feed's URL on the feed host may redirect to that feed's own file in
/// the releases repository, exactly, and nowhere else; from there on,
/// GitHub's own redirects, as for any release download.
#[test]
fn the_feed_host_may_redirect_only_to_its_feed_s_file() {
    for feed in FEEDS {
        check_feed_redirect(feed.url, feed.github).unwrap();
    }
    // Not the other channel's file.
    assert!(check_feed_redirect(STABLE_FEED.url, BETA_FEED.github).is_err());
    assert!(check_feed_redirect(BETA_FEED.url, STABLE_FEED.github).is_err());
    let asset = "https://release-assets.githubusercontent.com/github-production-release-asset/1/latest.json?sig=x";
    for bad in [
        "http://github.com/rehatch-ai/batonly-releases/releases/latest/download/latest.json",
        "https://github.com/rehatch-ai/batonly-releases/releases/latest/download/latest.json?x",
        "https://github.com/rehatch-ai/batonly-releases/releases/latest/download/latest.json/",
        "https://github.com/rehatch-ai/batonly-releases/releases/latest/download/",
        "https://github.com/rehatch-ai/batonly-releases/releases/download/v9.9.9/latest.json",
        "https://github.com/sammyhuang/batonly/releases/latest/download/latest.json",
        "https://github.com/someone/batonly-releases/releases/latest/download/latest.json",
        "https://github.com:443/rehatch-ai/batonly-releases/releases/latest/download/latest.json",
        "https://GitHub.com/rehatch-ai/batonly-releases/releases/latest/download/latest.json",
        asset,
        "https://releases.batonly.ai/latest.json",
        "https://releases.batonly.ai/other.json",
        "https://example.com/latest.json",
        "/latest.json",
        "",
    ] {
        assert!(
            check_feed_redirect(STABLE_FEED.url, bad).is_err(),
            "{bad:?}"
        );
    }

    // From the releases repository's file on: where a release download
    // may go, and nowhere else (never back to the feed host).
    let tagged =
        "https://github.com/rehatch-ai/batonly-releases/releases/download/v1.2.3/latest.json";
    check_feed_redirect(STABLE_FEED.github, tagged).unwrap();
    check_feed_redirect(STABLE_FEED.github, asset).unwrap();
    check_feed_redirect(tagged, asset).unwrap();
    for from in [STABLE_FEED.github, tagged, asset] {
        for bad in [
            "https://example.com/latest.json",
            STABLE_FEED.url,
            "http://github.com/rehatch-ai/batonly-releases/releases/download/v1.2.3/latest.json",
            "https://github.com/sammyhuang/batonly/releases/download/v1.2.3/latest.json",
        ] {
            assert!(check_feed_redirect(from, bad).is_err(), "{from} -> {bad}");
        }
    }
    // From anywhere else, nowhere.
    for from in [
        "https://releases.batonly.ai/other.json",
        "http://releases.batonly.ai/latest.json",
        "https://example.com/latest.json",
        "http://127.0.0.1:8080/latest.json",
    ] {
        for to in [STABLE_FEED.github, tagged, asset] {
            assert!(check_feed_redirect(from, to).is_err(), "{from} -> {to}");
        }
    }
}

/// With the feed host redirecting, as it is set up: the feed host first,
/// then the feed's file in the releases repository, then GitHub's asset
/// host.
#[test]
fn a_feed_is_asked_for_on_the_feed_host_first_then_in_the_releases_repository() {
    let mut m = Mock::default();
    m.feed_host_redirects();
    m.beta_feed("0.9.3");
    assert_eq!(
        read_feed(&m, BETA_FEED).unwrap(),
        feed_json("0.9.3").into_bytes()
    );
    assert_eq!(
        *m.seen.borrow(),
        [BETA_FEED.url, BETA_FEED.github, BETA_FEED_CDN]
    );

    // A whole beta check through it: the release still comes from GitHub
    // only, and is still verified.
    let key = TestKey::new(1);
    let k = keys(&key);
    let mut m = Mock::default();
    m.feed_host_redirects();
    m.beta_release(&key, "0.9.3", &good_tar("0.9.3"));
    let u = beta(&m, &k, "0.9.0");
    let check = u.check().unwrap();
    assert_eq!(check.latest, v("0.9.3"));
    u.fetch_binary(&check.pending.unwrap()).unwrap();
    let seen = m.seen.borrow().clone();
    assert_eq!(seen[..2], BETA_FEED.urls());
    assert_eq!(
        seen.iter().filter(|u| u.contains(FEED_HOST)).count(),
        1,
        "{seen:?}"
    );
}

/// The signing-time rule (SC-07) applies whichever place the feed was
/// read from: a feed served by the feed host itself, naming a release
/// signed before the newest seen on the channel, is refused like the same
/// feed from the releases repository, and no archive is downloaded.
#[test]
fn the_feed_host_s_feed_is_held_to_the_newest_signing_time_seen() {
    let key = TestKey::new(1);
    let k = keys(&key);
    for served_by_host in [true, false] {
        let mut m = Mock::default();
        m.beta_release(&key, "0.9.3", &good_tar("0.9.3"));
        if served_by_host {
            m.ok(BETA_FEED.url, feed_json("0.9.3"));
        }
        let seen = |newest: u64| {
            Updater::new(
                &m,
                &k,
                v("0.9.0"),
                Target::MACOS,
                Channel::Beta,
                Some(newest),
                Vec::new(),
            )
        };
        let check = seen(SIGNED).check_at(SIGNED_NOW).unwrap();
        assert_eq!(check.latest, v("0.9.3"), "{served_by_host}");
        let e = seen(SIGNED + 1).check_at(SIGNED_NOW).unwrap_err();
        assert!(
            matches!(e, UpdateError::SignedBeforeSeen { .. }),
            "{served_by_host}: {e}"
        );
        let asked = m.seen.borrow().clone();
        assert_eq!(asked[0], BETA_FEED.url, "{served_by_host}");
        assert_eq!(
            asked.iter().any(|u| u == BETA_FEED.github),
            !served_by_host,
            "{served_by_host}: {asked:?}"
        );
        assert!(!asked.iter().any(|u| u.contains(".tar.gz")), "{asked:?}");
    }
}

/// Whatever else the feed host answers with a redirect to is never
/// requested: the feed's file in the releases repository is read instead.
#[test]
fn the_feed_host_s_redirect_is_followed_nowhere_else() {
    for elsewhere in [
        "https://example.com/latest-beta.json",
        STABLE_FEED.github,
        "https://github.com/rehatch-ai/batonly-releases/releases/download/v0.9.9/latest-beta.json",
        "https://github.com/rehatch-ai/batonly-releases/releases/download/beta/latest-beta.json?x",
        "https://release-assets.githubusercontent.com/github-production-release-asset/1/other.json",
        "http://github.com/rehatch-ai/batonly-releases/releases/download/beta/latest-beta.json",
        "https://releases.batonly.ai/other.json",
        STABLE_FEED.url,
    ] {
        let mut m = Mock::default();
        m.beta_feed("0.9.3");
        m.redirect(BETA_FEED.url, elsewhere);
        // What would be read if the redirect were followed.
        m.ok(elsewhere, feed_json("0.9.9"));
        assert_eq!(
            read_feed(&m, BETA_FEED).unwrap(),
            feed_json("0.9.3").into_bytes(),
            "{elsewhere}"
        );
        assert_eq!(
            *m.seen.borrow(),
            [BETA_FEED.url, BETA_FEED.github, BETA_FEED_CDN],
            "{elsewhere}"
        );
    }
}

/// The feed's file in the releases repository is the fallback: when the
/// feed host has no such file, fails, can't be reached or sends too much.
/// If the feed host serves the feed itself, that feed is read and GitHub
/// isn't asked.
#[test]
fn the_releases_repository_is_the_fallback_for_a_feed() {
    let setups: [FeedHostSetup; 5] = [
        ("not found", |_| {}),
        ("an error", |m| answers(m, BETA_FEED.url, 500)),
        ("no content", |m| answers(m, BETA_FEED.url, 204)),
        ("unreachable", |m| m.down.push(BETA_FEED.url.to_owned())),
        ("too large", |m| {
            m.ok(
                BETA_FEED.url,
                vec![b' '; usize::try_from(MAX_FEED).unwrap() + 1],
            );
        }),
    ];
    for (name, setup) in setups {
        let mut m = Mock::default();
        m.beta_feed("0.9.3");
        setup(&mut m);
        assert_eq!(
            read_feed(&m, BETA_FEED).unwrap(),
            feed_json("0.9.3").into_bytes(),
            "{name}"
        );
        assert_eq!(
            *m.seen.borrow(),
            [BETA_FEED.url, BETA_FEED.github, BETA_FEED_CDN],
            "{name}"
        );
    }

    let mut m = Mock::default();
    m.beta_feed("0.9.3");
    m.ok(BETA_FEED.url, feed_json("0.9.4"));
    assert_eq!(
        read_feed(&m, BETA_FEED).unwrap(),
        feed_json("0.9.4").into_bytes()
    );
    assert_eq!(*m.seen.borrow(), [BETA_FEED.url]);
}

/// Before the first release is published the feed is nowhere: the feed
/// host redirects to the releases repository, which answers `404`. The
/// check then fails exactly as it did when it asked the releases
/// repository alone, in the same words, whatever the feed host answers,
/// and the releases repository is asked once.
#[test]
fn a_feed_that_is_nowhere_fails_as_it_did_without_the_feed_host() {
    let before = fetch::fetch(
        &Mock::default(),
        BETA_FEED.github,
        MAX_FEED,
        far(),
        "latest-beta.json",
    )
    .unwrap_err()
    .to_string();
    assert_eq!(
        before,
        "latest-beta.json: not found at https://github.com/rehatch-ai/batonly-releases/releases/download/beta/latest-beta.json (has a release been published yet?)"
    );

    let k = keys(&TestKey::new(1));
    let setups: [FeedHostSetup; 4] = [
        ("redirecting, as set up", Mock::feed_host_redirects),
        ("not found there either", |_| {}),
        ("an error", |m| answers(m, BETA_FEED.url, 500)),
        ("unreachable", |m| m.down.push(BETA_FEED.url.to_owned())),
    ];
    for (name, setup) in setups {
        let mut m = Mock::default();
        setup(&mut m);
        let e = beta(&m, &k, "0.9.0").check().unwrap_err();
        assert!(matches!(e, UpdateError::Network(_)), "{name}: {e}");
        assert_eq!(e.to_string(), before, "{name}");
        assert_eq!(*m.seen.borrow(), BETA_FEED.urls(), "{name}");
    }

    // The stable channel reads no feed: the feed host is never asked, and
    // "no release yet" is what it was.
    let mut m = Mock::default();
    m.feed_host_redirects();
    let e = updater(&m, &k, "0.1.0").check().unwrap_err();
    assert!(
        e.to_string().contains("has a release been published yet"),
        "{e}"
    );
    assert_eq!(*m.seen.borrow(), [LATEST_SUMS_URL]);
}

// ---- channels (#404) ----------------------------------------------------

#[test]
fn each_channel_reads_its_own_feed_and_nothing_else() {
    assert_eq!(
        BETA_FEED.urls(),
        [
            "https://releases.batonly.ai/latest-beta.json",
            "https://github.com/rehatch-ai/batonly-releases/releases/download/beta/latest-beta.json"
        ]
    );
    // Every first request is a fixed, public URL: no query string, no
    // fragment, nothing about this install or this platform.
    for url in [BETA_FEED.github, LATEST_SUMS_URL, LATEST_SIG_URL] {
        check_url(url, false).unwrap();
        assert!(!url.contains(['?', '#', '{']), "{url}");
    }
    check_feed_url(BETA_FEED.url).unwrap();
    assert!(!BETA_FEED.url.contains(['?', '#', '{']));

    let key = TestKey::new(1);
    let k = keys(&key);
    let mut m = Mock::default();
    m.release(&key, "0.2.0", &good_tar("0.2.0"));
    m.beta_release(&key, "0.9.3", &good_tar("0.9.3"));

    // Stable never touches the beta feed or the beta release.
    let stable = updater(&m, &k, "0.1.0").check().unwrap();
    assert_eq!(
        (stable.channel, stable.latest),
        (Channel::Stable, v("0.2.0"))
    );
    assert_eq!(
        m.seen.borrow()[0],
        "https://github.com/rehatch-ai/batonly-releases/releases/latest/download/SHA256SUMS"
    );
    assert!(
        !m.seen
            .borrow()
            .iter()
            .any(|u| u.contains("beta") || u.contains("0.9.3") || u.contains(FEED_HOST))
    );

    // Beta reads the feed first, then that release's own SHA256SUMS, never
    // "latest".
    m.seen.borrow_mut().clear();
    let u = beta(&m, &k, "0.1.0");
    let check = u.check().unwrap();
    assert_eq!((check.channel, check.latest), (Channel::Beta, v("0.9.3")));
    let seen = m.seen.borrow().clone();
    // The feed host first, then the feed's file in the releases repository.
    assert_eq!(seen[..2], BETA_FEED.urls());
    assert_eq!(
        seen.iter().filter(|u| u.contains(FEED_HOST)).count(),
        1,
        "{seen:?}"
    );
    assert!(
        seen.contains(
            &"https://github.com/rehatch-ai/batonly-releases/releases/download/v0.9.3/SHA256SUMS"
                .to_owned()
        )
    );
    assert!(!seen.iter().any(|u| u.contains("/latest/")), "{seen:?}");
    let p = check.pending.unwrap();
    assert_eq!(
        p.url,
        "https://github.com/rehatch-ai/batonly-releases/releases/download/v0.9.3/batonly-0.9.3-macos-universal.tar.gz"
    );
    assert_eq!(u.fetch_binary(&p).unwrap(), BINARY);
}

/// The beta channel on Windows (#404): the feed, the beta-signed
/// `SHA256SUMS`, then the `.zip` with `batonly.exe`. And a Windows stable
/// install refuses the same beta served as "latest", before any download.
#[test]
fn windows_follows_its_channel_with_the_zip() {
    let key = TestKey::new(1);
    let k = keys(&key);
    let name = "batonly-0.9.3-windows-x86_64.zip";
    let archive = good_zip("0.9.3");
    let mut m = Mock::default();
    m.beta_release_of(&key, "0.9.3", name, &archive);

    let u = Updater::new(
        &m,
        &k,
        v("0.9.2"),
        Target::WINDOWS_X86_64,
        Channel::Beta,
        None,
        Vec::new(),
    );
    let check = u.check().unwrap();
    assert_eq!((check.channel, check.latest), (Channel::Beta, v("0.9.3")));
    let p = check.pending.unwrap();
    assert_eq!(
        p.url,
        format!("https://github.com/rehatch-ai/batonly-releases/releases/download/v0.9.3/{name}")
    );
    assert_eq!(u.fetch_binary(&p).unwrap(), BINARY);

    // The same beta-signed release served as GitHub's "latest".
    let mut m = Mock::default();
    let sums = format!("{}  {name}\n", hex(&Sha256::digest(&archive)));
    m.sums(
        "0.9.3",
        &sums,
        &key.sign(sums.as_bytes(), &beta_comment("0.9.3")),
    );
    m.asset("0.9.3", name, archive, true);
    let stable = Updater::new(
        &m,
        &k,
        v("0.8.0"),
        Target::WINDOWS_X86_64,
        Channel::Stable,
        None,
        Vec::new(),
    );
    let err = stable.check().unwrap_err();
    assert!(matches!(err, UpdateError::BetaOnStable(_)), "{err}");
    assert!(!m.seen.borrow().iter().any(|url| url.contains(".zip")));
}

/// Graduation on Windows: the beta feed names a stable release, whose
/// stable-form comment the beta channel accepts, and the `.zip` installs.
#[test]
fn windows_beta_graduates_to_stable() {
    let key = TestKey::new(1);
    let k = keys(&key);
    let name = "batonly-1.0.0-windows-x86_64.zip";
    let archive = good_zip("1.0.0");
    let sums = format!("{}  {name}\n", hex(&Sha256::digest(&archive)));
    let mut m = Mock::default();
    m.sums(
        "1.0.0",
        &sums,
        &key.sign(sums.as_bytes(), &comment("1.0.0")),
    );
    m.asset("1.0.0", name, archive, false);
    m.beta_feed("1.0.0");
    let u = Updater::new(
        &m,
        &k,
        v("0.9.7"),
        Target::WINDOWS_X86_64,
        Channel::Beta,
        None,
        Vec::new(),
    );
    let p = u.check().unwrap().pending.unwrap();
    assert_eq!(p.archive, name);
    assert_eq!(u.fetch_binary(&p).unwrap(), BINARY);
}

/// The running platform's archive: on Windows the `.zip` with
/// `batonly.exe`, elsewhere never.
#[test]
fn the_current_target_matches_the_platform() {
    let t = Target::current();
    if cfg!(all(windows, target_arch = "x86_64")) {
        assert_eq!(t.unwrap(), Target::WINDOWS_X86_64);
    } else if let Ok(t) = t {
        assert!(!t.zip && t.exe == "batonly", "{t:?}");
    }
}

#[test]
fn beta_versions_compare_as_numbers() {
    // v0.9.N tags: numeric, so 0.9.10 follows 0.9.9, and 1.0.0 follows
    // every 0.9.N.
    assert!(v("0.9.10") > v("0.9.9"));
    assert!(v("0.9.1") > v("0.9.0"));
    assert!(v("1.0.0") > v("0.9.99"));
    assert!(v("0.10.0") > v("0.9.10"));

    let key = TestKey::new(1);
    let k = keys(&key);
    let mut m = Mock::default();
    m.beta_release(&key, "0.9.10", &good_tar("0.9.10"));
    let check = beta(&m, &k, "0.9.9").check().unwrap();
    assert_eq!(check.pending.unwrap().version, v("0.9.10"));
    // The same beta again is not offered.
    assert_eq!(beta(&m, &k, "0.9.10").check().unwrap().pending, None);
}

#[test]
fn switching_channels_never_downgrades() {
    let key = TestKey::new(1);
    let k = keys(&key);
    let mut m = Mock::default();
    m.release(&key, "0.8.0", &good_tar("0.8.0"));
    m.beta_release(&key, "0.9.3", &good_tar("0.9.3"));

    // A beta build asked to follow stable while stable is older: nothing
    // is offered; it stays on 0.9.3 until stable passes it.
    let u = updater(&m, &k, "0.9.3");
    let check = u.check().unwrap();
    assert_eq!((check.channel, check.latest), (Channel::Stable, v("0.8.0")));
    assert_eq!(check.pending, None);
    assert!(!m.seen.borrow().iter().any(|u| u.contains(".tar.gz")));

    // Once stable passes it (1.0.0), it moves to stable.
    m.release(&key, "1.0.0", &good_tar("1.0.0"));
    let check = updater(&m, &k, "0.9.3").check().unwrap();
    assert_eq!(check.pending.unwrap().version, v("1.0.0"));

    // A stable build asked to follow beta while the beta is older (the
    // beta feed lags a stable release): nothing either.
    let check = beta(&m, &k, "1.0.0").check().unwrap();
    assert_eq!((check.channel, check.latest), (Channel::Beta, v("0.9.3")));
    assert_eq!(check.pending, None);
}

#[test]
fn the_beta_feed_must_agree_with_the_signed_release() {
    let key = TestKey::new(1);
    let k = keys(&key);
    let mut m = Mock::default();
    m.beta_release(&key, "0.9.3", &good_tar("0.9.3"));
    // The feed names 0.9.4, but v0.9.4's signed SHA256SUMS says 0.9.3 (a
    // copied release): refused, whatever the signature says.
    let sums = format!(
        "{}  batonly-0.9.3-macos-universal.tar.gz\n",
        hex(&Sha256::digest(good_tar("0.9.3")))
    );
    m.asset("0.9.4", "SHA256SUMS", sums.clone(), false);
    m.asset(
        "0.9.4",
        "SHA256SUMS.minisig",
        key.sign(sums.as_bytes(), &beta_comment("0.9.3")),
        false,
    );
    m.beta_feed("0.9.4");
    let e = beta(&m, &k, "0.9.0").check().unwrap_err();
    assert!(matches!(e, UpdateError::BadFeed(_)), "{e}");

    // The pointed-at release must still be signed by a trusted key.
    let other = TestKey::new(2);
    let mut m = Mock::default();
    m.beta_release(&other, "0.9.5", &good_tar("0.9.5"));
    let e = beta(&m, &k, "0.9.0").check().unwrap_err();
    assert!(matches!(e, UpdateError::KeyUnknown { .. }), "{e}");
}

#[test]
fn the_beta_feed_parses_strictly() {
    assert_eq!(
        feed_version(br#"{"version":"0.9.3","platforms":{}}"#).unwrap(),
        v("0.9.3")
    );
    for bad in [
        &b""[..],
        b"not json",
        b"[]",
        br#"{"platforms":{}}"#,
        br#"{"version":3}"#,
        br#"{"version":"v0.9.3"}"#,
        br#"{"version":"0.9.3-beta.1"}"#,
        br#"{"version":"0.9"}"#,
    ] {
        let e = feed_version(bad).unwrap_err();
        assert!(matches!(e, UpdateError::BadFeed(_)), "{e}");
    }
    // An oversized feed is refused before parsing.
    let mut m = Mock::default();
    m.ok(
        BETA_FEED.github,
        vec![b' '; usize::try_from(MAX_FEED).unwrap() + 1],
    );
    let k = keys(&TestKey::new(1));
    let e = beta(&m, &k, "0.9.0").check().unwrap_err();
    assert!(matches!(e, UpdateError::TooLarge { .. }), "{e}");
}

#[test]
fn channels_parse_exactly() {
    assert_eq!(Channel::parse("stable").unwrap(), Channel::Stable);
    assert_eq!(Channel::parse("beta").unwrap(), Channel::Beta);
    for bad in ["", "Beta", "nightly", " beta"] {
        assert!(matches!(
            Channel::parse(bad),
            Err(UpdateError::BadChannel(_))
        ));
    }
    assert_eq!(Channel::Beta.to_string(), "beta");
    // Built without BATONLY_UPDATE_CHANNEL (or with `stable`), the default
    // is stable; built with `beta`, beta.
    let expected = match option_env!("BATONLY_UPDATE_CHANNEL") {
        Some("beta") => Channel::Beta,
        _ => Channel::Stable,
    };
    assert_eq!(Channel::BUILT, expected);
}

// ---- formats ------------------------------------------------------------

#[test]
fn versions_parse_strictly() {
    assert_eq!(v("1.22.333").to_string(), "1.22.333");
    for bad in [
        "",
        "1",
        "1.2",
        "1.2.3.4",
        "v1.2.3",
        "1.2.3-rc1",
        "01.2.3",
        "1.2.+3",
        "1..3",
    ] {
        assert!(Version::parse(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn sha256sums_parse_strictly() {
    let h = "a".repeat(64);
    let ok = format!("{h}  batonly-0.2.0-linux-x86_64.tar.gz\n{h}  Batonly_0.2.0_amd64.deb\n");
    assert_eq!(sums::parse(ok.as_bytes()).unwrap().len(), 2);
    for bad in [
        format!("{h}  a.tar.gz"),                  // no final newline
        format!("{h}  a.tar.gz\r\n"),              // \r
        format!("{h} a.tar.gz\n"),                 // one space
        format!("{h}  ../a.tar.gz\n"),             // a path
        format!("{h}  .hidden\n"),                 // hidden
        format!("{h}  a.tar.gz\n{h}  a.tar.gz\n"), // twice
        format!("{}  a.tar.gz\n", "A".repeat(64)), // upper case
        "\n".to_owned(),                           // empty
    ] {
        assert!(sums::parse(bad.as_bytes()).is_err(), "{bad:?}");
    }
}

// ---- installing ---------------------------------------------------------

#[test]
fn install_swaps_the_binary_and_keeps_the_old_one() {
    for (name, aside) in [("batonly", false), ("batonly", true), ("batonly.exe", true)] {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join(name);
        std::fs::write(&exe, b"old").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o750)).unwrap();
        }
        // A backup from an earlier update is replaced.
        std::fs::write(install::backup_path(&exe), b"older").unwrap();

        let mut checked = None;
        let done = install::install_with(
            &exe,
            BINARY,
            |p| {
                checked = Some(std::fs::read(p).unwrap());
                Ok(())
            },
            aside,
        )
        .unwrap();
        assert_eq!(checked.as_deref(), Some(BINARY));
        assert_eq!(std::fs::read(&exe).unwrap(), BINARY);
        assert_eq!(std::fs::read(&done.backup).unwrap(), b"old");
        let want = if name == "batonly" {
            "batonly.old"
        } else {
            "batonly.old.exe"
        };
        assert_eq!(done.backup, dir.path().join(want));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&exe).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o750, "{name} {aside}");
        }
        // Nothing else is left behind.
        let mut names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        assert_eq!(names.len(), 2, "{names:?}");
    }
}

#[test]
fn a_failed_check_leaves_the_old_binary() {
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("batonly");
    std::fs::write(&exe, b"old").unwrap();
    for aside in [false, true] {
        let e = install::install_with(&exe, BINARY, |_| Err("wrong version".into()), aside);
        assert!(matches!(e, Err(UpdateError::Install(_))));
        assert_eq!(std::fs::read(&exe).unwrap(), b"old");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}

#[cfg(unix)]
#[test]
fn the_temporary_binary_is_never_writable_by_others_under_umask_000() {
    use rustix::fs::Mode;
    use std::os::unix::fs::PermissionsExt as _;
    let mode_of = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o7777;

    let old = rustix::process::umask(Mode::empty());
    let result = std::panic::catch_unwind(|| {
        let dir = tempfile::tempdir().unwrap();

        // At creation, before a byte is written.
        let probe = dir.path().join("probe");
        let f = install::create_private(&probe).unwrap();
        assert_eq!(mode_of(&probe), 0o700);
        drop(f);
        // create_new: an existing file (or a planted symlink) is refused.
        assert!(install::create_private(&probe).is_err());
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(dir.path().join("target"), &link).unwrap();
        assert!(install::create_private(&link).is_err());
        assert!(!dir.path().join("target").exists());

        // Through a whole install: at the check, the file already has the
        // old binary's mode, and no group or world write bit.
        let exe = dir.path().join("batonly");
        std::fs::write(&exe, b"old").unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut seen = None;
        for aside in [false, true] {
            install::install_with(
                &exe,
                BINARY,
                |p| {
                    seen = Some(mode_of(p));
                    Ok(())
                },
                aside,
            )
            .unwrap();
            assert_eq!(seen, Some(0o755));
            assert_eq!(mode_of(&exe), 0o755);
        }
    });
    rustix::process::umask(old);
    if let Err(e) = result {
        std::panic::resume_unwind(e);
    }
}

#[cfg(unix)]
#[test]
fn a_symlink_planted_at_the_backup_is_not_written_through() {
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("batonly");
    std::fs::write(&exe, b"old").unwrap();
    let victim = dir.path().join("victim");
    std::fs::write(&victim, b"precious").unwrap();
    std::os::unix::fs::symlink(&victim, install::backup_path(&exe)).unwrap();

    let done = install::install_with(&exe, BINARY, |_| Ok(()), false).unwrap();
    assert_eq!(std::fs::read(&victim).unwrap(), b"precious");
    let meta = std::fs::symlink_metadata(&done.backup).unwrap();
    assert!(meta.file_type().is_file(), "the backup is a regular file");
    assert_eq!(std::fs::read(&done.backup).unwrap(), b"old");
    assert_eq!(std::fs::read(&exe).unwrap(), BINARY);
}

/// On Windows, [`install`] itself (not just `install_with`) takes the
/// rename-aside path: `batonly.exe` is replaced, the old one kept as
/// `batonly.old.exe` (a hard link is never made there), and a backup left
/// by an earlier update is replaced.
#[cfg(windows)]
#[test]
fn windows_install_renames_the_old_exe_aside() {
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("batonly.exe");
    std::fs::write(&exe, b"old").unwrap();
    std::fs::write(dir.path().join("batonly.old.exe"), b"older").unwrap();
    let done = install::install(&exe, BINARY, |p| {
        assert!(p.to_string_lossy().ends_with(".exe"), "{}", p.display());
        Ok(())
    })
    .unwrap();
    assert_eq!(done.backup, dir.path().join("batonly.old.exe"));
    assert_eq!(std::fs::read(&exe).unwrap(), BINARY);
    assert_eq!(std::fs::read(&done.backup).unwrap(), b"old");
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
}

#[cfg(unix)]
#[test]
fn install_refuses_a_symlink() {
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("real");
    std::fs::write(&real, b"old").unwrap();
    let link = dir.path().join("batonly");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    assert!(install::install(&link, BINARY, |_| Ok(())).is_err());
    assert_eq!(std::fs::read(&real).unwrap(), b"old");
}

/// The command line's requests name the updater, not the version: the
/// same for every install.
#[test]
fn the_user_agent_is_fixed() {
    assert_eq!(fetch::USER_AGENT, "batonly-cli-updater");
    assert!(!fetch::USER_AGENT.contains('/'));
}

/// `build.rs`'s key-file rules (#263), as a plain function.
#[path = "../build_keys.rs"]
mod build_keys;

#[test]
fn build_rs_embeds_one_key_per_file_and_never_a_retired_one() {
    use build_keys::embedded_keys;
    let a = "untrusted comment: a\nRWQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n";
    let b = "untrusted comment: b\nRWQBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
    let c = "untrusted comment: c\nRWQCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC\n";
    // Current and standby, a retired key that is neither: both embedded,
    // a missing final newline added.
    let keys = embedded_keys(&[("minisign.pub", a), ("minisign-next.pub", b)], Some(c)).unwrap();
    assert_eq!(keys, format!("{a}{b}\n"));
    assert_eq!(embedded_keys(&[], None).unwrap(), "");
    // A retired key that is embedded stops the build, whichever file.
    for embedded in [a, b] {
        let retired = format!("{c}{embedded}");
        let err = embedded_keys(
            &[("minisign.pub", a), ("minisign-next.pub", b)],
            Some(&retired),
        )
        .unwrap_err();
        assert!(err.contains("a retired key is never embedded"), "{err}");
    }
    // Exactly one key per embedded file.
    let two = format!("{a}{c}");
    let err = embedded_keys(&[("minisign.pub", &two)], None).unwrap_err();
    assert!(
        err.contains("minisign.pub must hold exactly one key, it holds 2"),
        "{err}"
    );
    let err = embedded_keys(&[("minisign-next.pub", "untrusted comment: x\n")], None).unwrap_err();
    assert!(err.contains("it holds 0"), "{err}");
}

// ---- key rotation: the key floor (#263 task 4) ---------------------------

/// The embedded set `{current, standby}`, in `build.rs`'s order.
fn key_set(current: &TestKey, standby: &TestKey) -> ReleaseKeys {
    ReleaseKeys::parse(&format!("{}{}", current.public(), standby.public())).unwrap()
}

fn id(k: &TestKey) -> KeyId {
    keys(k).current()
}

/// The rule `verify_release` applies to the key a signature names, on its
/// own (the desktop app applies it before the download): retired first,
/// then not embedded; the standby key retires the current one unless it is
/// retired already. And each key's `minisign.pub` file, as embedded.
#[test]
fn the_signer_rule_and_the_key_files() {
    let (cur, next, other) = (TestKey::new(1), TestKey::new(2), TestKey::new(3));
    let set = key_set(&cur, &next);
    assert_eq!(set.trusted_signer(id(&cur), &[]).unwrap(), None);
    assert_eq!(
        set.trusted_signer(id(&next), &[]).unwrap(),
        Some(KeyChange {
            retired: id(&cur),
            trusted: id(&next)
        })
    );
    assert_eq!(set.trusted_signer(id(&next), &[id(&cur)]).unwrap(), None);
    assert!(matches!(
        set.trusted_signer(id(&cur), &[id(&cur)]),
        Err(UpdateError::RetiredKey(seen)) if seen == id(&cur)
    ));
    // Retired wins even for a key this build doesn't embed.
    assert!(matches!(
        set.trusted_signer(id(&other), &[id(&other)]),
        Err(UpdateError::RetiredKey(_))
    ));
    assert!(matches!(
        set.trusted_signer(id(&other), &[]),
        Err(UpdateError::KeyUnknown { signer, .. }) if signer == id(&other)
    ));

    assert_eq!(set.public_key_file(id(&cur)), Some(cur.public().as_str()));
    assert_eq!(set.public_key_file(id(&next)), Some(next.public().as_str()));
    assert_eq!(set.public_key_file(id(&other)), None);
    // A file is one key: it parses back to that key alone.
    let back = ReleaseKeys::parse(set.public_key_file(id(&next)).unwrap()).unwrap();
    assert_eq!(back.ids(), vec![id(&next)]);
}

impl Mock {
    /// [`Mock::release`] signed at `signed_at`.
    fn release_at(&mut self, key: &TestKey, version: &str, archive: &[u8], signed_at: u64) {
        let name = format!("batonly-{version}-macos-universal.tar.gz");
        let sums = format!("{}  {name}\n", hex(&Sha256::digest(archive)));
        self.sums(
            version,
            &sums,
            &key.sign(sums.as_bytes(), &comment_at(version, signed_at)),
        );
        self.asset(version, &name, archive, false);
    }
}

fn floor_updater<'a>(
    m: &'a Mock,
    k: &'a ReleaseKeys,
    current: &str,
    retired: &[KeyId],
) -> Updater<'a, Mock> {
    Updater::new(
        m,
        k,
        v(current),
        Target::MACOS,
        Channel::Stable,
        None,
        retired.to_vec(),
    )
}

fn fetched_archive(m: &Mock) -> bool {
    m.seen.borrow().iter().any(|u| u.contains(".tar.gz"))
}

#[test]
fn key_ids_print_as_minisign_does() {
    let k = keys(&TestKey::new(9));
    // The ID bytes [9, 1, ..., 7], little-endian, as minisign and
    // `keyset.py key-id` print them.
    assert_eq!(k.current().to_string(), "0706050403020109");
    assert_eq!(format!("{:?}", k.current()), "KeyId(0706050403020109)");
    assert_eq!(KeyId::parse("0706050403020109"), Some(k.current()));
    assert_eq!(k.standby(), None);
    for bad in [
        "0706050403020I09",
        "070605040302010",
        "07060504030201090",
        "0706050403020a09",
        "",
    ] {
        assert_eq!(KeyId::parse(bad), None, "{bad}");
    }
}

#[test]
fn the_embedded_set_is_current_then_standby() {
    let (key_a, key_b, key_c) = (TestKey::new(1), TestKey::new(2), TestKey::new(3));
    let k = key_set(&key_a, &key_b);
    assert_eq!((k.current(), k.standby()), (id(&key_a), Some(id(&key_b))));
    assert_eq!(k.ids(), vec![id(&key_a), id(&key_b)]);
    // Roles are by position, so a third key or a repeated one is refused.
    let three = format!("{}{}{}", key_a.public(), key_b.public(), key_c.public());
    assert!(matches!(
        ReleaseKeys::parse(&three),
        Err(UpdateError::BadKey(_))
    ));
    let twice = format!("{}{}", key_a.public(), key_a.public());
    assert!(matches!(
        ReleaseKeys::parse(&twice),
        Err(UpdateError::BadKey(_))
    ));
}

/// Planned rotation, step 2 signed by the old key: a release signed by the
/// current key is taken and moves nothing.
#[test]
fn a_release_signed_by_the_current_key_moves_nothing() {
    let (key_a, key_b) = (TestKey::new(1), TestKey::new(2));
    let k = key_set(&key_a, &key_b);
    let mut m = Mock::default();
    m.release(&key_a, "0.2.0", &good_tar("0.2.0"));
    let check = floor_updater(&m, &k, "0.1.0", &[]).check().unwrap();
    assert_eq!(check.signed_by, id(&key_a));
    assert_eq!(check.key_change, None);
    assert!(check.pending.is_some());
}

/// Planned rotation signed by the standby, and the emergency release: the
/// standby's signature is taken and retires the current key.
#[test]
fn a_release_signed_by_the_standby_retires_the_current_key() {
    let (key_a, key_b) = (TestKey::new(1), TestKey::new(2));
    let k = key_set(&key_a, &key_b);
    let mut m = Mock::default();
    m.release(&key_b, "0.2.0", &good_tar("0.2.0"));
    let check = floor_updater(&m, &k, "0.1.0", &[]).check().unwrap();
    assert_eq!(check.signed_by, id(&key_b));
    assert_eq!(
        check.key_change,
        Some(KeyChange {
            retired: id(&key_a),
            trusted: id(&key_b),
        })
    );
    assert!(check.pending.is_some());
    // Already recorded: taken, nothing new to record.
    let again = floor_updater(&m, &k, "0.1.0", &[id(&key_a)])
        .check()
        .unwrap();
    assert_eq!(again.key_change, None);
    // Also when the release is "up to date": the floor moves on what was
    // verified, not on what is installed.
    let current = floor_updater(&m, &k, "0.2.0", &[]).check().unwrap();
    assert_eq!(current.pending, None);
    assert!(current.key_change.is_some());
}

/// The old key signs a newer release, signed later than anything seen:
/// once the floor is set it is refused, on both channels, and nothing is
/// downloaded.
#[test]
fn after_the_floor_the_old_key_is_refused_even_signed_later() {
    let (key_a, key_b) = (TestKey::new(1), TestKey::new(2));
    let k = key_set(&key_a, &key_b);
    let mut m = Mock::default();
    m.release_at(&key_a, "0.3.0", &good_tar("0.3.0"), SIGNED + 3600);
    let e = floor_updater(&m, &k, "0.2.0", &[id(&key_a)])
        .check_at(SIGNED_NOW)
        .unwrap_err();
    assert!(
        matches!(e, UpdateError::RetiredKey(r) if r == id(&key_a)),
        "{e}"
    );
    assert_eq!(e.code(), Some("update_key_retired"));
    let text = e.to_string();
    assert!(text.contains("names a retired key"), "{text}");
    assert!(text.contains("Don't install it by hand"), "{text}");
    assert!(!text.contains("fingerprint"), "{text}");
    assert!(text.contains(&id(&key_a).to_string()), "{text}");
    assert!(!fetched_archive(&m));
    // Without the floor the same release is taken: the floor is what
    // refuses it (R18: the race before a client sees the standby).
    assert!(
        floor_updater(&m, &k, "0.2.0", &[])
            .check_at(SIGNED_NOW)
            .unwrap()
            .pending
            .is_some()
    );

    // The floor isn't per channel: a beta signed by the old key is refused.
    let mut m = Mock::default();
    m.beta_release(&key_a, "0.3.0", &good_tar("0.3.0"));
    let e = Updater::new(
        &m,
        &k,
        v("0.2.0"),
        Target::MACOS,
        Channel::Beta,
        None,
        vec![id(&key_a)],
    )
    .check_at(SIGNED_NOW)
    .unwrap_err();
    assert!(matches!(e, UpdateError::RetiredKey(_)), "{e}");
}

/// Emergency rotation end to end: A (current) is believed compromised; B
/// signs a release that embeds `{B, C}`.
#[test]
fn the_emergency_release_is_taken_and_the_old_key_stays_refused() {
    let (key_a, key_b, key_c) = (TestKey::new(1), TestKey::new(2), TestKey::new(3));
    let old_build = key_set(&key_a, &key_b);
    let mut m = Mock::default();
    m.release(&key_b, "0.3.0", &good_tar("0.3.0"));
    let check = floor_updater(&m, &old_build, "0.2.0", &[])
        .check_at(SIGNED_NOW)
        .unwrap();
    let change = check.key_change.unwrap();
    assert_eq!((change.retired, change.trusted), (id(&key_a), id(&key_b)));

    // The new build embeds {B, C}. A release signed by A afterwards: named
    // as retired from the record, though A is no longer embedded.
    let new_build = key_set(&key_b, &key_c);
    let mut m = Mock::default();
    m.release_at(&key_a, "0.4.0", &good_tar("0.4.0"), SIGNED + 3600);
    let e = floor_updater(&m, &new_build, "0.3.0", &[id(&key_a)])
        .check_at(SIGNED_NOW)
        .unwrap_err();
    assert!(matches!(e, UpdateError::RetiredKey(_)), "{e}");
    // With the record lost: still refused, as a key it doesn't know.
    let e = floor_updater(&m, &new_build, "0.3.0", &[])
        .check_at(SIGNED_NOW)
        .unwrap_err();
    assert!(matches!(e, UpdateError::KeyUnknown { .. }), "{e}");
    assert!(!fetched_archive(&m));

    // The next rotation: C signs, B is retired; A in the record is harmless.
    let mut m = Mock::default();
    m.release(&key_c, "0.5.0", &good_tar("0.5.0"));
    let check = floor_updater(&m, &new_build, "0.3.0", &[id(&key_a)])
        .check_at(SIGNED_NOW)
        .unwrap();
    assert_eq!(
        check.key_change,
        Some(KeyChange {
            retired: id(&key_b),
            trusted: id(&key_c),
        })
    );
}

/// A client that missed a rotation (it trusts neither key of the release)
/// is told to reinstall, with the key IDs to compare.
#[test]
fn a_client_that_missed_a_rotation_is_told_to_reinstall() {
    let (key_a, key_b, key_c) = (TestKey::new(1), TestKey::new(2), TestKey::new(3));
    let k = key_set(&key_a, &key_b);
    let mut m = Mock::default();
    m.release(&key_c, "0.9.0", &good_tar("0.9.0"));
    let e = floor_updater(&m, &k, "0.2.0", &[])
        .check_at(SIGNED_NOW)
        .unwrap_err();
    assert!(
        matches!(&e, UpdateError::KeyUnknown { signer, .. } if *signer == id(&key_c)),
        "{e}"
    );
    assert_eq!(e.code(), Some("update_key_unknown"));
    let text = e.to_string();
    for want in [
        format!("key ID {}", id(&key_c)),
        format!("{} (current) and {} (standby)", id(&key_a), id(&key_b)),
        "reinstall".to_owned(),
        "https://github.com/rehatch-ai/batonly-releases/releases".to_owned(),
        "https://batonly.ai".to_owned(),
        "minisign -Vm SHA256SUMS -P <key>".to_owned(),
        "sha256sum -c SHA256SUMS --ignore-missing".to_owned(),
    ] {
        assert!(text.contains(&want), "{want:?} in {text}");
    }
    assert!(!fetched_archive(&m));
    // Other errors have no code of their own.
    assert_eq!(UpdateError::NoKey.code(), None);
}

/// A build installed by hand that is older than the record (it still
/// embeds keys the record has retired) refuses both.
#[test]
fn an_older_build_refuses_keys_a_newer_one_retired() {
    let (key_a, key_b) = (TestKey::new(1), TestKey::new(2));
    let k = key_set(&key_a, &key_b);
    for signer in [&key_a, &key_b] {
        let mut m = Mock::default();
        m.release(signer, "0.9.0", &good_tar("0.9.0"));
        let e = floor_updater(&m, &k, "0.2.0", &[id(&key_a), id(&key_b)])
            .check_at(SIGNED_NOW)
            .unwrap_err();
        assert!(matches!(e, UpdateError::RetiredKey(_)), "{e}");
    }
}

/// A signature that only names the standby's key ID, made by another key,
/// fails and retires nothing.
#[test]
fn a_signature_naming_the_standby_s_id_must_still_verify() {
    let (key_a, key_b) = (TestKey::new(1), TestKey::new(2));
    let k = key_set(&key_a, &key_b);
    let pretender = TestKey {
        sk: ed25519_dalek::SigningKey::from_bytes(&[99; 32]),
        id: key_b.id,
    };
    let mut m = Mock::default();
    m.release(&pretender, "0.9.0", &good_tar("0.9.0"));
    let e = floor_updater(&m, &k, "0.2.0", &[])
        .check_at(SIGNED_NOW)
        .unwrap_err();
    assert!(matches!(e, UpdateError::BadSignature(_)), "{e}");
}

/// The same rule without the updater, for the desktop app (task 5).
#[test]
fn verify_release_reports_the_signer_and_the_change() {
    let (key_a, key_b) = (TestKey::new(1), TestKey::new(2));
    let k = key_set(&key_a, &key_b);
    let data = b"package";
    let sig = key_b.sign(data, "a comment");
    let ok = k.verify_release(data, sig.as_bytes(), &[]).unwrap();
    assert_eq!(ok.comment, "a comment");
    assert_eq!(ok.signer, id(&key_b));
    assert_eq!(ok.key_change.map(|c| c.retired), Some(id(&key_a)));
    let old = key_a.sign(data, "a comment");
    assert!(matches!(
        k.verify_release(data, old.as_bytes(), &[id(&key_a)]),
        Err(UpdateError::RetiredKey(_))
    ));
}

/// Review F1: the old key serves a release dated a day ahead (allowed by
/// [`MAX_CLOCK_SKEW`]), which the client records; the genuine emergency
/// release from the standby, dated now, is then refused as signed before
/// it. The standby's verified signature still proves the rotation: the
/// refusal carries the key change, so the caller retires the old key, and
/// the old key's next release is refused.
#[test]
fn a_refused_standby_release_still_retires_the_old_key() {
    let (key_a, key_b) = (TestKey::new(1), TestKey::new(2));
    let k = key_set(&key_a, &key_b);
    let ahead = SIGNED_NOW + 86_400;
    let mut m = Mock::default();
    m.release_at(&key_a, "0.3.0", &good_tar("0.3.0"), ahead);
    let first = Updater::new(
        &m,
        &k,
        v("0.2.0"),
        Target::MACOS,
        Channel::Stable,
        None,
        Vec::new(),
    )
    .check_at(SIGNED_NOW)
    .unwrap();
    assert_eq!(first.signed_at, ahead);

    let mut m = Mock::default();
    m.release_at(&key_b, "0.3.1", &good_tar("0.3.1"), SIGNED_NOW);
    let e = Updater::new(
        &m,
        &k,
        v("0.2.0"),
        Target::MACOS,
        Channel::Stable,
        Some(ahead),
        Vec::new(),
    )
    .check_at(SIGNED_NOW)
    .unwrap_err();
    assert_eq!(
        e.key_change(),
        Some(KeyChange {
            retired: id(&key_a),
            trusted: id(&key_b),
        })
    );
    assert!(
        matches!(e.refusal(), UpdateError::SignedBeforeSeen { .. }),
        "{e}"
    );
    // The message is the refusal's; the release isn't taken.
    assert!(e.to_string().contains("before the newest release"), "{e}");
    assert_eq!(e.code(), None);
    assert!(!fetched_archive(&m));

    // Recorded: the old key's next release, dated later still, is refused.
    let mut m = Mock::default();
    m.release_at(&key_a, "0.4.0", &good_tar("0.4.0"), ahead + 1);
    let e = Updater::new(
        &m,
        &k,
        v("0.2.0"),
        Target::MACOS,
        Channel::Stable,
        Some(ahead),
        vec![id(&key_a)],
    )
    .check_at(ahead)
    .unwrap_err();
    assert!(matches!(e, UpdateError::RetiredKey(_)), "{e}");
    assert_eq!(e.key_change(), None);

    // A refusal after a signature by the current key carries nothing.
    let mut m = Mock::default();
    m.release_at(&key_a, "0.3.1", &good_tar("0.3.1"), SIGNED_NOW);
    let e = Updater::new(
        &m,
        &k,
        v("0.2.0"),
        Target::MACOS,
        Channel::Stable,
        Some(ahead),
        Vec::new(),
    )
    .check_at(SIGNED_NOW)
    .unwrap_err();
    assert!(matches!(e, UpdateError::SignedBeforeSeen { .. }), "{e}");
    assert_eq!(e.key_change(), None);
}

/// A legacy (`Ed`, not prehashed) signature is refused, even by the right
/// key: only minisign's default prehashed signatures are taken.
#[test]
fn a_legacy_signature_is_refused() {
    let key = TestKey::new(1);
    let k = keys(&key);
    let data = b"SHA256SUMS";
    let comment = comment("0.2.0");
    let sig = key.sk.sign(data).to_bytes();
    let mut line = b"Ed".to_vec();
    line.extend_from_slice(&key.id);
    line.extend_from_slice(&sig);
    let mut global = sig.to_vec();
    global.extend_from_slice(comment.as_bytes());
    let gsig = key.sk.sign(&global).to_bytes();
    let file = format!(
        "untrusted comment: legacy\n{}\ntrusted comment: {comment}\n{}\n",
        b64(&line),
        b64(&gsig)
    );
    let e = k.verify_release(data, file.as_bytes(), &[]).unwrap_err();
    assert!(matches!(e, UpdateError::BadSignature(_)), "{e}");
    // The same release prehashed is taken.
    let good = key.sign(data, &comment);
    assert!(k.verify_release(data, good.as_bytes(), &[]).is_ok());
}

/// The key-rotation drill, client half (#263 task 6, #207), in the order of
/// docs/security/key-rotation-runbook.md and with throwaway keys only. One
/// client carries its record (retired keys, newest signing time) from step
/// to step, as `update-seen.json` does. The release side of the same drill
/// is `scripts/release/test_release_rotation_drill.py`.
#[test]
fn the_rotation_drill_end_to_end() {
    let (key_a, key_b, key_c) = (TestKey::new(1), TestKey::new(2), TestKey::new(3));
    let build_n = key_set(&key_a, &key_b);
    let mut retired: Vec<KeyId> = Vec::new();
    let mut newest: Option<u64> = None;
    let check = |m: &Mock, k: &ReleaseKeys, from: &str, retired: &[KeyId], newest: Option<u64>| {
        Updater::new(
            m,
            k,
            v(from),
            Target::MACOS,
            Channel::Stable,
            newest,
            retired.to_vec(),
        )
        .check_at(SIGNED_NOW)
    };

    // 1. Release N is signed by A: taken, no key message, the record is empty.
    let mut m = Mock::default();
    m.release_at(&key_a, "0.2.0", &good_tar("0.2.0"), SIGNED);
    let c = check(&m, &build_n, "0.1.0", &retired, newest).unwrap();
    assert_eq!((c.signed_by, c.key_change), (id(&key_a), None));
    newest = Some(c.signed_at);
    assert_eq!(retired, Vec::<KeyId>::new());

    // 2. Planned rotation: release N+1 is signed by B, later. Taken, and the
    // client now records A as retired.
    let mut m = Mock::default();
    m.release_at(&key_b, "0.3.0", &good_tar("0.3.0"), SIGNED + 100);
    let c = check(&m, &build_n, "0.2.0", &retired, newest).unwrap();
    assert_eq!(c.signed_by, id(&key_b));
    let change = c.key_change.expect("the change is reported once");
    assert_eq!((change.retired, change.trusted), (id(&key_a), id(&key_b)));
    retired.push(change.retired);
    newest = Some(c.signed_at);

    // 3. Retire: a release signed by A again, even dated later, is refused
    // with update_key_retired, and nothing is downloaded.
    let mut m = Mock::default();
    m.release_at(&key_a, "0.3.1", &good_tar("0.3.1"), SIGNED + 200);
    let e = check(&m, &build_n, "0.3.0", &retired, newest).unwrap_err();
    assert_eq!(e.code(), Some("update_key_retired"), "{e}");
    assert!(!fetched_archive(&m));

    // 4. Replay: B signed an older time than the newest seen: refused, and
    // not recorded (the record only moves forward).
    let mut m = Mock::default();
    m.release_at(&key_b, "0.3.1", &good_tar("0.3.1"), SIGNED + 99);
    let e = check(&m, &build_n, "0.3.0", &retired, newest).unwrap_err();
    assert!(matches!(e, UpdateError::SignedBeforeSeen { .. }), "{e}");
    assert_eq!(e.code(), None);
    assert!(!fetched_archive(&m));
    // The same time as the newest seen is fine.
    let mut m = Mock::default();
    m.release_at(&key_b, "0.3.1", &good_tar("0.3.1"), SIGNED + 100);
    assert!(
        check(&m, &build_n, "0.3.0", &retired, newest)
            .unwrap()
            .pending
            .is_some()
    );

    // 5. The updated build embeds {B, C}. It refuses A (now only a key it
    // doesn't know), with the record or without it, and takes B and later C.
    let build_n1 = key_set(&key_b, &key_c);
    let mut m = Mock::default();
    m.release_at(&key_a, "0.4.0", &good_tar("0.4.0"), SIGNED + 300);
    let e = check(&m, &build_n1, "0.3.0", &retired, newest).unwrap_err();
    assert_eq!(e.code(), Some("update_key_retired"), "{e}");
    let e = check(&m, &build_n1, "0.3.0", &[], newest).unwrap_err();
    assert_eq!(e.code(), Some("update_key_unknown"), "{e}");
    let mut m = Mock::default();
    m.release_at(&key_b, "0.4.0", &good_tar("0.4.0"), SIGNED + 300);
    let c = check(&m, &build_n1, "0.3.0", &retired, newest).unwrap();
    assert_eq!((c.signed_by, c.key_change), (id(&key_b), None));

    // 6. Missed rotation: a build that never left {A, B} meets a release
    // signed by C (two generations on): update_key_unknown, reinstall text.
    let mut m = Mock::default();
    m.release_at(&key_c, "0.9.0", &good_tar("0.9.0"), SIGNED + 400);
    let e = check(&m, &build_n, "0.2.0", &[], None).unwrap_err();
    assert_eq!(e.code(), Some("update_key_unknown"), "{e}");
    assert!(e.to_string().contains("reinstall"), "{e}");

    // 7. The record is lost (update-seen.json deleted): a build that still
    // embeds A takes an A-signed release once more (documented), but a build
    // without A refuses it.
    let mut m = Mock::default();
    m.release_at(&key_a, "0.3.5", &good_tar("0.3.5"), SIGNED + 500);
    assert!(
        check(&m, &build_n, "0.3.0", &[], None)
            .unwrap()
            .pending
            .is_some()
    );
    assert!(check(&m, &build_n1, "0.3.0", &[], None).is_err());
}
