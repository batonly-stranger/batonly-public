//! The program's Windows version resource, as the bytes of a `.res` file
//! (#1316): taskbar settings and Task Manager name a program by its
//! `FileDescription`, so the icon is listed as "Batonly sharing" and not by its
//! file name.
//!
//! Plain Rust, no crate and no resource compiler: `build.rs` includes this
//! file, writes the bytes to `OUT_DIR` and hands them to `link.exe` (MSVC
//! only); the crate's tests read them back. The same input always gives the
//! same bytes, so the build stays repeatable.

/// The strings of the resource (US English, Unicode).
pub const FILE_DESCRIPTION: &str = "Batonly sharing";
pub const PRODUCT_NAME: &str = "Batonly";

/// The four parts of a `major.minor.patch` version (the fourth is 0); a part
/// that is not a number up to 65535, or a missing one, is 0. A pre-release
/// or build suffix is left out.
#[must_use]
pub fn version_parts(version: &str) -> [u16; 4] {
    let core = version.split(['-', '+']).next().unwrap_or("");
    let mut parts = [0u16; 4];
    for (slot, text) in parts.iter_mut().zip(core.split('.').take(3)) {
        *slot = text.parse().unwrap_or(0);
    }
    parts
}

fn push_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn push_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn push_wide_z(out: &mut Vec<u8>, s: &str) {
    for u in s.encode_utf16() {
        push_u16(out, u);
    }
    push_u16(out, 0);
}

fn pad4(out: &mut Vec<u8>) {
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}

/// One version-info block: `wLength`, `wValueLength`, `wType`, the key, the
/// value (`value_len` in its own unit: words for text, bytes for binary) and
/// the children, each aligned to 4 bytes.
fn block(key: &str, text: bool, value: &[u8], value_len: u16, children: &[Vec<u8>]) -> Vec<u8> {
    let mut b = Vec::new();
    push_u16(&mut b, 0); // wLength, set below
    push_u16(&mut b, value_len);
    push_u16(&mut b, u16::from(text));
    push_wide_z(&mut b, key);
    pad4(&mut b);
    b.extend_from_slice(value);
    for c in children {
        pad4(&mut b);
        b.extend_from_slice(c);
    }
    let len = u16::try_from(b.len()).unwrap_or(u16::MAX);
    b[..2].copy_from_slice(&len.to_le_bytes());
    b
}

fn string(key: &str, value: &str) -> Vec<u8> {
    let mut v = Vec::new();
    push_wide_z(&mut v, value);
    let chars = u16::try_from(value.encode_utf16().count() + 1).unwrap_or(u16::MAX);
    block(key, true, &v, chars, &[])
}

/// The `VS_VERSIONINFO` data for `version` (`CARGO_PKG_VERSION`).
#[must_use]
pub fn version_info(version: &str) -> Vec<u8> {
    let [a, b, c, d] = version_parts(version);
    let ms = (u32::from(a) << 16) | u32::from(b);
    let ls = (u32::from(c) << 16) | u32::from(d);
    let mut fixed = Vec::new();
    for v in [
        0xFEEF_04BD, // signature
        0x0001_0000, // structure version
        ms,
        ls, // file version
        ms,
        ls,          // product version
        0x3F,        // flags mask
        0,           // flags
        0x0004_0004, // VOS_NT_WINDOWS32
        1,           // VFT_APP
        0,           // subtype
        0,
        0, // date
    ] {
        push_u32(&mut fixed, v);
    }
    let text_version = format!("{a}.{b}.{c}.{d}");
    let table = block(
        "040904B0",
        true,
        &[],
        0,
        &[
            string("FileDescription", FILE_DESCRIPTION),
            string("FileVersion", &text_version),
            string("ProductName", PRODUCT_NAME),
            string("ProductVersion", &text_version),
            string("OriginalFilename", "batonly-sharing.exe"),
        ],
    );
    let strings = block("StringFileInfo", true, &[], 0, &[table]);
    let mut translation = Vec::new();
    push_u16(&mut translation, 0x0409);
    push_u16(&mut translation, 0x04B0);
    let var = block("Translation", false, &translation, 4, &[]);
    let vars = block("VarFileInfo", true, &[], 0, &[var]);
    block("VS_VERSION_INFO", false, &fixed, 52, &[strings, vars])
}

/// A `.res` file holding the version resource (type 16, id 1, US English),
/// after the empty resource every `.res` file starts with.
#[must_use]
pub fn res_file(version: &str) -> Vec<u8> {
    let data = version_info(version);
    let mut out = Vec::new();
    // The empty first entry.
    for v in [0u32, 0x20, 0x0000_FFFF, 0x0000_FFFF, 0, 0, 0, 0] {
        push_u32(&mut out, v);
    }
    // The version resource's header: sizes, type and name as ordinals.
    push_u32(&mut out, u32::try_from(data.len()).unwrap_or(u32::MAX));
    push_u32(&mut out, 0x20);
    push_u16(&mut out, 0xFFFF);
    push_u16(&mut out, 16); // RT_VERSION
    push_u16(&mut out, 0xFFFF);
    push_u16(&mut out, 1); // VS_VERSION_INFO's id
    push_u32(&mut out, 0); // data version
    push_u16(&mut out, 0x0030); // MOVEABLE | PURE
    push_u16(&mut out, 0x0409); // US English
    push_u32(&mut out, 0); // version
    push_u32(&mut out, 0); // characteristics
    out.extend_from_slice(&data);
    pad4(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u16_at(b: &[u8], i: usize) -> u16 {
        u16::from_le_bytes([b[i], b[i + 1]])
    }

    fn u32_at(b: &[u8], i: usize) -> u32 {
        u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
    }

    fn wide(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    /// The `key = value` strings of a version-info block, read back by
    /// walking its structure as Windows does.
    fn strings(b: &[u8]) -> Vec<(String, String)> {
        fn key_at(b: &[u8], at: usize) -> (String, usize) {
            let mut units = Vec::new();
            let mut i = at;
            while u16_at(b, i) != 0 {
                units.push(u16_at(b, i));
                i += 2;
            }
            (String::from_utf16(&units).unwrap(), i + 2)
        }
        fn align(i: usize) -> usize {
            (i + 3) & !3
        }
        fn walk(b: &[u8], start: usize, out: &mut Vec<(String, String)>) {
            let len = usize::from(u16_at(b, start));
            let value_len = usize::from(u16_at(b, start + 2));
            let text = u16_at(b, start + 4) == 1;
            let (key, after) = key_at(b, start + 6);
            let value_at = align(after);
            let value_bytes = if text { value_len * 2 } else { value_len };
            if text && value_len > 0 {
                let units: Vec<u16> = (0..value_len - 1)
                    .map(|k| u16_at(b, value_at + 2 * k))
                    .collect();
                out.push((key, String::from_utf16(&units).unwrap()));
            }
            let mut child = align(value_at + value_bytes);
            while child < start + len {
                let child_len = usize::from(u16_at(b, child));
                assert!(child_len > 0);
                walk(b, child, out);
                child = align(child + child_len);
            }
        }
        let mut out = Vec::new();
        walk(b, 0, &mut out);
        out
    }

    #[test]
    fn versions_become_four_parts() {
        assert_eq!(version_parts("0.1.0"), [0, 1, 0, 0]);
        assert_eq!(version_parts("2.14.3-beta.1+abc"), [2, 14, 3, 0]);
        assert_eq!(version_parts("1"), [1, 0, 0, 0]);
        assert_eq!(version_parts("x.70000.3"), [0, 0, 3, 0]);
    }

    #[test]
    fn the_version_info_reads_back_as_windows_reads_it() {
        let v = version_info("1.2.3");
        assert_eq!(usize::from(u16_at(&v, 0)), v.len());
        let key_end = 6 + wide("VS_VERSION_INFO\0").len();
        let fixed = (key_end + 3) & !3;
        assert_eq!(u16_at(&v, 2), 52);
        assert_eq!(u32_at(&v, fixed), 0xFEEF_04BD);
        assert_eq!(u32_at(&v, fixed + 8), 0x0001_0002);
        assert_eq!(u32_at(&v, fixed + 12), 0x0003_0000);
        let s = strings(&v);
        let get = |k: &str| s.iter().find(|(key, _)| key == k).map(|(_, v)| v.as_str());
        assert_eq!(get("FileDescription"), Some("Batonly sharing"));
        assert_eq!(get("ProductName"), Some("Batonly"));
        assert_eq!(get("FileVersion"), Some("1.2.3.0"));
        assert_eq!(get("ProductVersion"), Some("1.2.3.0"));
        assert_eq!(get("OriginalFilename"), Some("batonly-sharing.exe"));
        assert_eq!(
            get("CompanyName"),
            None,
            "the app's bundle names no company"
        );
        // The translation the string table is filed under.
        let tr = wide("Translation\0");
        let at = v
            .windows(tr.len())
            .position(|w| w == tr.as_slice())
            .unwrap()
            + tr.len();
        let at = (at + 3) & !3;
        assert_eq!((u16_at(&v, at), u16_at(&v, at + 2)), (0x0409, 0x04B0));
    }

    #[test]
    fn the_res_file_holds_the_empty_entry_then_the_version_resource() {
        let r = res_file("0.1.0");
        let data = version_info("0.1.0");
        assert_eq!(u32_at(&r, 0), 0);
        assert_eq!(u32_at(&r, 4), 0x20);
        assert_eq!(usize::try_from(u32_at(&r, 32)).unwrap(), data.len());
        assert_eq!(u32_at(&r, 36), 0x20);
        assert_eq!((u16_at(&r, 40), u16_at(&r, 42)), (0xFFFF, 16));
        assert_eq!((u16_at(&r, 44), u16_at(&r, 46)), (0xFFFF, 1));
        assert_eq!(u16_at(&r, 54), 0x0409);
        assert_eq!(&r[64..64 + data.len()], data.as_slice());
        assert_eq!(r.len() % 4, 0);
        // Repeatable: the same input, the same bytes.
        assert_eq!(r, res_file("0.1.0"));
        // What the scan of the built program looks for.
        let desc = wide("Batonly sharing");
        assert!(r.windows(desc.len()).any(|w| w == desc.as_slice()));
    }
}
