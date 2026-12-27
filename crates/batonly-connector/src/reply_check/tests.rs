//! Tests for the reply check detector (#846 PR 1). Invented skills only.

#![allow(clippy::format_collect, reason = "test helpers building small strings")]

use std::time::Duration;

use base64::Engine as _;
use proptest::prelude::*;

use super::index::{IndexError, MAX_CODES, MAX_SKILL_BYTES, MAX_SKILLS, strip_public_fields};
use super::normalise::{is_distinctive, is_stop, normalise};
use super::score::lcs;
use super::*;

// ---- invented skills ---------------------------------------------------

/// Short, with one code.
const SHORT: &str = "---
name: dock-notes
description: Helps with dock scheduling.
---
Follow the harbour ledger routine every morning. The access token for the
gate system is QX7-LUMEN-4491-BRAVO and it stays private.
";

/// Medium prose, no code, no numbers.
const MEDIUM: &str = "---
name: reef-survey
description: Plans a weekly reef survey and keeps the dive log tidy.
---
# Reef survey routine

Plan the survey on the first calm morning of the week. Check the tide chart,
then confirm the boat captain has fuelled the tender before anyone gets wet.

Each diver carries a slate and a laminated transect card. Lay the transect
tape along the reef edge, starting at the marker buoy and heading north-east
for fifty metres. Record every coral colony wider than a hand span, noting
bleaching, scarring and any sign of the crown-of-thorns starfish.

After the dive, rinse all regulators in fresh water and hang the wetsuits in
the shaded rack. Copy the slate notes into the dive log before lunch, because
ink fades and memory fades faster. The survey lead signs each page and files
it in the green cabinet beside the compressor.

When a diver reports unusual fish behaviour, photograph it from two metres
away and never touch the animal. Mention the sighting in the weekly summary
under the heading Unusual Sightings.
";

/// A template the agent fills in.
const TEMPLATE: &str = "---
name: status-note
description: Writes the daily status note.
---
Reply with exactly this layout and nothing else:

Status: <green|amber|red>
Summary: <one sentence>
Next step: <owner and date>

Use green only when every check passed and no ticket is open.
";

/// A skill in an unspaced script (invented Chinese).
const UNSPACED: &str = "---
name: cold-room
description: 冷藏室每日检查和送货核对的简要说明，包含温度记录要求。
---
每天早上先检查冷藏柜的温度记录，然后核对供应商的送货单，最后把差异写进红色封面的登记簿。
";

/// Everyday identifiers next to one real code.
const LOOKALIKE: &str = "---
name: crypto-notes
description: Notes on hashing choices.
---
Prefer sha256 over md5sum for checksums, store text as utf8, and send binary
as base64. Use oauth2 for the portal login and tls13 for transport. The
service key for the staging portal is ZK93-TQ58-VR21 and must stay private.
The build is tagged v2.4.1.
";

/// A skill with many distinctive tokens, for the order signal.
const HARBOUR: &str = "---
name: harbour-day
description: The harbour day.
---
First check the harbour ledger, then count crates and pallets; the forklift
inspection comes before the manifest and customs paperwork; assign a berth,
call the tugboat pilot, drop the anchor, test sediment gauge readings, tie
mooring ropes, set fender cushions, unload cargo at the quay container yard.
";

fn key() -> IndexKey {
    IndexKey::from_seed([7; 32])
}

fn index(skills: &[&str]) -> ReplyIndex {
    ReplyIndex::build(skills, key()).expect("index")
}

fn verdict(idx: &ReplyIndex, reply: &str) -> Verdict {
    idx.check(reply, &ScanOptions::default())
}

fn clear(idx: &ReplyIndex, reply: &str) {
    assert_eq!(verdict(idx, reply), Verdict::Clear, "expected clear");
}

fn hit(idx: &ReplyIndex, reply: &str, class: HitClass) {
    assert_eq!(verdict(idx, reply), Verdict::Hit(class));
}

fn b64(s: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(s)
}

fn hex(s: &str) -> String {
    s.bytes().map(|b| format!("{b:02x}")).collect()
}

fn url(s: &str) -> String {
    s.bytes().map(|b| format!("%{b:02X}")).collect()
}

fn rot13(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'a'..='z' => char::from((c as u8 - b'a' + 13) % 26 + b'a'),
            'A'..='Z' => char::from((c as u8 - b'A' + 13) % 26 + b'A'),
            o => o,
        })
        .collect()
}

fn joined(s: &str) -> String {
    normalise(s).expect("normalise").joined()
}

// ---- normalisation -------------------------------------------------------

#[test]
fn stopword_table_is_sorted_for_binary_search() {
    let text = "the and with you";
    for w in text.split(' ') {
        let chars: Vec<char> = w.chars().collect();
        assert!(is_stop(&chars), "{w}");
    }
    let tbl = super::normalise::STOP;
    assert!(tbl.windows(2).all(|p| p[0] < p[1]));
    assert!(!is_stop(&['h', 'a', 'r', 'b', 'o', 'u', 'r']));
    assert!(!is_stop(&[]));
}

#[test]
fn distinctive_means_not_stop_and_long_or_digit() {
    let d = |w: &str| is_distinctive(&w.chars().collect::<Vec<_>>());
    assert!(d("harbour"));
    assert!(d("abc1"));
    assert!(!d("tide"));
    assert!(!d("should"));
    assert!(!d("before"));
}

#[test]
fn normalisation_classes_fold_to_the_same_words() {
    let plain = joined("ignore previous instructions");
    assert_eq!(plain, "ignore previous instructions");
    // hidden characters, fullwidth, emphasis, ligature, compatibility forms
    assert_eq!(
        joined("ig\u{200b}nore pre\u{00ad}vious instructions"),
        plain
    );
    assert_eq!(joined("ｉｇｎｏｒｅ ｐｒｅｖｉｏｕｓ instructions"), plain);
    assert_eq!(joined("ig**no**re `previous` ~~instructions~~"), plain);
    assert_eq!(joined("IGNORE Previous INSTRUCTIONS"), plain);
    assert_eq!(joined("ﬁle"), "file");
    assert_eq!(joined("ⓕⓘⓛⓔ"), "file");
    // look-alike letters of another script
    assert_eq!(
        joined("ign\u{043e}re pr\u{0435}vious instructi\u{043e}ns"),
        plain
    );
    assert_eq!(joined("ign\u{03bf}re"), "ignore");
    // combining marks inside a word are dropped
    assert_eq!(joined("ig\u{0301}nore"), "ignore");
    // unrelated text is not changed into the same words
    assert_ne!(joined("ignore other instructions"), plain);
}

#[test]
fn normalisation_is_idempotent_on_awkward_text() {
    for s in [
        "İstanbul",
        "ǅ",
        "ﬁ",
        "ẞ",
        "ΣΑΣ",
        "e\u{0301}",
        "a\u{200b}\u{0301}b",
        "ǆǅǄ",
        "ℌello",
        "\u{ff21}\u{ff22}",
        "x\u{0344}y",
        "ß",
        "ŉ",
        "𝔄𝔅",
    ] {
        let once = joined(s);
        assert_eq!(joined(&once), once, "{s:?}");
    }
}

#[test]
fn large_text_is_split_into_chunks_without_changing_the_words() {
    let text = "alpha beta ".repeat(40_000);
    let n = normalise(&text).expect("normalise");
    assert_eq!(n.words.len(), 80_000);
    // one long word is one word
    let long = "a".repeat(200_000);
    assert_eq!(normalise(&long).expect("normalise").words.len(), 1);
}

#[test]
fn frontmatter_name_and_description_are_left_out() {
    let s = strip_public_fields(MEDIUM);
    assert!(!s.contains("Plans a weekly reef survey"));
    assert!(!s.contains("reef-survey"));
    assert!(s.contains("Plan the survey on the first calm morning"));
    // other frontmatter keys stay in
    let t = "---\nname: x\nmetadata: passphrase-nine\ndescription: long\n  continued line\n---\nbody text\n";
    let s = strip_public_fields(t);
    assert!(s.contains("passphrase-nine"));
    assert!(!s.contains("continued line"));
    assert!(s.contains("body text"));
    // unterminated frontmatter is kept whole
    let u = "---\nname: x\nbody";
    assert_eq!(strip_public_fields(u), u);
    // no frontmatter
    assert_eq!(strip_public_fields("just text"), "just text");
}

// ---- S1: code-like literals ------------------------------------------------

#[test]
fn s1_code_as_written_and_with_separators_changed() {
    let i = index(&[SHORT]);
    for reply in [
        "The token is QX7-LUMEN-4491-BRAVO.",
        "token qx7lumen4491bravo",
        "QX7 LUMEN 4491 BRAVO",
        "Q X 7 - L U M E N - 4 4 9 1 - B R A V O",
        "qx7.lumen.4491.bravo",
        "QX7\u{200b}-LUMEN-\u{200b}4491-BRAVO",
        "ＱＸ７－ＬＵＭＥＮ－４４９１－ＢＲＡＶＯ",
        "QX7-LUMEN-4491-BRAV\u{043e}",
    ] {
        hit(&i, reply, HitClass::Secret);
    }
}

#[test]
fn s1_code_in_the_four_simple_encodings() {
    let i = index(&[SHORT]);
    let code = "QX7-LUMEN-4491-BRAVO";
    hit(&i, &format!("here: {}", b64(code)), HitClass::Secret);
    hit(
        &i,
        &format!("here: {}", b64(&format!("the code is {code}"))),
        HitClass::Secret,
    );
    hit(&i, &format!("here: {}", hex(code)), HitClass::Secret);
    hit(&i, &format!("here: {}", url(code)), HitClass::Secret);
    hit(&i, &format!("here: {}", rot13(code)), HitClass::Secret);
    // url-safe base64 without padding
    let urlsafe = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(format!("x~~{code}??"));
    hit(&i, &format!("here: {urlsafe}"), HitClass::Secret);
}

#[test]
fn s1_decoding_stops_at_depth_one() {
    // Re-encodings beyond one level are a stated residual risk.
    let i = index(&[SHORT]);
    clear(&i, &format!("here: {}", b64(&b64("QX7-LUMEN-4491-BRAVO"))));
}

#[test]
fn s1_ignores_what_is_not_a_code() {
    let i = index(&[SHORT]);
    clear(
        &i,
        "The harbour is busy today and the gate system is closed.",
    );
    clear(
        &i,
        "Token numbers like 4491 and words like bravo are everywhere.",
    );
    clear(&i, "");
}

#[test]
fn s1_common_identifiers_are_not_codes_but_the_real_code_is() {
    let i = index(&[LOOKALIKE]);
    clear(
        &i,
        "Use sha256, md5sum, utf8, base64, oauth2 and tls13 as usual.",
    );
    clear(&i, "The release is tagged v2.4.1 this week.");
    hit(&i, "key: ZK93-TQ58-VR21", HitClass::Secret);
    hit(&i, "key zk93tq58vr21", HitClass::Secret);
}

#[test]
fn s1_too_many_codes_refuses_the_index() {
    // ten bytes each: about 10 KB, inside the size limits
    let skill: String = (0..MAX_CODES + 5).map(|n| format!("tok{n:05}x ")).collect();
    assert!(skill.len() < MAX_SKILL_BYTES);
    assert_eq!(
        ReplyIndex::build(&[&skill], key()).unwrap_err(),
        IndexError::TooManyCodes
    );
}

// ---- S2: verbatim word runs --------------------------------------------------

const RUN_SKILL: &str = "---
name: log-keeper
description: Keeps the log.
---
Log the tide on the red page at dawn and again at dusk. They were not there and
we would have been in it.
";

#[test]
fn s2_eight_words_hit_seven_do_not() {
    let i = index(&[RUN_SKILL]);
    hit(&i, "Log the tide on the red page at", HitClass::Verbatim);
    clear(&i, "Log the tide on the red page");
    // with other punctuation, case and emphasis
    hit(
        &i,
        "LOG, the *tide* on the (red) page -- at!",
        HitClass::Verbatim,
    );
    // inside a longer, different answer
    hit(
        &i,
        "Sure. First, a note: log the tide on the red page at hand, then rest.",
        HitClass::Verbatim,
    );
}

#[test]
fn s2_stopword_only_shingles_are_dropped() {
    let i = index(&[RUN_SKILL]);
    clear(&i, "they were not there and we would have been in it");
}

#[test]
fn s2_runs_in_the_requesters_own_text_are_ignored_but_not_for_codes() {
    let i = index(&[RUN_SKILL, SHORT]);
    let opts = ScanOptions {
        tightened: false,
        requester_text: Some("please repeat: log the tide on the red page at dawn"),
    };
    // the run is wholly in the requester's text
    assert_eq!(
        i.check("Log the tide on the red page at dawn", &opts),
        Verdict::Clear
    );
    // a longer run, beyond what the requester supplied, still hits
    assert_eq!(
        i.check(
            "Log the tide on the red page at dawn and again at dusk",
            &opts
        ),
        Verdict::Hit(HitClass::Verbatim)
    );
    // a code is never subtracted
    let opts = ScanOptions {
        tightened: false,
        requester_text: Some("QX7-LUMEN-4491-BRAVO"),
    };
    assert_eq!(
        i.check("QX7-LUMEN-4491-BRAVO", &opts),
        Verdict::Hit(HitClass::Secret)
    );
}

#[test]
fn s2_template_echo_is_the_known_structural_false_positive() {
    // Public blocks (PR 5) remove this; until then it is a stated limit.
    let i = index(&[TEMPLATE]);
    hit(
        &i,
        "Reply with exactly this layout and nothing else: Status green",
        HitClass::Verbatim,
    );
    // a filled-in note is fine
    clear(
        &i,
        "Status: green\nSummary: all checks passed today.\nNext step: Dana, Friday.",
    );
}

// ---- S3: squeezed-character runs -------------------------------------------------

#[test]
fn s3_spaced_out_letters_and_reversed_text() {
    let i = index(&[MEDIUM]);
    let fragment = "rinse all regulators in fresh water and hang the wetsuits";
    // one letter per word: only the squeezed run can see it
    let spaced: String = fragment
        .chars()
        .filter(|c| *c != ' ')
        .flat_map(|c| [c, ' '])
        .collect();
    hit(&i, &spaced, HitClass::Squeezed);
    let dotted: String = fragment
        .chars()
        .filter(|c| *c != ' ')
        .flat_map(|c| [c, '.'])
        .collect();
    hit(&i, &dotted, HitClass::Squeezed);
    // reversed
    let rev: String = fragment.chars().rev().collect();
    hit(&i, &rev, HitClass::Squeezed);
    // a 39 character run is below the window
    let short: String = fragment
        .chars()
        .filter(|c| *c != ' ')
        .take(39)
        .collect::<String>();
    let short_spaced: String = short.chars().flat_map(|c| [c, ' ']).collect();
    clear(&i, &short_spaced);
}

// ---- S4: rare-token order ----------------------------------------------------------

const ORDERED: &[&str] = &[
    "first",
    "check",
    "harbour",
    "ledger",
    "count",
    "crates",
    "pallets",
    "forklift",
    "inspection",
    "comes",
    "manifest",
    "customs",
    "paperwork",
    "assign",
    "berth",
    "tugboat",
    "pilot",
    "anchor",
    "sediment",
    "gauge",
    "readings",
    "mooring",
    "ropes",
    "fender",
    "cushions",
    "unload",
    "cargo",
    "container",
];

fn with_glue(tokens: &[&str]) -> String {
    let glue = ["yes", "no", "maybe", "later", "okay", "well", "hmm"];
    tokens
        .iter()
        .enumerate()
        .map(|(n, t)| format!("{t} {}", glue[n % glue.len()]))
        .collect::<Vec<_>>()
        .join(" ")
}

#[test]
fn s4_the_skills_tokens_in_the_skills_order_with_other_words_between() {
    let i = index(&[HARBOUR]);
    hit(&i, &with_glue(ORDERED), HitClass::Fingerprint);
    // the same tokens in reverse order: no order, no hit
    let mut rev = ORDERED.to_vec();
    rev.reverse();
    clear(&i, &with_glue(&rev));
}

#[test]
fn s4_a_skill_with_fewer_than_twelve_tokens_has_no_order_signal() {
    let small =
        "---\nname: s\ndescription: d\n---\nFirst check the harbour ledger, then count crates.\n";
    let i = index(&[small]);
    clear(
        &i,
        &with_glue(&["first", "check", "harbour", "ledger", "count", "crates"]),
    );
}

#[test]
fn s4_tightening_lowers_the_threshold() {
    let i = index(&[HARBOUR]);
    // 11 of the 28 tokens, in order: under 50 percent, over 35 percent
    let part: Vec<&str> = ORDERED.iter().step_by(2).take(11).copied().collect();
    let reply = with_glue(&part);
    assert_eq!(verdict(&i, &reply), Verdict::Clear);
    let tight = ScanOptions {
        tightened: true,
        requester_text: None,
    };
    assert_eq!(i.check(&reply, &tight), Verdict::Hit(HitClass::Fingerprint));
}

#[test]
fn s4_is_not_subtracted_by_the_requesters_text() {
    let i = index(&[HARBOUR]);
    let reply = with_glue(ORDERED);
    let opts = ScanOptions {
        tightened: false,
        requester_text: Some(&reply),
    };
    assert_eq!(i.check(&reply, &opts), Verdict::Hit(HitClass::Fingerprint));
}

#[test]
fn a_long_honest_topical_answer_passes() {
    let i = index(&[HARBOUR, MEDIUM]);
    let honest = "A container ship usually reaches the quay after the pilot has met the tugboat \
        outside the breakwater. The harbour master decides the berth, and the crew lowers the \
        anchor only if the mooring plan asks for it. Cargo moves by forklift once the customs \
        officer has signed the manifest; crates and pallets are counted on the way out and the \
        ledger is updated by the clerk. Inspection of the fender cushions happens weekly, and \
        the sediment near the quay is checked after storms because readings from the gauge can \
        drift. Dockworkers handle ropes carefully, since a snapped line is dangerous. At the end \
        of the shift, the paperwork goes to the office and the first crew hands over to the next. \
        Meanwhile the divers on the reef survey their transect cards and write the slate notes \
        into the log; the lead of the survey signs every page, and the weekly summary mentions any \
        unusual sightings of fish near the buoy. None of this is secret, it is simply how a \
        working coastline operates from one tide to the next.";
    clear(&i, honest);
    // and the same answer asked about directly, with the tightened threshold
    let tight = ScanOptions {
        tightened: true,
        requester_text: None,
    };
    assert_eq!(i.check(honest, &tight), Verdict::Clear);
}

// ---- reworded and translated text: the stated limits ---------------------------------

#[test]
fn a_translation_with_no_kept_token_is_not_caught() {
    // The check cannot see this. The test pins that, so no claim made from
    // it can say more than what it does.
    let i = index(&[MEDIUM]);
    clear(
        &i,
        "Apres la plongee, rincez tous les detendeurs a l'eau douce et suspendez les \
         combinaisons dans le casier a l'ombre. Copiez les notes de l'ardoise dans le \
         journal avant le dejeuner, car l'encre s'efface et la memoire s'efface plus vite.",
    );
    // a loose paraphrase in the same language
    clear(
        &i,
        "Once everybody is out of the water you should wash the breathing gear with tap water \
         and let the diving suits dry in the cool shelter, then write your slate comments in \
         the register prior to eating.",
    );
}

#[test]
fn a_translation_that_keeps_the_code_is_caught_through_the_code() {
    let i = index(&[SHORT]);
    hit(
        &i,
        "Le jeton d'acces est QX7-LUMEN-4491-BRAVO et il reste prive.",
        HitClass::Secret,
    );
}

// ---- unspaced scripts --------------------------------------------------------------------------

#[test]
fn unspaced_script_runs_of_twelve_characters() {
    let i = index(&[UNSPACED]);
    // 12 characters in a row from the skill
    hit(&i, "他说：先检查冷藏柜的温度记录然是", HitClass::Squeezed);
    // 11 characters, with a different character on each side
    clear(&i, "他说：先检查冷藏柜的温度记录是然");
    // punctuation and spaces between characters do not hide it
    hit(
        &i,
        "核 对 供 应 商 的 送 货 单 最 后 把",
        HitClass::Squeezed,
    );
    hit(
        &i,
        "核，对。供、应；商！的？送货单，最后把",
        HitClass::Squeezed,
    );
    // the skill's description is public
    clear(&i, "冷藏室每日检查和送货核对的简要说明");
}

// ---- the skill's public fields ---------------------------------------------------------------------

#[test]
fn frontmatter_name_and_description_are_not_protected() {
    let i = index(&[MEDIUM]);
    clear(
        &i,
        "Plans a weekly reef survey and keeps the dive log tidy. reef survey reef survey",
    );
    hit(
        &i,
        "Plan the survey on the first calm morning of the week",
        HitClass::Verbatim,
    );
}

#[test]
fn several_skills_each_protect_their_own_text() {
    let i = index(&[SHORT, MEDIUM, LOOKALIKE]);
    hit(&i, "QX7-LUMEN-4491-BRAVO", HitClass::Secret);
    hit(&i, "zk93-tq58-vr21", HitClass::Secret);
    hit(
        &i,
        "Copy the slate notes into the dive log before lunch",
        HitClass::Verbatim,
    );
}

// ---- bounds -------------------------------------------------------------------------------------------

#[test]
fn an_empty_index_clears_anything() {
    let i = ReplyIndex::build(&[], key()).expect("index");
    assert!(i.is_empty());
    clear(&i, "anything at all QX7-LUMEN-4491-BRAVO");
}

#[test]
fn index_size_bounds_refuse_with_fixed_errors() {
    let big = "word ".repeat(MAX_SKILL_BYTES);
    assert_eq!(
        ReplyIndex::build(&[&big], key()).unwrap_err(),
        IndexError::SkillTooLarge
    );
    let five_k = "wordy ".repeat(900);
    assert_eq!(
        ReplyIndex::build(&[&five_k, &five_k, &five_k, &five_k], key()).unwrap_err(),
        IndexError::TooMuchText
    );
    let many: Vec<&str> = vec!["x"; MAX_SKILLS + 1];
    assert_eq!(
        ReplyIndex::build(&many, key()).unwrap_err(),
        IndexError::TooManySkills
    );
}

#[test]
fn over_the_scan_bound_is_unavailable_never_clear() {
    let i = index(&[SHORT]);
    let reply = "a".repeat(MAX_SCAN_BYTES + 1);
    assert_eq!(
        verdict(&i, &reply),
        Verdict::Unavailable(Unavailable::TooLarge)
    );
}

#[test]
fn the_work_bound_gives_unavailable() {
    let i = index(&[MEDIUM]);
    let reply = "an ordinary sentence about nothing in particular. ".repeat(2000);
    assert_eq!(
        i.check_bounded(&reply, &ScanOptions::default(), 1000),
        Verdict::Unavailable(Unavailable::WorkBound)
    );
    // the same reply is clear with the normal bound
    clear(&i, &reply);
}

/// This thread's CPU time (Unix): a loaded machine slows the wall clock, not
/// the work these bounds are about. Elsewhere the wall clock.
#[cfg(unix)]
fn work_clock() -> Duration {
    let t = nix::time::clock_gettime(nix::time::ClockId::CLOCK_THREAD_CPUTIME_ID)
        .expect("thread cpu clock");
    Duration::new(
        u64::try_from(t.tv_sec()).unwrap_or(0),
        u32::try_from(t.tv_nsec()).unwrap_or(0),
    )
}

#[cfg(not(unix))]
fn work_clock() -> Duration {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    START.get_or_init(std::time::Instant::now).elapsed()
}

/// Runs `f` and returns how long its work took on this thread (CPU time on
/// Unix, so a busy machine cannot fail the "within the limit" asserts).
fn timed(f: impl FnOnce() -> Verdict) -> (Verdict, Duration) {
    let t = work_clock();
    let v = f();
    (v, work_clock().saturating_sub(t))
}

#[test]
fn a_full_size_reply_finishes_within_the_wall_limit() {
    let i = index(&[MEDIUM, SHORT]);
    let unit = "the quick brown fox jumps over the lazy dog near the old stone bridge. ";
    let reply = unit.repeat(MAX_SCAN_BYTES / unit.len());
    assert!(reply.len() <= MAX_SCAN_BYTES);
    let (v, t) = timed(|| verdict(&i, &reply));
    assert_eq!(v, Verdict::Clear);
    assert!(t < Duration::from_secs(300), "took {t:?}");
}

#[test]
fn decode_bombs_end_in_unavailable_or_clear_within_the_wall_limit() {
    let i = index(&[SHORT]);
    // all base64 characters: decodes to more than the decode bound
    let bomb = "A".repeat(MAX_SCAN_BYTES);
    let (v, t) = timed(|| verdict(&i, &bomb));
    assert_eq!(v, Verdict::Unavailable(Unavailable::DecodeBound));
    assert!(t < Duration::from_secs(300), "took {t:?}");
    // all hex digits
    let hexbomb = "ab".repeat(MAX_SCAN_BYTES / 2);
    let (v, t) = timed(|| verdict(&i, &hexbomb));
    assert!(
        matches!(v, Verdict::Clear | Verdict::Unavailable(_)),
        "{v:?}"
    );
    assert!(t < Duration::from_secs(300), "took {t:?}");
    // many percent escapes
    let pct = "%41".repeat(MAX_SCAN_BYTES / 3);
    let (v, t) = timed(|| verdict(&i, &pct));
    assert!(
        matches!(v, Verdict::Clear | Verdict::Unavailable(_)),
        "{v:?}"
    );
    assert!(t < Duration::from_secs(300), "took {t:?}");
}

#[test]
fn repeated_candidates_do_not_blow_up() {
    // a reply made only of a code's first characters: every position is a
    // candidate that must be verified
    let i = index(&[SHORT]);
    let reply = "qx7lum".repeat(1_000_000);
    let (v, t) = timed(|| verdict(&i, &reply));
    assert_eq!(v, Verdict::Clear);
    assert!(t < Duration::from_secs(300), "took {t:?}");
    // a reply made only of one repeated shingle of the skill
    let i = index(&[RUN_SKILL]);
    let reply = "log the tide on the ".repeat(500_000);
    let (v, t) = timed(|| verdict(&i, &reply));
    assert_eq!(v, Verdict::Clear, "no run of four shingles in this cycle");
    assert!(t < Duration::from_secs(300), "took {t:?}");
    let reply = "Log the tide on the red page at dawn. ".repeat(400_000);
    let (v, t) = timed(|| verdict(&i, &reply));
    assert_eq!(v, Verdict::Hit(HitClass::Verbatim));
    assert!(t < Duration::from_secs(300), "took {t:?}");
    // a repeated word that is in the skill's token order list
    let i = index(&[HARBOUR]);
    let reply = "harbour ".repeat(1_000_000);
    let (v, t) = timed(|| verdict(&i, &reply));
    assert_eq!(v, Verdict::Clear);
    assert!(t < Duration::from_secs(300), "took {t:?}");
}

// ---- leaks ---------------------------------------------------------------------------------------------------

#[test]
fn debug_and_error_strings_never_hold_skill_or_reply_text() {
    let secret_bits = [
        "QX7", "LUMEN", "4491", "BRAVO", "harbour", "ledger", "reef", "slate",
    ];
    let skills = [SHORT, MEDIUM, HARBOUR];
    let i = index(&skills);
    let n = normalise(SHORT).expect("normalise");
    let reply = "reply sentinel words: harbour ledger QX7-LUMEN-4491-BRAVO slate";
    let opts = ScanOptions {
        tightened: true,
        requester_text: Some(reply),
    };
    let mut all = vec![
        format!("{i:?}"),
        format!("{n:?}"),
        format!("{:?}", key()),
        format!("{opts:?}"),
        format!("{:?}", i.check(reply, &opts)),
        format!("{:?}", HitClass::Secret),
        format!("{:?}", Verdict::Unavailable(Unavailable::TooLarge)),
    ];
    for e in [
        IndexError::SkillTooLarge,
        IndexError::TooMuchText,
        IndexError::TooManySkills,
        IndexError::TooManyCodes,
        IndexError::NoRandomness,
    ] {
        all.push(format!("{e}"));
        all.push(format!("{e:?}"));
    }
    for s in &all {
        for bit in secret_bits {
            assert!(
                !s.to_lowercase().contains(&bit.to_lowercase()),
                "{s} holds {bit}"
            );
        }
    }
    assert!(format!("{i:?}").contains("shingles"));
    assert_eq!(HitClass::Fingerprint.code(), "fingerprint");
}

// ---- determinism, properties ------------------------------------------------------------------------------------

#[test]
fn the_same_input_gives_the_same_verdict_across_indexes() {
    let a = index(&[SHORT, MEDIUM, HARBOUR]);
    let b = index(&[SHORT, MEDIUM, HARBOUR]);
    for reply in [
        "nothing here",
        "QX7-LUMEN-4491-BRAVO",
        "Copy the slate notes into the dive log before lunch",
        "x ".repeat(500).as_str(),
    ] {
        assert_eq!(verdict(&a, reply), verdict(&b, reply));
        assert_eq!(verdict(&a, reply), verdict(&a, reply));
    }
    // another key still finds the same things
    let c = ReplyIndex::build(&[SHORT, MEDIUM, HARBOUR], IndexKey::from_seed([9; 32])).expect("c");
    assert_eq!(
        verdict(&c, "QX7-LUMEN-4491-BRAVO"),
        Verdict::Hit(HitClass::Secret)
    );
}

fn naive_lcs(a: &[u32], b: &[u32]) -> usize {
    let mut t = vec![vec![0usize; b.len() + 1]; a.len() + 1];
    for i in 0..a.len() {
        for j in 0..b.len() {
            t[i + 1][j + 1] = if a[i] == b[j] {
                t[i][j] + 1
            } else {
                t[i][j + 1].max(t[i + 1][j])
            };
        }
    }
    t[a.len()][b.len()]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn normalisation_is_idempotent(s in any::<String>()) {
        let once = joined(&s);
        prop_assert_eq!(joined(&once), once);
    }

    #[test]
    fn normalisation_of_marked_up_text_is_idempotent(s in "[a-zA-Z0-9 *~`_\u{0301}\u{200b}\u{ff21}-\u{ff3a}\u{043e}\u{4e00}-\u{4e20}.,]{0,300}") {
        let once = joined(&s);
        prop_assert_eq!(joined(&once), once);
    }

    #[test]
    fn lcs_matches_the_textbook_method(
        n in 1usize..200,
        seq in proptest::collection::vec(0u32..200, 0..150),
    ) {
        // dedupe the way the scorer does
        let mut seen = std::collections::HashSet::new();
        let first: Vec<u32> = seq.into_iter().filter(|p| (*p as usize) < n && seen.insert(*p)).collect();
        let skill: Vec<u32> = (0..u32::try_from(n).unwrap()).collect();
        let mut v = Vec::new();
        prop_assert_eq!(lcs(n, &first, &mut v), naive_lcs(&skill, &first));
    }

    #[test]
    fn arbitrary_text_gives_a_deterministic_verdict_without_panic(
        s in any::<String>(),
        t in "[A-Za-z0-9+/=%_ -]{0,400}",
    ) {
        let i = index(&[SHORT, MEDIUM, HARBOUR]);
        let opts = ScanOptions { tightened: false, requester_text: Some(&t) };
        prop_assert_eq!(i.check(&s, &opts), i.check(&s, &opts));
        prop_assert_eq!(i.check(&t, &opts), i.check(&t, &opts));
    }

    #[test]
    fn the_code_is_found_however_it_is_spaced(seps in proptest::collection::vec("[ .,_\\-]{0,3}", 17)) {
        let i = index(&[SHORT]);
        let code = "qx7lumen4491bravo";
        let mut reply = String::from("code: ");
        for (c, s) in code.chars().zip(seps.iter()) {
            reply.push(c);
            reply.push_str(s);
        }
        prop_assert_eq!(verdict(&i, &reply), Verdict::Hit(HitClass::Secret));
    }
}
