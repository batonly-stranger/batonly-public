//! What the reviewed Hermes release
//! ([`crate::runtime::hermes::version::REVIEWED_COMMIT`]) writes into a
//! Mode 3 attempt home on its own, byte for byte, for the whole-home check
//! ([`super::hermes_home`]). An attempt gateway runs only that release
//! (`AttemptHome::start_gateway`), so a home holding anything else here
//! was changed by something other than that Hermes.
//!
//! # Regenerating
//!
//! The tables are facts about one commit, [`PINNED_FOR`]. When the reviewed
//! commit changes, a unit test here fails until they are generated again
//! from a checkout of the new commit (a contract install's `src/` is one:
//! `scripts/contract/install-hermes.sh pinned <prefix>`) and [`PINNED_FOR`]
//! is changed with them:
//!
//! 1. Check which skills that release seeds into a home that opted out of
//!    bundled skills (`agent/skill_utils.py` `ESSENTIAL_SKILLS`; here
//!    `hermes-agent`, in the category `autonomous-ai-agents`, whose
//!    `DESCRIPTION.md` is seeded with it).
//! 2. [`ESSENTIAL_SKILL_FILES`], in the checkout's `skills/` directory
//!    (each path here is `skills/` plus the path printed):
//!
//!    ```sh
//!    find autonomous-ai-agents/DESCRIPTION.md autonomous-ai-agents/hermes-agent -type f \
//!      | LC_ALL=C sort | xargs shasum -a 256
//!    ```
//! 3. [`BUNDLED_MANIFEST`]: `hermes-agent:`, then the MD5 that
//!    `tools/skills_sync.py` `dir_hash` gives the skill's directory (each
//!    file's relative path, then its bytes, in path order), then a line
//!    feed. In `skills/autonomous-ai-agents/hermes-agent/` (`md5` for
//!    `md5sum` on macOS):
//!
//!    ```sh
//!    find . -type f | sed 's|^\./||' | LC_ALL=C sort \
//!      | while IFS= read -r f; do printf '%s' "$f"; cat "$f"; done | md5sum
//!    ```
//! 4. Run the real-Hermes stages of `tests/mode3_hermes_home.rs` against
//!    an install of that commit (`BATONLY_CONTRACT_HERMES=<prefix>`): they
//!    compare [`ESSENTIAL_SKILL_FILES`] with the checkout's files and both
//!    tables with what the gateway writes into an attempt home.

/// The Hermes commit the tables in this file were generated from. A test
/// keeps it equal to
/// [`REVIEWED_COMMIT`](crate::runtime::hermes::version::REVIEWED_COMMIT):
/// change it only together with the tables (see "Regenerating" above).
pub const PINNED_FOR: &str = "b5f15a6d3188e94f815d504d5ebbeb926e1bd08a";

/// The essential skill the reviewed Hermes seeds into `skills/` of a home
/// that opted out of bundled skills (`tools/skills_sync.py` `sync_skills`,
/// `agent/skill_utils.py` `ESSENTIAL_SKILLS`), with its category's
/// description: home-relative path and SHA-256 (hex) of each file.
pub const ESSENTIAL_SKILL_FILES: &[(&str, &str)] = &[
    (
        "skills/autonomous-ai-agents/DESCRIPTION.md",
        "7f2427c7112d71235d92f68ba68392a4fed3d28a7636f522deb2748cb44fe7fc",
    ),
    (
        "skills/autonomous-ai-agents/hermes-agent/SKILL.md",
        "c14f545a0a0dd00cb009408faedad563878d78039a7c7a80369aac847cdfb7f8",
    ),
    (
        "skills/autonomous-ai-agents/hermes-agent/references/background-systems.md",
        "6fcab147215c2e52716fe1ae650ed8972e3ad13f7a50477fb5ca6082adca143b",
    ),
    (
        "skills/autonomous-ai-agents/hermes-agent/references/cli-reference.md",
        "d1ceaa55fd1cb0ed11c1b15dde254ea755850924b477fbdac0a2a3fe5a537f27",
    ),
    (
        "skills/autonomous-ai-agents/hermes-agent/references/configuration.md",
        "5f417d6f1206972c13333fb0e7d9e5467d56478b213a8420d610fa10c0a73be2",
    ),
    (
        "skills/autonomous-ai-agents/hermes-agent/references/contributor-guide.md",
        "c92ea1a35fff35a665bfd19618198960d3afac10dab793f9372e16fb45895059",
    ),
    (
        "skills/autonomous-ai-agents/hermes-agent/references/delegate-task-concurrency-diagnosis.md",
        "41019dd37c0c048b002d3639fe01455513b5c9aba142a21ff9c3bd4c7718a77b",
    ),
    (
        "skills/autonomous-ai-agents/hermes-agent/references/desktop-plugins.md",
        "23d08d2f3f7ba865890557ff5e70ff6238dbe13167f3193c909ae3779563f8bb",
    ),
    (
        "skills/autonomous-ai-agents/hermes-agent/references/native-mcp.md",
        "1143ce44e511c13376200a961697c7eb197f0adc9b83bccaa7f24b2d8150f09d",
    ),
    (
        "skills/autonomous-ai-agents/hermes-agent/references/petdex.md",
        "2254eabf40c360efb54e4df482f3b84820b54a15e6954c4a7e9e7fee4eb90f77",
    ),
    (
        "skills/autonomous-ai-agents/hermes-agent/references/portal-auth-for-third-party-apps.md",
        "4890617a80d8c70fc388a49201d5a718049a64c0ddd5fac3f35754641f063b99",
    ),
    (
        "skills/autonomous-ai-agents/hermes-agent/references/project-context-files.md",
        "20b51406102e6498f62ed837978e5c67ebd91a917b985de7bbddfaaf23c1f593",
    ),
    (
        "skills/autonomous-ai-agents/hermes-agent/references/projects-and-folders.md",
        "3ef1588e84a454b4cb3c08dc11519eca3c46208dd4d443124cafbb5d4ec0d55a",
    ),
    (
        "skills/autonomous-ai-agents/hermes-agent/references/providers-and-models.md",
        "7eb85c6f7c70685b2684964fd8978e3a3a29b71e2aa5806380736a9a95bce317",
    ),
    (
        "skills/autonomous-ai-agents/hermes-agent/references/security-privacy.md",
        "f27913f7775915d8065b2dea782197907ff90cf37f07b865135c7f61aee98e83",
    ),
    (
        "skills/autonomous-ai-agents/hermes-agent/references/slash-commands.md",
        "690dc6c2543dfa028bbf2918c229f27f4962e9d897fce25ebb1de67d56f3b822",
    ),
    (
        "skills/autonomous-ai-agents/hermes-agent/references/themes.md",
        "f5a8269a7312173f0caa6736156a3f76d32e56b4e15511e84dc2e902f48e8157",
    ),
    (
        "skills/autonomous-ai-agents/hermes-agent/references/troubleshooting.md",
        "41be52557d43230ff64d78a57c41c592fbd178cab6072ee3a436940d4a078306",
    ),
    (
        "skills/autonomous-ai-agents/hermes-agent/references/tui-widgets.md",
        "20e21aabb757a9d3c7d895db8f05a3782fe8b28feef3768ac5550c8860b4a3db",
    ),
    (
        "skills/autonomous-ai-agents/hermes-agent/references/webhooks.md",
        "f668c57d1900e249cb4b54e5d624e9aacb399ecf1452f9b258a1bf857ffa8a42",
    ),
    (
        "skills/autonomous-ai-agents/hermes-agent/references/windows-quirks.md",
        "4af2c0907983376f1b21d2164de17f1229faeb0609c61762cfc026b806bc5501",
    ),
    (
        "skills/autonomous-ai-agents/hermes-agent/templates/clock.mjs",
        "44ec25d560e16c7815a633039a783ddbba2d8e8cf1659560c0cd1cddec83f89d",
    ),
    (
        "skills/autonomous-ai-agents/hermes-agent/templates/plugin.js",
        "a63c8f879756854b45373f5d6b1ae0a7fefcdd4a5af840be8a60d83b64724744",
    ),
    (
        "skills/autonomous-ai-agents/hermes-agent/templates/skin.yaml",
        "bc8fddd7e5373b074c1c7dd423bb59d6e04769977e8a18354e3a6b3983209994",
    ),
];

/// Hermes's record of the bundled skills it seeded
/// (`skills/.bundled_manifest`, `name:<MD5 of the skill directory>` per
/// line): the essential skill's, at the reviewed release.
pub const BUNDLED_MANIFEST: (&str, &str) = (
    "skills/.bundled_manifest",
    "hermes-agent:1b6b73f4f6046456a7479098bbbe8c2a\n",
);

/// The temporary file the reviewed Hermes stages [`BUNDLED_MANIFEST`] in
/// before renaming it into place (`utils.py` `atomic_write_text` with the
/// prefix `.bundled_manifest_`): this prefix, [`STAGING_RANDOM_LEN`]
/// characters of `[a-z0-9_]` (Python's `tempfile`), this suffix.
pub const BUNDLED_MANIFEST_STAGING: (&str, &str) = ("skills/.bundled_manifest_", ".tmp");

/// The length of the random part of a [`BUNDLED_MANIFEST_STAGING`] name.
pub const STAGING_RANDOM_LEN: usize = 8;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::hermes::version::REVIEWED_COMMIT;

    /// The tables were generated from the reviewed commit. A new reviewed
    /// commit fails here until they are generated again from it.
    #[test]
    fn the_tables_are_for_the_reviewed_commit() {
        assert_eq!(
            PINNED_FOR, REVIEWED_COMMIT,
            "mode3/hermes_pinned.rs was generated from another Hermes commit than the reviewed one: regenerate its tables from the reviewed commit (see the module docs), then change PINNED_FOR"
        );
    }

    /// The tables have the shape the regeneration steps give: sorted,
    /// unique paths of the essential skill and its category description,
    /// each with a SHA-256, and a one-line manifest naming the skill.
    #[test]
    fn the_tables_have_the_generated_shape() {
        let hex = |s: &str, n: usize| {
            s.len() == n && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        };
        assert!(hex(PINNED_FOR, 40));
        let paths: Vec<&str> = ESSENTIAL_SKILL_FILES.iter().map(|(p, _)| *p).collect();
        assert!(paths.windows(2).all(|w| w[0] < w[1]), "sorted and unique");
        assert_eq!(paths[0], "skills/autonomous-ai-agents/DESCRIPTION.md");
        assert!(paths.contains(&"skills/autonomous-ai-agents/hermes-agent/SKILL.md"));
        for (path, sha) in ESSENTIAL_SKILL_FILES {
            assert!(
                *path == paths[0] || path.starts_with("skills/autonomous-ai-agents/hermes-agent/"),
                "{path}"
            );
            assert!(!path.split('/').any(|seg| seg.is_empty() || seg == ".."));
            assert!(hex(sha, 64), "{path}");
        }
        assert_eq!(BUNDLED_MANIFEST.0, "skills/.bundled_manifest");
        let md5 = BUNDLED_MANIFEST
            .1
            .strip_prefix("hermes-agent:")
            .and_then(|r| r.strip_suffix('\n'))
            .unwrap();
        assert!(hex(md5, 32), "{md5}");
        assert!(BUNDLED_MANIFEST_STAGING.0.starts_with(BUNDLED_MANIFEST.0));
    }
}
