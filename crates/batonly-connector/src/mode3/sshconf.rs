//! `ssh_config` text: the master's config the connector writes, the vetting
//! of OpenClaw's `-F` file, and the quoting both need (§ 7.3).

use std::collections::HashSet;
use std::path::Path;

use base64::Engine as _;

use super::{AttemptName, SSH_USER};

/// A value the connector can't put into an `ssh_config` line or an `ssh -o`
/// option safely.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum QuoteError {
    /// Not UTF-8.
    #[error("path is not UTF-8: {0}")]
    NotUtf8(String),
    /// Relative.
    #[error("path is not absolute: {0}")]
    NotAbsolute(String),
    /// Has a character `ssh` would expand or a shell would interpret.
    #[error("value has a character ssh or the shell would interpret: {0:?}")]
    Unsafe(String),
}

/// Characters never allowed in a path the connector writes into SSH
/// configuration: quotes and backslashes (quoting), `%` and `$` (`ssh`'s
/// token and environment expansion), `#` (comments), backticks, and control
/// characters.
fn is_unsafe_char(c: char) -> bool {
    matches!(c, '"' | '\'' | '\\' | '%' | '$' | '#' | '`') || c.is_control()
}

fn checked_path(p: &Path) -> Result<&str, QuoteError> {
    let s = p
        .to_str()
        .ok_or_else(|| QuoteError::NotUtf8(p.display().to_string()))?;
    if !p.is_absolute() && !s.starts_with('/') {
        return Err(QuoteError::NotAbsolute(s.to_owned()));
    }
    if s.chars().any(is_unsafe_char) {
        return Err(QuoteError::Unsafe(s.to_owned()));
    }
    Ok(s)
}

/// `p` as a double-quoted `ssh_config` / `-o` argument.
///
/// # Errors
///
/// See [`QuoteError`].
pub fn quote_path(p: &Path) -> Result<String, QuoteError> {
    Ok(format!("\"{}\"", checked_path(p)?))
}

/// A `ProxyCommand` value: `'<program>' <words…>`. `ssh` runs it as
/// `$SHELL -c "exec <value>"` after `%` expansion, so the program is
/// single-quoted and may not contain `'` or `%`; the words must be plain
/// (attempt names, tokens, fixed subcommands).
///
/// # Errors
///
/// See [`QuoteError`]; a word that isn't `[a-z0-9-]` is
/// [`QuoteError::Unsafe`].
pub fn proxy_command(program: &Path, words: &[&str]) -> Result<String, QuoteError> {
    let p = checked_path(program)?;
    let mut s = format!("'{p}'");
    for w in words {
        if w.is_empty()
            || !w
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(QuoteError::Unsafe((*w).to_owned()));
        }
        s.push(' ');
        s.push_str(w);
    }
    Ok(s)
}

/// What the master's config needs (§ 7.3).
#[derive(Debug, Clone, Copy)]
pub struct MasterConfig<'a> {
    /// The attempt.
    pub attempt: &'a AttemptName,
    /// The SSH user: always [`SSH_USER`] outside tests.
    pub user: &'a str,
    /// The attempt's private key (`0600`, in the attempt's data directory).
    pub key_path: &'a Path,
    /// The attempt's `known_hosts`: one line, [`known_hosts_line`].
    pub known_hosts_path: &'a Path,
    /// The master's `ControlPath`, in the short socket directory.
    pub control_path: &'a Path,
    /// The connector program, for `ProxyCommand <connector> tunnel attach`.
    pub connector_program: &'a Path,
}

impl MasterConfig<'_> {
    /// The config text. Every option is top level (no `Host` block), so it
    /// applies whatever host name `ssh` is given.
    ///
    /// Beyond § 7.3's list it sets `BatchMode yes` (the master never
    /// prompts) and `EscapeChar none`. The master's token is not on the
    /// `ProxyCommand` line (it would show in `ps`): the connector writes it
    /// to a `0600` file in the socket directory, which `tunnel attach` reads
    /// and deletes ([`super::tunnel`]).
    ///
    /// # Errors
    ///
    /// A path can't be quoted safely ([`QuoteError`]).
    pub fn render(&self) -> Result<String, QuoteError> {
        let host = self.attempt.host();
        // A POSIX user name: letters, digits, `_` and `-`, never starting
        // with `-` (it is always `batonly` outside tests; the sshd tests log
        // in as the runner's own user, e.g. `ci-user-2`).
        if self.user.is_empty()
            || self.user.starts_with('-')
            || !self
                .user
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(QuoteError::Unsafe(self.user.to_owned()));
        }
        let lines = [
            format!(
                "# Batonly Mode 3 master for attempt {}. Written by the connector.",
                self.attempt
            ),
            format!("User {}", self.user),
            format!("IdentityFile {}", quote_path(self.key_path)?),
            "IdentitiesOnly yes".into(),
            "IdentityAgent none".into(),
            "PKCS11Provider none".into(),
            format!("UserKnownHostsFile {}", quote_path(self.known_hosts_path)?),
            "GlobalKnownHostsFile /dev/null".into(),
            "KnownHostsCommand none".into(),
            "StrictHostKeyChecking yes".into(),
            format!("HostKeyAlias {host}"),
            "UpdateHostKeys no".into(),
            "ForwardAgent no".into(),
            "ForwardX11 no".into(),
            "ClearAllForwardings yes".into(),
            "PermitLocalCommand no".into(),
            format!("ControlPath {}", quote_path(self.control_path)?),
            "ControlPersist yes".into(),
            "ServerAliveInterval 30".into(),
            "ServerAliveCountMax 4".into(),
            "BatchMode yes".into(),
            "EscapeChar none".into(),
            format!(
                "ProxyCommand {}",
                proxy_command(
                    self.connector_program,
                    &["tunnel", "attach", self.attempt.as_str()]
                )?
            ),
        ];
        let mut s = lines.join("\n");
        s.push('\n');
        Ok(s)
    }
}

/// The attempt's one-line `known_hosts` (§ 7.2 step 3):
/// `rh-<attempt> ssh-ed25519 <base64 of the OpenSSH wire encoding>`, encoded
/// here from the raw 32-byte key A sent, so no string from A reaches the file.
#[must_use]
pub fn known_hosts_line(attempt: &AttemptName, host_key: &[u8; 32]) -> String {
    let mut wire = Vec::with_capacity(4 + 11 + 4 + 32);
    for part in [b"ssh-ed25519".as_slice(), host_key.as_slice()] {
        wire.extend_from_slice(&u32::try_from(part.len()).unwrap_or(0).to_be_bytes());
        wire.extend_from_slice(part);
    }
    format!(
        "{} ssh-ed25519 {}\n",
        attempt.host(),
        base64::engine::general_purpose::STANDARD.encode(wire)
    )
}

/// Why an OpenClaw `-F` file failed vetting.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VetError {
    /// A keyword outside the set OpenClaw 2026.11.3 writes (`Include`, `Match`, …).
    #[error("keyword not allowed in the OpenClaw ssh config: {0}")]
    Keyword(String),
    /// A keyword given twice.
    #[error("keyword repeated in the OpenClaw ssh config: {0}")]
    Repeated(String),
    /// A line `ssh` would read differently from this vetting, or a value with
    /// a character `ssh` expands.
    #[error("unsupported syntax in the OpenClaw ssh config, line {0}")]
    Syntax(usize),
    /// The file doesn't start with one `Host` line naming one literal alias.
    #[error("the OpenClaw ssh config must start with one Host line naming one alias")]
    Host,
    /// No `HostName`, or one that isn't `rh-<attempt>`.
    #[error("the OpenClaw ssh config's HostName is not a Mode 3 attempt")]
    HostName,
    /// A value other than the one the connector configured.
    #[error("the OpenClaw ssh config sets {0} to a value the connector didn't configure")]
    Value(&'static str),
    /// Too large to be OpenClaw's file.
    #[error("the OpenClaw ssh config is too large")]
    TooLarge,
}

/// The keywords OpenClaw 2026.11.3 writes (`createSshSandboxSessionFromSettings`),
/// lowercase. § 7.3: exactly these; anything else fails the call.
pub const OPENCLAW_KEYWORDS: [&str; 14] = [
    "host",
    "hostname",
    "port",
    "batchmode",
    "connecttimeout",
    "serveraliveinterval",
    "serveralivecountmax",
    "stricthostkeychecking",
    "updatehostkeys",
    "user",
    "userknownhostsfile",
    "identityfile",
    "certificatefile",
    "identitiesonly",
];

/// The largest OpenClaw config the wrapper reads.
pub const MAX_OPENCLAW_CONFIG: usize = 16 * 1024;

/// What the wrapper takes from a vetted OpenClaw file. The paths are checked
/// against the attempt once it is known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenClawConfig {
    /// The `Host` alias (`openclaw-sandbox`), which must be the call's host.
    pub host_alias: String,
    /// The attempt, from `HostName rh-<attempt>`.
    pub attempt: AttemptName,
    /// `IdentityFile`, if set: must be the attempt's key.
    pub identity_file: Option<String>,
    /// `UserKnownHostsFile`, if set: must be the attempt's `known_hosts`.
    pub user_known_hosts_file: Option<String>,
}

/// Splits one config line into keyword and arguments, refusing anything this
/// simple reading could get wrong: single quotes, backslashes, `#` after the
/// start, `%`/`$` expansion, control characters, and unbalanced `"`.
fn is_ws(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n' | '\x0c')
}

fn split_line(line: &str) -> Option<(String, Vec<String>)> {
    if line
        .chars()
        .any(|c| matches!(c, '\'' | '\\' | '#' | '%' | '$' | '`') || (c.is_control() && c != '\t'))
    {
        return None;
    }
    let kw_end = line
        .find(|c: char| is_ws(c) || c == '=')
        .unwrap_or(line.len());
    let keyword = &line[..kw_end];
    let mut rest = line[kw_end..].trim_start_matches(is_ws);
    if let Some(r) = rest.strip_prefix('=') {
        rest = r.trim_start_matches(is_ws);
    }
    let mut args = Vec::new();
    while !rest.is_empty() {
        if let Some(r) = rest.strip_prefix('"') {
            let end = r.find('"')?;
            let after = &r[end + 1..];
            if !after.is_empty() && !after.starts_with(is_ws) {
                return None;
            }
            args.push(r[..end].to_owned());
            rest = after.trim_start_matches(is_ws);
        } else {
            let end = rest.find(is_ws).unwrap_or(rest.len());
            let word = &rest[..end];
            if word.contains('"') || word.contains('=') {
                return None;
            }
            args.push(word.to_owned());
            rest = rest[end..].trim_start_matches(is_ws);
        }
    }
    (!keyword.is_empty()).then(|| (keyword.to_ascii_lowercase(), args))
}

fn yes_no(v: &str) -> Option<bool> {
    match v.to_ascii_lowercase().as_str() {
        "yes" | "true" => Some(true),
        "no" | "false" => Some(false),
        _ => None,
    }
}

/// Vets the `-F` file OpenClaw passes (§ 7.3): exactly the keywords OpenClaw
/// 2026.11.3 writes, each at most once with one value, starting with one
/// `Host` line. Beyond the keyword set it also checks the values the
/// connector configured (§ 7.2: `target batonly@rh-<attempt>`,
/// `strictHostKeyChecking: true`, `updateHostKeys: false`, no key material):
/// `HostName rh-<attempt>`, `User batonly`, `StrictHostKeyChecking yes`,
/// `UpdateHostKeys no`, `IdentitiesOnly yes`, and no `CertificateFile`.
///
/// # Errors
///
/// See [`VetError`].
pub fn vet_openclaw_config(text: &str) -> Result<OpenClawConfig, VetError> {
    if text.len() > MAX_OPENCLAW_CONFIG {
        return Err(VetError::TooLarge);
    }
    let allowed: HashSet<&str> = OPENCLAW_KEYWORDS.into_iter().collect();
    let mut seen = HashSet::new();
    let mut host_alias = None;
    let mut attempt = None;
    let mut identity_file = None;
    let mut user_known_hosts_file = None;
    for (i, raw) in text.split('\n').enumerate() {
        let n = i + 1;
        // ssh strips ASCII whitespace (including a trailing `\r`) and skips
        // blank lines and lines starting with `#`.
        let line = raw.trim_matches(is_ws);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (kw, args) = split_line(line).ok_or(VetError::Syntax(n))?;
        if !allowed.contains(kw.as_str()) {
            return Err(VetError::Keyword(kw));
        }
        if !seen.insert(kw.clone()) {
            return Err(VetError::Repeated(kw));
        }
        if host_alias.is_none() && kw != "host" {
            return Err(VetError::Host);
        }
        let [v] = args.as_slice() else {
            return Err(if kw == "host" {
                VetError::Host
            } else {
                VetError::Syntax(n)
            });
        };
        match kw.as_str() {
            "host" => {
                let literal = !v.is_empty()
                    && v.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_');
                if !literal {
                    return Err(VetError::Host);
                }
                host_alias = Some(v.clone());
            }
            "hostname" => {
                attempt = Some(AttemptName::from_host(v).map_err(|_| VetError::HostName)?);
            }
            "user" if v != SSH_USER => return Err(VetError::Value("User")),
            "stricthostkeychecking" if yes_no(v) != Some(true) => {
                return Err(VetError::Value("StrictHostKeyChecking"));
            }
            "updatehostkeys" if yes_no(v) != Some(false) => {
                return Err(VetError::Value("UpdateHostKeys"));
            }
            "identitiesonly" if yes_no(v) != Some(true) => {
                return Err(VetError::Value("IdentitiesOnly"));
            }
            "batchmode" if yes_no(v).is_none() => return Err(VetError::Value("BatchMode")),
            "port" | "connecttimeout" | "serveraliveinterval" | "serveralivecountmax"
                if v.is_empty() || v.len() > 5 || !v.bytes().all(|b| b.is_ascii_digit()) =>
            {
                return Err(VetError::Value("a number"));
            }
            // OpenClaw writes CertificateFile only for certificate material,
            // which the connector never configures (§ 7.2: no key material).
            "certificatefile" => return Err(VetError::Value("CertificateFile")),
            "identityfile" => identity_file = Some(v.clone()),
            "userknownhostsfile" => user_known_hosts_file = Some(v.clone()),
            _ => {}
        }
    }
    let host_alias = host_alias.ok_or(VetError::Host)?;
    let attempt = attempt.ok_or(VetError::HostName)?;
    Ok(OpenClawConfig {
        host_alias,
        attempt,
        identity_file,
        user_known_hosts_file,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// What OpenClaw 2026.11.3 writes for the § 7.2 slot config
    /// (`target batonly@rh-<attempt>`, strict, no key material).
    pub(crate) fn openclaw_file(attempt: &str) -> String {
        format!(
            "Host openclaw-sandbox\n  HostName rh-{attempt}\n  Port 22\n  BatchMode yes\n  ConnectTimeout 5\n  ServerAliveInterval 15\n  ServerAliveCountMax 3\n  StrictHostKeyChecking yes\n  UpdateHostKeys no\n  User batonly\n"
        )
    }

    #[test]
    fn vets_openclaws_real_shape() {
        let c = vet_openclaw_config(&openclaw_file("abc")).unwrap();
        assert_eq!(c.host_alias, "openclaw-sandbox");
        assert_eq!(c.attempt.as_str(), "abc");
        assert_eq!(c.identity_file, None);
        // With an identity (the quoted form OpenClaw writes) and known_hosts.
        let with = format!(
            "{}  UserKnownHostsFile \"/d/kh\"\n  IdentityFile \"/d/id key\"\n  IdentitiesOnly yes\n",
            openclaw_file("abc")
        );
        let c = vet_openclaw_config(&with).unwrap();
        assert_eq!(c.identity_file.as_deref(), Some("/d/id key"));
        assert_eq!(c.user_known_hosts_file.as_deref(), Some("/d/kh"));
        // `Key=Value` and mixed case are the same keywords to ssh.
        assert!(vet_openclaw_config("host=openclaw-sandbox\nHOSTNAME = rh-a\n").is_ok());
        // ssh strips a trailing CR, and so does the vetting.
        assert!(vet_openclaw_config(&openclaw_file("abc").replace('\n', "\r\n")).is_ok());
        assert!(vet_openclaw_config(&format!("# comment\n{}", openclaw_file("abc"))).is_ok());
    }

    #[test]
    fn rejects_anything_else() {
        let base = openclaw_file("abc");
        let cases: Vec<(String, VetError)> = vec![
            (
                format!("{base}Include /etc/x\n"),
                VetError::Keyword("include".into()),
            ),
            (
                format!("{base}Match exec true\n"),
                VetError::Keyword("match".into()),
            ),
            (
                format!("{base}ProxyCommand nc x\n"),
                VetError::Keyword("proxycommand".into()),
            ),
            (
                format!("{base}LocalCommand x\n"),
                VetError::Keyword("localcommand".into()),
            ),
            (
                format!("{base}SendEnv LANG\n"),
                VetError::Keyword("sendenv".into()),
            ),
            (
                format!("{base}KnownHostsCommand /x\n"),
                VetError::Keyword("knownhostscommand".into()),
            ),
            (
                format!("{base}PKCS11Provider /x\n"),
                VetError::Keyword("pkcs11provider".into()),
            ),
            (
                format!("{base}IdentityAgent /x\n"),
                VetError::Keyword("identityagent".into()),
            ),
            (
                format!("{base}Port 23\n"),
                VetError::Repeated("port".into()),
            ),
            (
                format!("{base}CertificateFile /c\n"),
                VetError::Value("CertificateFile"),
            ),
            (
                base.replace("User batonly", "User root"),
                VetError::Value("User"),
            ),
            (
                base.replace("StrictHostKeyChecking yes", "StrictHostKeyChecking no"),
                VetError::Value("StrictHostKeyChecking"),
            ),
            (
                base.replace("UpdateHostKeys no", "UpdateHostKeys yes"),
                VetError::Value("UpdateHostKeys"),
            ),
            (base.replace("rh-abc", "evil.example"), VetError::HostName),
            (base.replace("rh-abc", "rh-%h"), VetError::Syntax(2)),
            (base.replace("HostName rh-abc\n", ""), VetError::HostName),
            (
                base.replace("Host openclaw-sandbox", "Host *"),
                VetError::Host,
            ),
            (
                base.replace("Host openclaw-sandbox", "Host a b"),
                VetError::Host,
            ),
            (format!("Port 22\n{base}"), VetError::Host),
            (format!("{base}  IdentityFile '/x'\n"), VetError::Syntax(11)),
            (format!("{base}  IdentityFile \"/x\n"), VetError::Syntax(11)),
            (
                format!("{base}  IdentityFile /x # c\n"),
                VetError::Syntax(11),
            ),
            (
                format!("{base}  IdentityFile ${{HOME}}/x\n"),
                VetError::Syntax(11),
            ),
            (
                format!("{base}  IdentityFile /a /b\n"),
                VetError::Syntax(11),
            ),
            (base.replace("Port 22", "Port\r22"), VetError::Syntax(3)),
            ("x".repeat(MAX_OPENCLAW_CONFIG + 1), VetError::TooLarge),
            (String::new(), VetError::Host),
        ];
        for (text, want) in cases {
            assert_eq!(vet_openclaw_config(&text), Err(want), "{text:?}");
        }
    }

    #[test]
    fn master_config_renders_every_option() {
        let a = AttemptName::new("abc").unwrap();
        let cfg = MasterConfig {
            attempt: &a,
            user: SSH_USER,
            key_path: Path::new("/d/mode3/t/id_ed25519"),
            known_hosts_path: Path::new("/d/mode3/t/known_hosts"),
            control_path: Path::new("/tmp/bt-abcdefgh/ctl"),
            connector_program: Path::new("/Applications/Batonly App/batonly-connector"),
        };
        let text = cfg.render().unwrap();
        for line in [
            "User batonly",
            "IdentityFile \"/d/mode3/t/id_ed25519\"",
            "IdentitiesOnly yes",
            "IdentityAgent none",
            "PKCS11Provider none",
            "UserKnownHostsFile \"/d/mode3/t/known_hosts\"",
            "GlobalKnownHostsFile /dev/null",
            "KnownHostsCommand none",
            "StrictHostKeyChecking yes",
            "HostKeyAlias rh-abc",
            "UpdateHostKeys no",
            "ForwardAgent no",
            "ForwardX11 no",
            "ClearAllForwardings yes",
            "PermitLocalCommand no",
            "ControlPath \"/tmp/bt-abcdefgh/ctl\"",
            "ControlPersist yes",
            "ServerAliveInterval 30",
            "ServerAliveCountMax 4",
            "EscapeChar none",
            "ProxyCommand '/Applications/Batonly App/batonly-connector' tunnel attach abc",
        ] {
            assert!(
                text.lines().any(|l| l == line),
                "missing {line:?} in\n{text}"
            );
        }
        assert!(!text.to_ascii_lowercase().contains("sendenv"));
        assert!(!text.to_ascii_lowercase().contains("setenv"));
        assert!(!text.to_ascii_lowercase().contains("\nhost "));
    }

    #[test]
    fn ssh_user_is_a_posix_name() {
        let a = AttemptName::new("abc").unwrap();
        let render = |user: &str| {
            MasterConfig {
                attempt: &a,
                user,
                key_path: Path::new("/k"),
                known_hosts_path: Path::new("/kh"),
                control_path: Path::new("/c"),
                connector_program: Path::new("/p"),
            }
            .render()
        };
        for ok in ["batonly", "ci-user-2", "runner_1"] {
            assert!(render(ok).is_ok(), "{ok:?}");
        }
        for bad in [
            "",
            "-oProxyCommand=x",
            "a b",
            "a\nProxyCommand x",
            "a%h",
            "a$b",
            "a\"x",
        ] {
            assert!(render(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn unsafe_paths_are_refused() {
        let a = AttemptName::new("abc").unwrap();
        for bad in [
            "/x/%h", "/x/$HOME", "/x/\"y", "/x/'y", "/x/\\y", "/x/#y", "/x/\ny", "rel/x",
        ] {
            let cfg = MasterConfig {
                attempt: &a,
                user: SSH_USER,
                key_path: Path::new(bad),
                known_hosts_path: Path::new("/k"),
                control_path: Path::new("/c"),
                connector_program: Path::new("/p"),
            };
            assert!(cfg.render().is_err(), "{bad:?}");
            assert!(proxy_command(Path::new(bad), &[]).is_err(), "{bad:?}");
        }
        assert!(proxy_command(Path::new("/p"), &["tunnel", "x y"]).is_err());
        assert!(proxy_command(Path::new("/p"), &["tunnel", "$(x)"]).is_err());
        assert_eq!(
            proxy_command(Path::new("/p q"), &["tunnel", "refuse"]).unwrap(),
            "'/p q' tunnel refuse"
        );
    }

    #[test]
    fn known_hosts_line_is_openssh_wire_format() {
        let a = AttemptName::new("abc").unwrap();
        let key = [7u8; 32];
        let line = known_hosts_line(&a, &key);
        let mut parts = line.trim_end().split(' ');
        assert_eq!(parts.next(), Some("rh-abc"));
        assert_eq!(parts.next(), Some("ssh-ed25519"));
        let blob = base64::engine::general_purpose::STANDARD
            .decode(parts.next().unwrap())
            .unwrap();
        assert_eq!(&blob[..4], &11u32.to_be_bytes());
        assert_eq!(&blob[4..15], b"ssh-ed25519");
        assert_eq!(&blob[15..19], &32u32.to_be_bytes());
        assert_eq!(&blob[19..], &key);
        assert!(line.starts_with("rh-abc ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI"));
    }
}
