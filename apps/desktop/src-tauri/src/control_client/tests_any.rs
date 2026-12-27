//! The client's pure decisions that the Windows path uses, run on every
//! platform (#387 PR E2c): the pipe's name from the connector's folder, the
//! pointer file naming a pipe, the pointer's codes (`pipe_taken`), and the
//! verdict on the server's user. The round trips over a real pipe are in
//! `tests_windows` (Windows only). Every test is named `control_client_*`;
//! none signals a process.

use super::*;

/// Two different users of this platform's kind: this one and another.
fn two_users() -> (socket::User, socket::User) {
    #[cfg(unix)]
    {
        (501, 0)
    }
    #[cfg(windows)]
    {
        let sid = |rid: u8| {
            batonly_winpipe::UserSid::from_bytes(&[
                1, 2, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, rid, 3, 0, 0,
            ])
            .unwrap()
        };
        (sid(1), sid(2))
    }
}

/// A data folder with its `connector` folder.
fn data_folder() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let data = std::path::absolute(dir.path()).unwrap();
    std::fs::create_dir(data.join("connector")).unwrap();
    (dir, data)
}

/// A folder's absolute path as this platform writes one.
fn abs_folder() -> &'static Path {
    if cfg!(windows) {
        Path::new(r"C:\Users\sam\AppData\Roaming\batonly")
    } else {
        Path::new("/srv/batonly-data")
    }
}

/// The pipe's name is the connector's rule, a known answer per platform
/// (the same as the connector's own test): the prefix and 16 hex digits of
/// the folder's hash. On Windows it is the endpoint the client derives.
#[test]
fn control_client_the_pipe_name_is_the_connectors_rule() {
    let name = socket::expected_pipe(abs_folder()).unwrap();
    let h = if cfg!(windows) {
        "090a7f0d0b207d72"
    } else {
        "0ab866e1dc3de08b"
    };
    assert_eq!(
        name,
        PathBuf::from(format!(r"\\.\pipe\batonly-connector-{h}"))
    );
    // Another folder, another name.
    assert_ne!(
        socket::expected_pipe(&abs_folder().join("other")).unwrap(),
        name
    );
    #[cfg(windows)]
    {
        let me = socket::current_user().unwrap();
        assert_eq!(
            socket::expected_endpoint(abs_folder(), &me, &|_| None).unwrap(),
            name
        );
    }
}

/// A folder whose path is not UTF-8 has no pipe: the client's own code,
/// `control_path_unavailable` with `path_not_utf8`, is why it can't
/// connect.
#[cfg(unix)]
#[test]
fn control_client_a_folder_that_is_not_utf8_has_no_pipe() {
    use std::os::unix::ffi::OsStrExt as _;
    let p = Path::new(std::ffi::OsStr::from_bytes(b"/srv/\xff"));
    let c = socket::expected_pipe(p).unwrap_err();
    assert_eq!(c.code, "control_path_unavailable");
    assert_eq!(Value::Object(c.params), json!({"problem": "path_not_utf8"}));
}

/// A pointer file naming the pipe is read as that name, and used only when
/// it is the one the client derives; any other (another letter case
/// included: names are compared as text) is `control_path_unsafe` with
/// `not_expected_path` and the expected name.
#[test]
fn control_client_a_pipe_in_the_pointer_is_used_only_when_expected() {
    let (_dir, data) = data_folder();
    let name = socket::expected_pipe(&data).unwrap();
    std::fs::write(
        socket::pointer_path(&data),
        json!({"path": name.to_str().unwrap(), "boot": "b1"}).to_string(),
    )
    .unwrap();
    let pointer = read_pointer(&data);
    assert_eq!(pointer, Pointer::Path(name.clone()));
    assert_eq!(
        target(Ok(name.clone()), pointer, || panic!("not asked")),
        Ok(name.clone())
    );
    let other = PathBuf::from(name.to_str().unwrap().to_uppercase());
    let Err(Unreached::Unreachable(e)) = target(Ok(name.clone()), Pointer::Path(other), || {
        panic!("not asked")
    }) else {
        panic!("another name was accepted");
    };
    assert_eq!(e.code, code::CONTROL_PATH_UNSAFE);
    assert_eq!(
        Value::Object(e.params),
        json!({"path": name.to_str().unwrap(), "problem": code::NOT_EXPECTED_PATH})
    );
}

/// The connector's pointer codes for a pipe are passed on as they are:
/// `pipe_taken` (a pipe of its name another process made first) and
/// `control_path_unavailable`; nothing is connected to.
#[test]
fn control_client_the_pipes_pointer_codes_are_passed_on() {
    let (_dir, data) = data_folder();
    let name = socket::expected_pipe(&data).unwrap();
    for written in [
        json!({"code": "control_path_unsafe", "params": {"path": name.to_str().unwrap(), "problem": "pipe_taken"}}),
        json!({"code": "control_path_unavailable", "params": {"problem": "path_not_utf8"}}),
        json!({"code": "control_path_unavailable", "params": {}}),
    ] {
        std::fs::write(socket::pointer_path(&data), written.to_string()).unwrap();
        let got = target(Ok(name.clone()), read_pointer(&data), || {
            panic!("not asked")
        });
        let Err(u) = got else {
            panic!("{written}: connected");
        };
        let e = u.error();
        assert_eq!(
            json!({"code": e.code, "params": Value::Object(e.params)}),
            written
        );
    }
}

/// The verdict on the server's user, the same on both platforms: the same
/// user passes; another is `server_not_same_user`; no answer (on Windows a
/// server process this user may not open: access denied, or one that has
/// ended) is `connect_failed`. Nothing is sent in either case.
#[test]
fn control_client_the_server_user_verdict() {
    let (me, other) = two_users();
    assert_eq!(server_verdict(me, &Ok(me)), Ok(()));
    let refused = server_verdict(me, &Ok(other)).unwrap_err();
    assert_eq!(refused.error().code, code::SERVER_NOT_SAME_USER);
    for unread in [
        io::Error::from_raw_os_error(5),
        io::Error::other("the pipe's server process has ended"),
    ] {
        let failed = server_verdict(me, &Err(unread)).unwrap_err();
        assert_eq!(failed, Unreached::ConnectFailed);
        assert_eq!(failed.error().code, code::CONNECT_FAILED);
    }
}

/// errors.md § "Approve and stop asking" codes lists exactly the codes
/// the app decides itself ([`ops::APP_CODES`]), no more, no less.
#[test]
fn control_client_the_documented_approve_and_allow_codes_are_the_apps() {
    const DOC: &str = include_str!("../../../../../docs/protocol/errors.md");
    let section = DOC
        .split("\n## \"Approve and stop asking\" codes (B only, #407 part 2)\n")
        .nth(1)
        .expect("errors.md has the approve and stop asking section");
    let section = section.split("\n## ").next().unwrap_or(section);
    let mut documented: Vec<&str> = section
        .lines()
        .filter_map(|l| l.strip_prefix("| `"))
        .filter_map(|l| l.split_once("` |").map(|(c, _)| c))
        .collect();
    documented.sort_unstable();
    let mut codes = super::ops::APP_CODES.to_vec();
    codes.sort_unstable();
    assert_eq!(documented, codes);
    assert!(section.contains("`revocation_in_progress`"));
}
