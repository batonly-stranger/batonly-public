//! C104 (#1847): a `connector.toml` with no `[runtime]` section fails the
//! `Connector config` line with its code, so the app's box says the cause
//! (Dee's words) and not the generic sentence. Any other load failure keeps
//! no code.

use super::{CONNECTOR_RUNTIME_MISSING, ConnectorConfig, Status, config_load_failure};
use std::path::Path;

const PATH: &str = "/home/b/.local/share/batonly/connector/connector.toml";

#[test]
fn a_file_with_no_runtime_section_gets_its_code() {
    let e = ConnectorConfig::parse("[[agents]]\nid = \"research\"\nname = \"Research\"\n")
        .expect_err("no [runtime] section")
        .to_string();
    let c = config_load_failure(&e, Path::new(PATH));
    assert_eq!(c.status, Status::Fail);
    assert_eq!(
        c.code.as_ref().map(|k| k.code),
        Some(CONNECTOR_RUNTIME_MISSING),
        "{e}"
    );
    assert_eq!(c.code.unwrap().params, vec![]);
}

#[test]
fn another_load_failure_has_no_code() {
    let c = config_load_failure("connector.toml: not valid TOML", Path::new(PATH));
    assert!(c.code.is_none());
}
