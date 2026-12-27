//! ui-contract.md § 5.12, the method index, against the code: its first
//! table lists exactly the ops the socket serves, each with the kind and
//! the `hello` group the code gives it, and every test and Tauri command
//! it names exists. Any platform (the socket tests in `tests.rs` are Unix
//! only).

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::Path;

use super::server::{FEATURES, Kind, QUEUE_OPS, READ_OPS, SUBSCRIBE_OP, feature_of, kind_of};

const DOC: &str = include_str!("../../../../docs/dev/ui-contract.md");

const HEADER: [&str; 7] = [
    "Method",
    "Kind",
    "Feature group",
    "Proving tests (names)",
    "Desktop caller",
    "Live evidence",
    "Status",
];

const STATUSES: &[&str] = &[
    "Tested",
    "Handler tested",
    "Partly tested",
    "Table only",
    "NO TEST",
];

fn cells(line: &str) -> Vec<String> {
    let inner = line.trim();
    let inner = inner.strip_prefix('|').unwrap_or(inner);
    let inner = inner.strip_suffix('|').unwrap_or(inner);
    inner.split('|').map(|c| c.trim().to_owned()).collect()
}

fn unticked(cell: &str) -> &str {
    cell.trim().trim_matches('`')
}

/// The rows of the first table under `### 5.12`, header checked.
fn index_rows() -> Vec<Vec<String>> {
    let (_, after) = DOC
        .split_once("\n### 5.12 ")
        .expect("ui-contract.md has no `### 5.12` heading (the method index)");
    let section = after.split("\n### ").next().unwrap_or(after);
    let table: Vec<&str> = section
        .lines()
        .skip_while(|l| !l.trim_start().starts_with('|'))
        .take_while(|l| l.trim_start().starts_with('|'))
        .collect();
    assert!(table.len() > 2, "§ 5.12 has no method table");
    assert_eq!(cells(table[0]), HEADER, "§ 5.12's table header");
    table[2..]
        .iter()
        .map(|l| {
            let c = cells(l);
            assert_eq!(c.len(), HEADER.len(), "§ 5.12: a row without 7 cells: {l}");
            c
        })
        .collect()
}

/// Every op the socket answers: `hello`, the reads, `events.subscribe`
/// and the queue's ops (`test.*` is not among them).
fn served() -> BTreeSet<&'static str> {
    std::iter::once("hello")
        .chain(READ_OPS.iter().map(|(o, _)| *o))
        .chain(std::iter::once(SUBSCRIBE_OP))
        .chain(QUEUE_OPS.iter().map(|(o, _)| *o))
        .collect()
}

fn kind_word(op: &str) -> &'static str {
    if op == "hello" {
        assert_eq!(kind_of(op), None, "`hello` is answered before any op");
        return "handshake";
    }
    match kind_of(op) {
        Some(Kind::Read) => "read",
        Some(Kind::Queued) => "queued",
        Some(Kind::Safety) => "safety",
        Some(Kind::Subscribe) => "subscribe",
        None => panic!("`{op}` is listed as served and `kind_of` refuses it"),
    }
}

#[test]
fn control_the_documented_method_index_is_the_ops_the_socket_serves() {
    let mut doc: BTreeMap<String, (String, String)> = BTreeMap::new();
    for row in index_rows() {
        let op = unticked(&row[0]).to_owned();
        let kind = row[1].clone();
        let feature = unticked(&row[2]).to_owned();
        assert!(
            doc.insert(op.clone(), (kind, feature)).is_none(),
            "§ 5.12 lists `{op}` twice"
        );
    }
    let served = served();
    let listed: BTreeSet<&str> = doc.keys().map(String::as_str).collect();
    let missing: Vec<_> = served.difference(&listed).collect();
    let extra: Vec<_> = listed.difference(&served).collect();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "ui-contract.md § 5.12's method index is not the socket's ops: \
         served but not listed {missing:?}; listed but not served {extra:?}"
    );
    for (op, (kind, feature)) in &doc {
        assert_eq!(kind, kind_word(op), "§ 5.12: the Kind of `{op}`");
        let want = feature_of(op).unwrap_or("-");
        assert_eq!(feature, want, "§ 5.12: the Feature group of `{op}`");
        if want != "-" {
            assert!(
                FEATURES.contains(&want),
                "`{op}`: `{want}` is not in FEATURES"
            );
        }
    }
    // Every group `hello` names has at least one op.
    for f in FEATURES {
        assert!(
            doc.values().any(|(_, g)| g == f),
            "no op of § 5.12 is in `{f}`"
        );
    }
}

/// Every `fn` name under `dir`'s `.rs` files (build output and
/// dependencies left out).
fn fn_names(dir: &Path, out: &mut HashSet<String>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let path = e.path();
        let name = e.file_name().to_string_lossy().into_owned();
        let Ok(ty) = e.file_type() else { continue };
        if ty.is_dir() {
            if !(name.starts_with('.')
                || ["target", "node_modules", "dist"].contains(&name.as_str()))
            {
                fn_names(&path, out);
            }
        } else if ty.is_file()
            && path.extension().is_some_and(|x| x == "rs")
            && let Ok(src) = std::fs::read_to_string(&path)
        {
            for (i, _) in src.match_indices("fn ") {
                let before = src[..i].chars().next_back();
                if before.is_some_and(|c| c.is_alphanumeric() || c == '_') {
                    continue;
                }
                let ident: String = src[i + 3..]
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                let next = src[i + 3 + ident.len()..].chars().next();
                if !ident.is_empty() && matches!(next, Some('(' | '<')) {
                    out.insert(ident);
                }
            }
        }
    }
}

/// The `snake_case` names in backticks in `cell` (op names hold a dot,
/// so they are not among them).
fn cited(cell: &str) -> Vec<&str> {
    cell.split('`')
        .skip(1)
        .step_by(2)
        .filter(|t| {
            t.contains('_')
                && t.starts_with(|c: char| c.is_ascii_lowercase())
                && t.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        })
        .collect()
}

#[test]
fn control_the_cited_tests_exist() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut names = HashSet::new();
    fn_names(&root.join("crates"), &mut names);
    fn_names(&root.join("apps"), &mut names);
    assert!(
        names.contains("control_the_cited_tests_exist"),
        "the walk did not find this test's own source under {}",
        root.display()
    );
    let mut absent = Vec::new();
    for row in index_rows() {
        let op = unticked(&row[0]);
        let status = row[6].as_str();
        assert!(
            STATUSES.contains(&status),
            "§ 5.12: `{op}` has Status {status:?}, not one of {STATUSES:?}"
        );
        let tests = cited(&row[3]);
        assert_eq!(
            tests.is_empty(),
            status == "NO TEST",
            "§ 5.12: `{op}` is {status:?} and cites {tests:?}"
        );
        // Proving tests, Desktop caller and Live evidence.
        for cell in &row[3..6] {
            for name in cited(cell) {
                if !names.contains(name) {
                    absent.push(format!("`{op}`: {name}"));
                }
            }
        }
    }
    assert!(
        absent.is_empty(),
        "ui-contract.md § 5.12 cites a name with no `fn` of that name under crates/ or apps/: {absent:?}"
    );
}

/// The first cell of each body row of `doc`'s table whose header row is
/// `header`.
fn first_cells<'a>(doc: &'a str, header: &str) -> Vec<&'a str> {
    let mut lines = doc.lines().skip_while(|l| l.trim() != header);
    assert!(lines.next().is_some(), "no table with the header {header}");
    lines
        .skip(1)
        .take_while(|l| l.starts_with('|'))
        .map(|l| cells_ref(l)[0])
        .collect()
}

fn cells_ref(line: &str) -> Vec<&str> {
    let inner = line.trim();
    let inner = inner.strip_prefix('|').unwrap_or(inner);
    let inner = inner.strip_suffix('|').unwrap_or(inner);
    inner.split(" | ").map(str::trim).collect()
}

/// ui-contract.md's § 0.1, § 5.6 and § 5.12 tables are sorted by their
/// first cell, in byte order, so two pull requests adding a row add it at
/// different places (`scripts/docs/sort_rows.py` sorts them).
#[test]
fn control_the_ui_contract_tables_are_sorted() {
    for header in [
        "| Command | Arguments | Returns | Journey |",
        "| Op | Dialog? | The dialog is built from, or why not |",
        "| Method | Kind | Feature group | Proving tests (names) | Desktop caller | Live evidence | Status |",
    ] {
        for pair in first_cells(DOC, header).windows(2) {
            assert!(
                pair[0] <= pair[1],
                "ui-contract.md, the table {header}: put the row {} before {} \
                 (byte order of the first cell; python3 -I scripts/docs/sort_rows.py)",
                pair[1],
                pair[0]
            );
        }
    }
}

/// `READ_OPS` and `QUEUE_OPS` are sorted by op, so two pull requests
/// adding an op add it at different places.
#[test]
fn control_the_op_lists_are_sorted() {
    for (name, list) in [("READ_OPS", READ_OPS), ("QUEUE_OPS", QUEUE_OPS)] {
        for pair in list.windows(2) {
            assert!(
                pair[0].0 < pair[1].0,
                "server.rs {name}: put `{}` before `{}` (byte order)",
                pair[1].0,
                pair[0].0
            );
        }
    }
}
