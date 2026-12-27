//! The connector operations that Phase 2D "Pass a card" adds, named once
//! (C6, #1407). **Nothing here is registered:** no row in the lane table, no
//! entry in [`CONFIRM_POLICY`](super::commands::CONFIRM_POLICY), no handler;
//! the daemon refuses each as an unknown command, as it does today. The issue
//! that builds an op moves its [`Planned`] row into the lane table and
//! `CONFIRM_POLICY` in the same pull request, and
//! `no_planned_op_is_registered_too` fails if a name is in both. Two pull
//! requests then never pick two names for one thing.
//!
//! `ask` is the class the op gets (docs/dev/connector.md § Operations the
//! later issues add, issue #1407: a dialog if it widens, changes trust or
//! destroys; never only if it just lowers exposure). C47 settled it (N10):
//! for these ops `Dialog` means the connector needs `confirmed: true`, which
//! the app will add only from the op's command in its `sharing` window, with
//! no system question; a `Never` op may come from any window. The doc table and
//! this list are tested against each other.

use super::commands::Confirm;

/// One planned op.
#[derive(Debug, Clone, Copy)]
pub struct Planned {
    /// The op name, `family.verb`.
    pub op: &'static str,
    /// Its confirmation class (settled by C47, N10).
    pub ask: Confirm,
    /// The issues that build it, as the doc table names them.
    pub issues: &'static str,
}

const fn p(op: &'static str, ask: Confirm, issues: &'static str) -> Planned {
    Planned { op, ask, issues }
}

/// Every planned op, in the doc table's order: by name, in byte order
/// (a new op goes at its place).
pub const PLANNED: &[Planned] = &[
    p("invite.create", Confirm::Dialog, "C12"),
    p("invite.stop_all", Confirm::Never, "C12, C52"),
    p("key.remove", Confirm::Dialog, "C16, C63"),
    p("key.save", Confirm::Dialog, "C16, C63"),
    p("key.signin_cancel", Confirm::Never, "C69"),
    p("key.signin_start", Confirm::Dialog, "C69"),
    p("owner.name_set", Confirm::Dialog, "C12, C44"),
    p("sharing.files_off", Confirm::Never, "C25"),
    p("sharing.files_on", Confirm::Dialog, "C25"),
    p("sharing.words_off", Confirm::Dialog, "C15"),
    p("sharing.words_on", Confirm::Never, "C15"),
];

#[cfg(test)]
mod tests {
    use super::super::commands::{CONFIRM_POLICY, table_ops};
    use super::*;
    use std::collections::BTreeSet;

    const CONNECTOR_MD: &str = include_str!("../../../../docs/dev/connector.md");

    #[test]
    fn names_are_unique_and_shaped() {
        let mut seen = BTreeSet::new();
        for pl in PLANNED {
            assert!(seen.insert(pl.op), "{} twice", pl.op);
            let (family, verb) = pl.op.split_once('.').expect("family.verb");
            for part in [family, verb] {
                assert!(
                    !part.is_empty() && part.chars().all(|c| c.is_ascii_lowercase() || c == '_'),
                    "{}",
                    pl.op
                );
            }
        }
    }

    /// A built op leaves the list in the pull request that registers it.
    #[test]
    fn no_planned_op_is_registered_too() {
        let table: BTreeSet<&str> = table_ops().collect();
        for pl in PLANNED {
            assert!(!table.contains(pl.op), "{} is in the lane table", pl.op);
            assert!(
                !CONFIRM_POLICY.iter().any(|(o, _)| *o == pl.op),
                "{} is in CONFIRM_POLICY",
                pl.op
            );
        }
    }

    /// The list is sorted by name, so two pull requests adding an op add it
    /// at different places (`scripts/docs/sort_rows.py` sorts the doc).
    #[test]
    fn the_planned_ops_are_sorted() {
        for pair in PLANNED.windows(2) {
            assert!(
                pair[0].op < pair[1].op,
                "PLANNED: put `{}` before `{}` (byte order)",
                pair[1].op,
                pair[0].op
            );
        }
    }

    /// The doc table is these rows, in this order.
    #[test]
    fn doc_tables_planned_ops_are_the_list() {
        let s = CONNECTOR_MD
            .split("\n### Operations the later issues add\n")
            .nth(1)
            .expect("connector.md § Operations the later issues add");
        let s = s.split("\n#").next().unwrap_or(s);
        let rows: Vec<Vec<&str>> = s
            .lines()
            .filter_map(|l| l.strip_prefix("| `"))
            .map(|l| l.trim_end_matches(" |").split(" | ").collect())
            .collect();
        assert_eq!(rows.len(), PLANNED.len());
        for (row, pl) in rows.iter().zip(PLANNED) {
            assert_eq!(row[0].trim_end_matches('`'), pl.op);
            let ask = match pl.ask {
                Confirm::Dialog => "dialog",
                Confirm::Never => "never",
            };
            assert_eq!(row[1], ask, "{}", pl.op);
            assert_eq!(row[2], pl.issues, "{}", pl.op);
            // N10: a `dialog` op is sent only from the `sharing` window.
            let window = match pl.ask {
                Confirm::Dialog => "sharing",
                Confirm::Never => "any",
            };
            assert_eq!(row.get(3).copied(), Some(window), "{}", pl.op);
        }
    }
}
