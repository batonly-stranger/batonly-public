#!/usr/bin/env python3
"""The order and sorted-list checks of the Rust tests, without a build.

A pull request into a phase branch runs only the quick jobs (clippy, no
tests), so a list put out of order there first fails on a merge-train/ batch
or the tip (train 117: `the_api_object_is_sorted`). These checks read the same
files as the Rust tests named below, the same way, and say the same thing.
The Rust tests stay; this script is their early copy, run on every pull
request by the `release scripts (channels)` job of ci.yml.
`scripts/ci/test_order_checks.py` keeps the two in step: each check passes on
the current files and fails on a copy with an entry out of order, and the
Rust test's text is pinned.

    python3 -I scripts/ci/order-checks.py [--root DIR]

Exit 0 when every check passes, 1 with one line per failure. Also runs
`scripts/docs/sort_rows.py --check` (the doc lists it sorts) and
`scripts/docs/long_bullets.py --check` (a bullet of docs/dev/connector.md
over 2,000 characters that a pull request changed; C98, #1813). Reads files
only; standard library only (Python 3.9).
"""
import argparse
import os
import re
import subprocess
import sys

API_TS = "apps/desktop/src/lib/api.ts"
THREAT = "docs/security/threat-model.md"
GUARD = "docs/dev/guard.md"
APP_COMMANDS = "apps/desktop/src-tauri/src/app_commands.rs"
DESKTOP_LIB = "apps/desktop/src-tauri/src/lib.rs"
CONNECTOR_MD = "docs/dev/connector.md"
PLANNED_RS = "crates/batonly-connector/src/daemon/planned_ops.rs"
UI_CONTRACT = "docs/dev/ui-contract.md"
SERVER_RS = "crates/batonly-connector/src/control/server.rs"
CONNECTOR_SRC = "crates/batonly-connector/src"
STOP_RS = "crates/batonly-connector/src/reply_check/normalise.rs"


class Fail(Exception):
    """A check failed; the message says what to move."""


def read(root, rel):
    with open(os.path.join(root, rel), encoding="utf-8") as fh:
        return fh.read()


def lines(text):
    """Rust's str::lines: split on \\n, drop one trailing \\r per line."""
    out = text.split("\n")
    if out and out[-1] == "":
        out.pop()
    return [l[:-1] if l.endswith("\r") else l for l in out]


def strictly_sorted(names, what):
    for a, b in zip(names, names[1:]):
        if not a < b:
            raise Fail(f"{what}: put `{b}` before `{a}` (byte order)")


def string_list(src, start, what):
    """The "strings" of a Rust slice literal that begins at `start`."""
    at = src.find(start)
    if at < 0:
        raise Fail(f"{what}: `{start}` not found")
    body = strip_comments(src[at + len(start):])
    end = body.find("];")
    if end < 0:
        raise Fail(f"{what}: the end of the list not found")
    return plain_strings(body[:end], what)


def strip_comments(src):
    """Rust source without // and /* */ comments (the lists read here hold
    no string with // or /* in it)."""
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    return "\n".join(l.split("//", 1)[0] for l in src.split("\n"))


def plain_strings(body, what):
    """The "string" literals of `body`; one with an escape fails (the copy
    would not read it as Rust does)."""
    if re.search(r'"[^"]*\\', body):
        raise Fail(f"{what}: a string with an escape (update scripts/ci/order-checks.py)")
    return re.findall(r'"([^"]*)"', body)


# ---- apps/desktop/src-tauri ------------------------------------------------

def api_object(root):
    """lib.rs `the_api_object_is_sorted`."""
    src = read(root, API_TS)
    marker = "\nexport const api = {\n"
    if marker not in src:
        raise Fail("the api object in src/lib/api.ts not found")
    body = src.split(marker, 1)[1].split("\n};", 1)[0]
    names = []
    for l in lines(body):
        if not l.startswith("  "):
            continue
        l = l[2:]
        if l[:1].isascii() and l[:1].isalpha():
            names.append(re.split(r"[^A-Za-z0-9]", l, maxsplit=1)[0])
    if len(names) <= 10:
        raise Fail("no names in the api object")
    strictly_sorted(names, "src/lib/api.ts, the api object")


def ap5_bullets(root):
    """lib.rs `the_threat_model_ap5_bullets_are_in_label_order`."""
    doc = read(root, THREAT)
    if "\n#### AP-5 in detail\n" not in doc:
        raise Fail("the `#### AP-5 in detail` heading in threat-model.md not found")
    detail = doc.split("\n#### AP-5 in detail\n", 1)[1].split("\nAP-5's commands, as registered", 1)[0]
    for name in ("Existing control:", "Gap:"):
        ls = lines(detail)
        i = 0
        while i < len(ls) and ls[i] != name:
            i += 1
        i += 1
        while i < len(ls) and not ls[i].strip():
            i += 1
        bullets = []
        while i < len(ls) and ls[i].startswith("- "):
            bullets.append(ls[i])
            i += 1
        if not bullets:
            raise Fail(f"threat-model.md AP-5 in detail: no `{name}` list")
        if bullets[0].startswith("- **"):
            raise Fail(f"threat-model.md AP-5 {name} the first bullet has no label: {bullets[0]}")
        labels = []
        for b in bullets[1:]:
            if not b.startswith("- **") or ":**" not in b:
                raise Fail(f"threat-model.md AP-5 {name} a bullet with no `**label:**`: {b}")
            labels.append(b[4:].split(":**", 1)[0])
        strictly_sorted(labels, f"threat-model.md AP-5 {name} (bold labels)")


def guard_sharing(root):
    """windows/tests.rs `the_guard_doc_lists_the_sharing_commands_sorted` (the order only)."""
    doc = read(root, GUARD)
    marker = "\n### `sharing` in detail\n"
    if marker not in doc:
        raise Fail("guard.md § `sharing` in detail not found")
    ls = lines(doc.split(marker, 1)[1])
    i = 0
    while i < len(ls) and not ls[i].startswith("- `"):
        i += 1
    names = []
    while i < len(ls) and ls[i].startswith("- `"):
        rest = ls[i][3:]
        if "`" in rest:
            names.append(rest.split("`", 1)[0])
        i += 1
    if not names:
        raise Fail("guard.md § `sharing` in detail: no commands listed")
    strictly_sorted(names, "guard.md § `sharing` in detail (python3 -I scripts/docs/sort_rows.py)")


def app_commands(root):
    return string_list(read(root, APP_COMMANDS), "pub const APP_COMMANDS: &[&str] = &[", "app_commands.rs")


def command_list(root):
    """windows/tests.rs `the_command_list_is_sorted`."""
    strictly_sorted(app_commands(root), "app_commands.rs and generate_handler! in lib.rs")


def handler_list(src, start_marker, end_marker):
    if start_marker not in src:
        raise Fail("generate_handler! in lib.rs not found")
    block = src.split(start_marker, 1)[1].split(end_marker, 1)[0]
    return [c.strip().rsplit("::", 1)[-1] for c in block.split(",") if c.strip()]


def handler_is_the_list(root):
    """windows/tests.rs `the_command_list_is_what_the_app_registers`."""
    registered = handler_list(read(root, DESKTOP_LIB), "invoke_handler(tauri::generate_handler![", "])")
    listed = app_commands(root)
    if registered != listed:
        for i, (a, b) in enumerate(zip(registered, listed)):
            if a != b:
                raise Fail(f"generate_handler! in lib.rs and app_commands.rs differ at entry {i + 1}: `{a}` and `{b}`")
        raise Fail(f"generate_handler! in lib.rs has {len(registered)} commands, app_commands.rs {len(listed)}")
    if len(set(listed)) != len(listed):
        raise Fail("app_commands.rs names a command twice")


def threat_model_commands(root):
    """lib.rs `the_threat_model_lists_every_registered_command`."""
    src = read(root, DESKTOP_LIB)
    start = src.find("generate_handler![")
    if start < 0:
        raise Fail("generate_handler! in lib.rs not found")
    start += len("generate_handler![")
    end = src.find("]", start)
    if end < 0:
        raise Fail("generate_handler! in lib.rs: its end not found")
    registered = sorted(c.strip().rsplit("::", 1)[-1] for c in src[start:end].split(",") if c.strip())
    ls = lines(read(root, THREAT))
    i = 0
    while i < len(ls) and not ls[i].startswith("AP-5's commands, as registered"):
        i += 1
    if i == len(ls):
        raise Fail("threat-model.md: the AP-5 command list not found")
    i += 1
    while i < len(ls) and not ls[i].strip():
        i += 1
    listed = []
    while i < len(ls) and ls[i].startswith("- `"):
        l = ls[i]
        while l.startswith("- `"):
            l = l[3:]
        listed.append(l.rstrip("`"))
        i += 1
    if not registered:
        raise Fail("no registered commands found")
    if listed != registered:
        missing = sorted(set(registered) - set(listed))
        extra = sorted(set(listed) - set(registered))
        raise Fail("update the list under AP-5 in threat-model.md (one command per line, alphabetical)"
                   + (f"; missing {missing}" if missing else "") + (f"; not registered {extra}" if extra else "")
                   + ("" if missing or extra else "; out of order"))


# ---- crates/batonly-connector ----------------------------------------------

def section(doc, heading):
    marker = f"\n{heading}\n"
    if marker not in doc:
        raise Fail(f"the doc has no {heading}")
    s = doc.split(marker, 1)[1]
    return s.split("\n#", 1)[0]


def skill_switch_bullets(root):
    """daemon/doc_tables.rs `doc_tables_the_skill_switch_bullets_are_sorted`."""
    ls = lines(section(read(root, CONNECTOR_MD), "### Switching skills on (Phase 2D, C19)"))
    i = 0
    while i < len(ls) and not ls[i].startswith("- "):
        i += 1
    labels = []
    while i < len(ls) and (ls[i].startswith("- ") or ls[i].startswith("  ")):
        if ls[i].startswith("- **"):
            rest = ls[i][4:]
            labels.append(rest.split("**", 1)[0])
        i += 1
    if len(labels) <= 2:
        raise Fail("no bullets under Switching skills on")
    strictly_sorted(labels, "connector.md § Switching skills on (bold labels; python3 -I scripts/docs/sort_rows.py)")


def planned_ops(root):
    """daemon/planned_ops.rs `the_planned_ops_are_sorted`."""
    src = read(root, PLANNED_RS)
    start = "pub const PLANNED: &[Planned] = &["
    at = src.find(start)
    if at < 0:
        raise Fail("planned_ops.rs: PLANNED not found")
    body = strip_comments(src[at + len(start):]).split("];", 1)[0]
    ops = re.findall(r'\bp\(\s*"([^"]*)"', body)
    if not ops:
        raise Fail("planned_ops.rs: no ops in PLANNED")
    # Every entry must be p("op", ...): anything else is not read here.
    if len(re.findall(r"\bp\(", body)) != len(ops) or re.search(r"\bPlanned\s*\{", body):
        raise Fail("planned_ops.rs: a PLANNED entry not written p(\"op\", ...) (update scripts/ci/order-checks.py)")
    plain_strings(body, "planned_ops.rs PLANNED")
    strictly_sorted(ops, "PLANNED")


def first_cells(doc, header):
    ls = lines(doc)
    i = 0
    while i < len(ls) and ls[i].strip() != header:
        i += 1
    if i == len(ls):
        raise Fail(f"no table with the header {header}")
    i += 2
    out = []
    while i < len(ls) and ls[i].startswith("|"):
        inner = ls[i].strip()
        inner = inner[1:] if inner.startswith("|") else inner
        inner = inner[:-1] if inner.endswith("|") else inner
        out.append(inner.split(" | ")[0].strip())
        i += 1
    return out


UI_TABLES = (
    "| Command | Arguments | Returns | Journey |",
    "| Op | Dialog? | The dialog is built from, or why not |",
    "| Method | Kind | Feature group | Proving tests (names) | Desktop caller | Live evidence | Status |",
)


def ui_contract_tables(root):
    """control/doc_methods_tests.rs `control_the_ui_contract_tables_are_sorted`."""
    doc = read(root, UI_CONTRACT)
    for header in UI_TABLES:
        cells = first_cells(doc, header)
        if not cells:
            raise Fail(f"ui-contract.md, the table {header}: no rows")
        for a, b in zip(cells, cells[1:]):
            if not a <= b:
                raise Fail(f"ui-contract.md, the table {header}: put the row {b} before {a} "
                           "(byte order of the first cell; python3 -I scripts/docs/sort_rows.py)")


def _module_file(root, segments):
    """The file of the connector module `crate::a::b` (a/b.rs or a/b/mod.rs)."""
    base = os.path.join(root, CONNECTOR_SRC, *segments)
    for path in ((base + ".rs") if segments else os.path.join(base, "lib.rs"), os.path.join(base, "mod.rs")):
        if os.path.isfile(path):
            return path
    raise Fail(f"server.rs: no module crate::{'::'.join(segments)} (update scripts/ci/order-checks.py)")


def _const_str(root, path, depth=0):
    """The value of the `&str` const at `crate::a::b::NAME` in the connector
    crate, following `use x::NAME as ALIAS;` re-exports (relative to the
    module, or from `crate::`). Anything else fails loudly."""
    parts = path.split("::")
    if parts[0] != "crate" or len(parts) < 2 or depth > 4:
        raise Fail(f"server.rs: cannot read the op name {path} (update scripts/ci/order-checks.py)")
    module, name = parts[1:-1], parts[-1]
    with open(_module_file(root, module), encoding="utf-8") as fh:
        text = fh.read()
    found = re.findall(r"^\s*(?:pub(?:\([a-z]+\))? )?const " + re.escape(name) + r': &str = "([^"]*)";', text, re.M)
    if len(found) == 1:
        return found[0]
    uses = re.findall(r"^\s*(?:pub(?:\([a-z]+\))? )?use ([A-Za-z0-9_:]+?)(?: as " + re.escape(name) + r")?;", text, re.M)
    targets = [u for u in uses if u.endswith("::" + name) or re.search(r"\buse " + re.escape(u) + " as " + re.escape(name) + ";", text)]
    if len(targets) == 1:
        t = targets[0]
        return _const_str(root, t if t.startswith("crate::") else "::".join(["crate"] + module + [t]), depth + 1)
    raise Fail(f"server.rs: cannot read the op name {path} (update scripts/ci/order-checks.py)")


def _op_names(root, body):
    """The first element of each top-level tuple of a slice literal body."""
    body = strip_comments(body)
    names, depth, i = [], 0, 0
    while i < len(body):
        c = body[i]
        if c == '"':
            j = body.index('"', i + 1)
            i = j + 1
            continue
        if c in "([{":
            depth += 1
            if c == "(" and depth == 1:
                m = re.match(r'\s*(?:"([^"]*)"|([A-Za-z_][A-Za-z0-9_:]*))\s*,', body[i + 1:])
                if not m:
                    raise Fail("server.rs: an op entry that does not start with a name")
                ref = m.group(2)
                if ref is not None and "::" not in ref:
                    ref = "crate::control::server::" + ref  # a const of server.rs itself
                names.append(m.group(1) if m.group(1) is not None else _const_str(root, ref))
        elif c in ")]}":
            depth -= 1
            if depth < 0:
                break
        i += 1
    # The walk above knows strings, not char literals or escapes: fail on those.
    if "'" in body[:i].replace("'static", ""):
        raise Fail("server.rs: a char literal in an op list (update scripts/ci/order-checks.py)")
    if depth >= 0:
        raise Fail("server.rs: the end of an op list not found")
    plain_strings(body[:i], "server.rs op list")
    return names


def _slice_body(src, name):
    at = src.find(f"pub(crate) const {name}:")
    if at < 0:
        raise Fail(f"server.rs: {name} not found")
    at = src.find("&[", src.find("=", at))
    return src[at + 2:]


def op_lists(root):
    """control/doc_methods_tests.rs `control_the_op_lists_are_sorted`."""
    src = read(root, SERVER_RS)
    for name in ("READ_OPS", "QUEUE_OPS"):
        ops = _op_names(root, _slice_body(src, name))
        if len(ops) < 5:
            raise Fail(f"server.rs {name}: too few ops read")
        strictly_sorted(ops, f"server.rs {name}")


def stop_words(root):
    """reply_check/tests.rs `stopword_table_is_sorted_for_binary_search` (the order part)."""
    words = string_list(read(root, STOP_RS), "pub(crate) const STOP: &[&str] = &[", "normalise.rs STOP")
    if len(words) < 10:
        raise Fail("normalise.rs STOP: too few words read")
    strictly_sorted(words, "normalise.rs STOP (sorted for binary search)")


# (name, the Rust test it copies, the check)
CHECKS = (
    ("api object", "apps/desktop/src-tauri/src/lib.rs the_api_object_is_sorted", api_object),
    ("AP-5 bullets", "apps/desktop/src-tauri/src/lib.rs the_threat_model_ap5_bullets_are_in_label_order", ap5_bullets),
    ("AP-5 commands", "apps/desktop/src-tauri/src/lib.rs the_threat_model_lists_every_registered_command", threat_model_commands),
    ("guard sharing", "apps/desktop/src-tauri/src/windows/tests.rs the_guard_doc_lists_the_sharing_commands_sorted", guard_sharing),
    ("command list", "apps/desktop/src-tauri/src/windows/tests.rs the_command_list_is_sorted", command_list),
    ("handler list", "apps/desktop/src-tauri/src/windows/tests.rs the_command_list_is_what_the_app_registers", handler_is_the_list),
    ("skill switch", "crates/batonly-connector/src/daemon/doc_tables.rs doc_tables_the_skill_switch_bullets_are_sorted", skill_switch_bullets),
    ("planned ops", "crates/batonly-connector/src/daemon/planned_ops.rs the_planned_ops_are_sorted", planned_ops),
    ("ui-contract tables", "crates/batonly-connector/src/control/doc_methods_tests.rs control_the_ui_contract_tables_are_sorted", ui_contract_tables),
    ("op lists", "crates/batonly-connector/src/control/doc_methods_tests.rs control_the_op_lists_are_sorted", op_lists),
    ("stop words", "crates/batonly-connector/src/reply_check/tests.rs stopword_table_is_sorted_for_binary_search", stop_words),
)


def run(root):
    """[(name, None or the failure)] for every check."""
    out = []
    for name, _, check in CHECKS:
        try:
            check(root)
            out.append((name, None))
        except Fail as e:
            out.append((name, str(e)))
        except (OSError, UnicodeDecodeError, ValueError) as e:
            out.append((name, f"could not read: {e}"))
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--root", default=os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
    args = ap.parse_args(argv)
    bad = 0
    for (name, failure), (_, test, _) in zip(run(args.root), CHECKS):
        if failure:
            bad += 1
            print(f"FAIL {name} ({test}): {failure}")
        else:
            print(f"ok   {name}")
    for script in ("sort_rows.py", "long_bullets.py"):
        path = os.path.join(args.root, "scripts", "docs", script)
        r = subprocess.run([sys.executable, "-I", path, "--check"], capture_output=True, text=True, timeout=60)
        if r.returncode != 0:
            bad += 1
            print(f"FAIL scripts/docs/{script} --check: {(r.stdout + r.stderr).strip()[:500]}")
        else:
            print(f"ok   scripts/docs/{script} --check")
            if script == "long_bullets.py":
                # How many are left (C98: the check reports it).
                print("     " + r.stdout.strip().split("\n")[0])
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
