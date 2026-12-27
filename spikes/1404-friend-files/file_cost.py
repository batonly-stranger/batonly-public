"""C3 (#1404): pages and owner's cost for a friend's text file, from the
connector's own limits (crates/batonly-connector/src/runtime/files.rs,
openclaw/mod.rs, hermes/mod.rs). Arithmetic only; no model is called.

Assumptions, stated so they can be argued with:
- a page of plain English text is about 3,000 bytes (500 words);
- a token is about 4 bytes of English text;
- input prices: 3 USD per million tokens (a mid-priced model) and 0.30 USD
  (a cheap one), list price, no prompt caching (caching lowers the repeats).

Usage: python3 -I file_cost.py
"""
import math

KIB = 1024
PAGE = 3000
BYTES_PER_TOKEN = 4
PRICES = (3.00, 0.30)  # USD per million input tokens

# Owner pays, file turns off (the app never turns them on: C25).
INLINE = {"OpenClaw": 63 * KIB, "Hermes": 16 * KIB}
# Room for file text in one file turn when file turns are on.
TURN = {"OpenClaw": 63 * KIB - 384 - 768, "Hermes": 128 * KIB - 384 - 768}
MAX_FILE = 1024 * KIB  # MAX_FILE_TEXT_BYTES


def pages(n_bytes):
    return n_bytes // PAGE


def file_turn_tokens(size, per_turn):
    """Input tokens to deliver a file in file turns, then the friend's message.
    Turn k carries the k pieces so far; the friend's message carries all n."""
    n = math.ceil(size / per_turn)
    piece = per_turn / BYTES_PER_TOKEN
    first = piece * n * (n + 1) / 2 + piece * n
    later = size / BYTES_PER_TOKEN  # every later message in that conversation
    return n, first, later


print("Inline, owner pays (what works today without the opt-in):")
for rt, b in INLINE.items():
    print(f"  {rt:8} {b // KIB:3} KiB  about {pages(b)} pages  ~{b // BYTES_PER_TOKEN:,} tokens")

print("\nLarger files with [files] mode1_file_turns on (the owner's key, no cap"
      " on OpenClaw's plain shared agent):")
for rt, per in TURN.items():
    for size_kib in (64, 256, 512, 1024):
        size = size_kib * KIB
        n, first, later = file_turn_tokens(size, per)
        cost = "  ".join(f"${first * p / 1e6:6.2f} then ${later * p / 1e6:5.2f}/msg @ ${p}/M" for p in PRICES)
        print(f"  {rt:8} {size_kib:5} KiB (~{pages(size):3} pages): {n:2} turns, "
              f"{first / 1e6:5.2f}M tokens first, {later / 1e3:4.0f}k per later message | {cost}")
