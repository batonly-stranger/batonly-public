"""C3 (#1404) proof: what Hermes's A2A channel passes on from a message with
a photo in it. Loads protocol.py from a Hermes checkout and calls the
function the A2A adapter uses on every inbound message. No gateway, no model.

Usage: python3 -I hermes_a2a_parts.py <hermes source dir>
"""
import base64
import importlib.util
import pathlib
import subprocess
import sys

src = pathlib.Path(sys.argv[1]).resolve()
sys.path.insert(0, str(src))  # protocol.py imports gateway.platforms._shared
rev = subprocess.run(["git", "-C", str(src), "rev-parse", "--short", "HEAD"],
                     capture_output=True, text=True).stdout.strip() or "unknown"
spec = importlib.util.spec_from_file_location(
    "a2a_protocol", src / "plugins/platforms/a2a/protocol.py")
protocol = importlib.util.module_from_spec(spec)
spec.loader.exec_module(protocol)

png = base64.b64encode(b"\x89PNG\r\n\x1a\n" + b"\0" * 64).decode()
message = {"message": {"role": "ROLE_USER", "parts": [
    {"text": "What is in this photo?"},
    {"raw": png, "filename": "photo.png", "mediaType": "image/png"},
    {"url": "https://example.invalid/photo.png", "filename": "photo2.png", "mediaType": "image/png"},
]}}
print(f"Hermes {rev}: text the agent gets:")
print(protocol.extract_text(message))
