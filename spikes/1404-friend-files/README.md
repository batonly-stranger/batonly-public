# Check C3 (#1404): a friend's photo or PDF

Proof code for [docs/spikes/1404-friend-files.md](../../docs/spikes/1404-friend-files.md). Not part of any shipped program; nothing here is built or run by CI.

- `openclaw_prompt_images.mjs`: runs OpenClaw's own prompt-image code (pinned package) on throwaway folders: a picture named in the text is given to a model that takes pictures when it is in the workspace, and refused outside it.
- `hermes_a2a_parts.py`: runs Hermes's A2A `extract_text` on a message with a picture: it becomes a line of text.
- `file_cost.py`: pages and the owner's cost for a text file, from the connector's limits.

Each script takes paths as arguments and writes only under the folder it is given. How to run them, and their output, are in the write-up.
