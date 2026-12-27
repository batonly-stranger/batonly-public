# #1605: "copy", not "backup", in the removal's texts

Three sentences the owner reads about OpenClaw settings removal (#1516) said
"backup". They are now Dee's words (`runtime/openclaw/onboard_defaults/copy_words.rs`):
"the copy couldn't be made, so nothing was changed: <cause>"; "OpenClaw's
settings could not be put back as they were (the copy <id>, taken first,
holds them)"; "not a copy taken before removing OpenClaw's setup settings".
They show on the terminal (`connector remove-openclaw-settings`, its
`message` in JSON) and in the connector's log (and app.log for a start error).
The app window never shows these texts: it gets only error codes and its own
words (the id is a param for the button, not shown). Internal names, logs and
the JSON key `backup` keep the word.
