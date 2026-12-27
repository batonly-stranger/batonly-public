# Releases, version numbers and release notes

This page is the public rule for what a Batonly version number tells you and what release notes say, and it sets out the proposal for how long an older version can keep working with the hosted relay. How releases are built, signed and published is in [docs/dev/releases.md](dev/releases.md).

## 1. What a version number tells you

Every release has one version and one tag. The tag is `vX.Y.Z` (`v0.9.1`); the version the app and `batonly --version` show is `X.Y.Z` (`0.9.1`), and the archive and installer names carry the same number. The app, the command line (`batonly`), the connector and the relay server of a release all carry that one number, because one tag builds and publishes them together.

Tags have three numbers only, with no suffix such as `-beta` or `-rc`: the Windows installer (`.msi`) cannot carry a suffix. A beta is a separate update channel, not a different kind of version number. Versions are compared as numbers, field by field: `0.9.10` is newer than `0.9.9`, and `1.0.0` is newer than every `0.9.x`. An installed app or command-line tool only updates to a strictly newer version, and a version number is used once: a release is never re-tagged or re-published under the same number.

| Part | Example | What it tells you |
| --- | --- | --- |
| Major (`X`) | `1.0.0` | A change older versions cannot be expected to work with: a new wire version of the protocol, a change to stored data that an older build cannot open, or a break in how the parts talk to each other. `X` is `0` while Batonly is in beta; the first stable release is `1.0.0`. |
| Minor (`Y`) | `0.10.0` | New features and other visible changes that keep older versions working: the wire version stays the same and what is added is optional. A newer relay or peer may speak the new feature; an older app still works and simply does not use it. |
| Patch (`Z`) | `0.9.2` | Fixes and small changes that add nothing to learn and break nothing: a bug fix, better wording, a performance fix, a security fix. |

**The beta channel.** While Batonly is in beta, every beta release is the next `0.9.N` tag on the `release/beta` branch, whether it brings a new feature or a fix: the minor number stays `9` and the patch number goes up. The beta channel is the promise that things may change, so a beta number by itself does not promise that a feature is new or that a fix is small. A beta is published as a pre-release and never as the latest stable release, so stable apps never see it. Both channels share one version order, so a beta is always numbered above the latest stable release (`1.0.0` is newer than every `0.9.N`, and a beta released after `1.0.0` is numbered above it, for example `1.1.0`).

**For the command line and the relay.** The command line, the connector and the relay server share the app's release number and are published from the same tag. A minor or patch release keeps an older app, connector or relay working with a newer one. A major release is the one that may not: it can raise the wire version (see [section 3](#3-how-long-an-older-app-keeps-working-with-the-hosted-relay)). The hosted relay is updated by the project; a self-hosted relay is updated by whoever runs it. A release that changes the stored data of a self-hosted relay (its database schema) or of the connector says so in the release notes, with the step to take before updating.

## 2. Release notes

**Where they live.** Release notes are written in this repository in [`docs/release-notes.md`](release-notes.md), newest first, so they are reviewed and merged with the change they describe. The same text is the notes on the release's GitHub page in [`rehatch-ai/batonly-releases`](https://github.com/rehatch-ai/batonly-releases), where the downloads are.

**How they get there.** Each release page is created from a notes file: the Release workflow creates the draft in the private build repository with `gh release create ... --notes-file`, and the Publish update workflow creates the public release in `rehatch-ai/batonly-releases` with `--notes-file` too. Today both workflows write a short stock note into that file (the draft's gives the title, channel, how to verify the download, the asset list, the signing status and BUILDINFO; the public release's says what the release holds and how to verify the download) and neither reads `docs/release-notes.md`. Copying the release's section into the draft before it is published, and into the public release's notes on GitHub after Publish update creates it, is a manual step of whoever publishes the release.

**What the notes say**, in plain words, for people who never use a terminal:

- **What changed for you:** one line per change, in the words the app and the docs use (see [docs/dev/glossary.md](dev/glossary.md)).
- **What to do:** update, re-pair, change a setting, or "Nothing to do". Anything that cannot be undone, or that needs a step before updating, comes first.
- **What to know:** limits, requirements, known problems, and how it affects an older version.
- **Who to thank:** everyone whose contribution was merged in the release, by the name they use on GitHub, people in the project and outside contributors alike. We also thank help that is not a merged commit, such as a confirmed bug reproduction or a runtime version tested. [GOVERNANCE.md](../GOVERNANCE.md) promises that every merged contribution is named; if we miss someone, tell us and we will fix the notes.
- **AI help, where it applies:** if AI helped write the release or these notes, say so in one plain sentence. [GOVERNANCE.md](../GOVERNANCE.md) asks contributors to disclose which AI tools they used.

Start with the version and what is different for the reader, for example "Batonly 1.2.0: set up sharing in fewer steps". Leave out issue numbers, pull request numbers and terms a user never sees. A security fix tells users to update and leaves the details to the security advisory ([SECURITY.md](../SECURITY.md)).

**An example** (a made-up release; the names are made up too):

> ## Batonly 1.2.0: set up sharing in fewer steps
>
> This release makes sharing an agent take fewer steps, and fixes a bug that stopped the app opening on some Macs.
>
> **What is new**
> - "Share an agent from this computer" now finds OpenClaw without asking for its folder.
> - The app shows when the shared agent is starting, so you know it is not stuck.
>
> **What to do**
> - Update to 1.2.0 in the app, or run `batonly update`. Nothing else is needed.
> - If you set up sharing from the command line, nothing changes.
>
> **Things to know**
> - A shared agent still serves one task at a time.
> - On Windows, the installer may still say the publisher is unknown.
>
> **Thank you**
> - Maya Chen (first contribution): the OpenClaw folder search.
> - Jo Rivera: the fix for Macs that would not open the app.
> - Alex Park: tested Hermes on two Windows versions.
>
> Part of this release was written with AI help.

## 3. How long an older app keeps working with the hosted relay

> **Proposal from Dee, awaiting Sam's decision (the maintainer). Not in force yet.**
>
> An older version of the Batonly app keeps working with the hosted relay for at least 6 months after the release that replaces it. In the last 30 days, the app shows a plain notice, "Update Batonly to keep sharing", with one button that updates it. Your friends do not need to update anything: they use a web page that is always current.
>
> If the relay must stop understanding an old version sooner because of a security flaw, we do it, and the app says why in plain words and offers the update at once. We say so in the release notes the same day.
>
> During the beta, an older version keeps working for at least 30 days after its replacement. The app tells you this when you install a beta.

The two figures (6 months and 30 days), the notice and its button are Dee's proposal. They have not been checked against how the relay currently handles versions, and the notice is not built yet. The friend's web page named in the proposal is not live yet (see [README.md](../README.md)); until it is, a friend uses a Batonly app, which the same rule would cover. Until the maintainer decides, no time limit is promised; this section states only how the wire and the relay work.

**How the relay keeps serving an older app.** The protocol has one wire version, today the integer `1`: every envelope header carries `"v": 1`, the relay's `hello` frame carries `"v": 1`, and relay frames use the WebSocket subprotocol `batonly.relay.v1`. When a client connects, the relay's `hello` lists the wire versions it speaks and the client's `auth` lists the versions it speaks. The two must share a version; if they do not, the relay answers `relay.unsupported_version` and closes with code 4002 ("no common version"). The relay can keep serving an app for as long as the app speaks a wire version the relay still speaks. Today the only version is 1, so every released app and relay speaks the same one.

**Within a wire version, changes are additive only.** New optional fields, new message types, new reason and error codes, and new named features (for example `blob.v1`, or the relay's `stream` and `blobs` features) may be added. Receivers ignore fields they do not know, and a sender uses a feature only when the other side has advertised it. An older app therefore keeps working with a newer relay and newer peers, without the new feature. The envelope header is the exception: its field set is closed in version 1, so adding a field to it needs a new wire version.

**A breaking protocol change means a new wire version.** Devices advertise the wire versions they speak and use the highest version both share, so a breaking change is version 2 rather than a change to version 1. A relay that speaks both versions can serve an older app on version 1 and a newer app on version 2 at the same time; an older app keeps working until the relay stops speaking its version.

**An app change versus a protocol change.** An app change — a screen, wording, a fix, or a new behaviour built only from messages the protocol already has — ships in an app update and asks nothing of the relay; older apps are untouched. A protocol change is either additive within the wire version (older apps keep working, without the new part) or a new wire version (older apps work only while the relay speaks their version). Only the second kind can stop an older app from working with the hosted relay. The relay learns the wire versions a device speaks from `auth`; `auth` carries no app version or build, so what the relay can act on is the wire version, not the release number.

**What stopping would look like.** A client whose wire version the relay no longer speaks is refused at connection time with `relay.unsupported_version` (close code 4002). The notice and update button in the proposal are not built yet; today a connection with no common version fails with the relay's `relay.unsupported_version` answer.

**Self-hosted relays.** The proposal is about the hosted relay. A self-hosted relay is updated by whoever runs it and serves the clients whose wire version it speaks; a relay release that changes its stored data format says so in the release notes.
