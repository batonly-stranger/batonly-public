# C46: the owner's window (#1447)

Built in four pull requests, in order: (1) the connector names the card and
the person; (2) the main window's groups; (3) notices and the app's icon;
(4) one Dock icon on the Mac.

## Part 1: the card's name and the person

- The owner's window names a card as the agent's card names the skill:
  the `AgentSkill` name the agent's card gives it (its
  `name` in `connector.toml`, else its ID). On 1dd48ea2 the notice said
  "tone" for "Calm tone"; the name now comes with each item of
  `approvals.list` and `activity.list` as `card_name`
  (`batonly_connector::owner_window`).
- A skill the agent does not list has no card name: a friend's task may
  name any skill, and nothing a friend sent is shown as a card's name.
  The card built for one friend can leave out a skill this still names
  (one the friend's grant refuses, or one the runtime does not load), so
  a refused task can carry a name; it is the owner's text either way
  (Randy's review of #1656). A blank name is no name.
- The person comes from what the owner's computer keeps of them (C49's
  `person/<device>` record): `requester_typed_name`, the name the owner
  typed, and `requester_kind`, the kind of device a link let in. Never a
  device code, and never the pair record's `name`, which the other device
  sent. The window words the kind and, with neither, says "A friend"
  (part 2).
- With the control socket down, the app's look fills the same members
  from `connector.toml`, the owner's switches and the same record; over
  the socket the running connector's answer stands.
- Nothing here writes.
