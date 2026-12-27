# Glossary: the product words a user sees

For anyone writing a screen, a message or a doc. One word for one thing; where the product uses two today, the list below says so. A and B are the protocol documents' names for the computer that sends and the computer that shares; **they should not reach a screen**.

## Terms

| Term | Plain meaning | What the app and docs say today |
| --- | --- | --- |
| sharer | The person, and computer, whose agent is used | Hardly ever "sharer". The app says "the owner of <device>"; the command line and refusals say "B"; the docs say "the computer that shares" |
| requester | The person, and computer, that sends tasks to a shared agent | The connector and command line say "requester", "peer" or "A"; the app uses the device's name |
| copy | With `isolation = "per_requester"`: the shared agent as one requester alone sees it, with its own memory and sessions | "each requester in a copy of its own" (`docs/dev/beta.md`), "gives each person their own copy" and "this person's copy" (connector refusals, `daemon/copies.rs`); not to be confused with "this agent's copy of your conversations" in the app |
| grant | What the sharer lets one paired device do: which agents and skills, modes, limits and expiry. Revoking it stops sharing with that device | "grant" on the command line and in the docs; the app almost never says it |
| pairing | Linking two computers once, with a one-time link and a comparison of safety words | "pair", "paired device"; "peer" in many command-line and connector texts |
| safety words | The six words both screens show **during** pairing, before it is complete: each person compares them with the other screen and answers *Match* or *Doesn't match*, and the pair is complete only after that. Matching them shows nobody sat in between. A later re-check shows fresh words | The app says "safety words"; the command line says "safety words", "safety code" and "six-word safety code"; the protocol says "safety code" |
| relay | The server that passes the end-to-end encrypted messages between paired computers; it cannot read them | "relay" on the pairing screen, command line and release notes; "the server" in the app's erase screens |
| sandbox | Mode 3: the isolated machine on the sending computer where the shared agent's tools run | "sandbox" on the command line and in the docs; the app barely says it ("Runs on this computer") |
| notice | A message the app keeps on screen until dismissed, about something the other side reported or changed | "notice" |

## Inconsistencies

1. **A and B on screen.** Many command-line and connector texts use them (counts below), and so does the desktop's matched detail "B's agent failed the task" (`apps/desktop/src/lib/declineNote.ts`, sent by the connector, so both change together).
2. **One computer, five names:** peer, paired device, requester, A, the other device.
3. **"relay" and "server"** for the same thing.
4. **"safety words" and "safety code"** for the same six words.
5. **"the owner of <device>"** (app) can read as the user, when both computers are their own (Mode 3).

## Where each term appears

Found by a script over the user-facing text of `apps/desktop/src`, the string literals of three words or more (and command-line help) in `crates/batonly-cli`, `crates/batonly-connector` and `crates/batonly-client`, and `docs/dev/beta.md`, on the tree that added this page (base `8d3acd58`). It can include log lines and miss one-word labels; line numbers drift, the files do not much. "A/B on screen" counts "A's", "B's", "on A" and "on B" outside code spans.

| Term | app | command line | connector | client library | docs/dev/beta.md |
| --- | --- | --- | --- | --- | --- |
| sharer | 0 | 0 | 1 | 0 | 1 |
| requester | 1 | 25 | 95 | 0 | 3 |
| copy | 0 | 0 | 66 | 0 | 3 |
| grant | 1 | 199 | 125 | 0 | 7 |
| pairing | 77 | 299 | 104 | 0 | 10 |
| safety words | 40 | 58 | 15 | 0 | 3 |
| relay | 13 | 155 | 60 | 0 | 8 |
| sandbox | 0 | 58 | 47 | 0 | 7 |
| notice | 2 | 18 | 16 | 0 | 1 |
| A/B on screen | 4 | 112 | 86 | 0 | 0 |

### sharer

- `crates/batonly-connector/src/runtime/subscription.rs`: 186
- `docs/dev/beta.md`: 36

### requester

- `apps/desktop/src/lib/replyCheck.ts`: 17
- `crates/batonly-cli/src/connector.rs`: 55, 304, 1038, 1046, 1468, 2445, 2515, 2548, 2554
- `crates/batonly-cli/src/connector_mode3.rs`: 21
- `crates/batonly-cli/src/identity_b.rs`: 62, 65, 196, 199, 360, 510
- `crates/batonly-cli/src/pair.rs`: 205, 354, 1468
- `crates/batonly-cli/src/task.rs`: 727, 2459
- `crates/batonly-client/src/mode3/host.rs`: 749
- `crates/batonly-client/src/mode3/mail.rs`: 199, 211, 248
- `crates/batonly-connector/src/daemon/config.rs`: 895, 916, 961, 2330, 2333, 2693
- `crates/batonly-connector/src/daemon/copies.rs`: 1207, 2261, 2399, 2669, 3075, 3083, 3092, 3158, 3163, 3171, 3193, 3366
- `crates/batonly-connector/src/daemon/doctor.rs`: 825, 1028
- `crates/batonly-connector/src/daemon/mod.rs`: 5467, 7196, 7241, 8384, 9075, 9087
- `crates/batonly-connector/src/daemon/model_login.rs`: 63
- `crates/batonly-connector/src/daemon/own_rotation.rs`: 111
- `crates/batonly-connector/src/daemon/peers.rs`: 864, 874, 889, 895, 906, 909, 968, 975, 2064, 2173
- `crates/batonly-connector/src/daemon/starter_ctl.rs`: 477
- `crates/batonly-connector/src/disclosure.rs`: 33
- `crates/batonly-connector/src/instances/lifecycle.rs`: 305
- `crates/batonly-connector/src/instances/store.rs`: 943, 1333
- `crates/batonly-connector/src/lockdown.rs`: 2235, 2597
- `crates/batonly-connector/src/mode2.rs`: 1351, 1358
- `crates/batonly-connector/src/mode3/template.rs`: 104, 1107, 1141
- `crates/batonly-connector/src/notices.rs`: 208, 211
- `crates/batonly-connector/src/orchestrator/control.rs`: 2234
- `crates/batonly-connector/src/orchestrator/copies.rs`: 343
- `crates/batonly-connector/src/passthrough.rs`: 160, 169
- `crates/batonly-connector/src/policy.rs`: 846
- `crates/batonly-connector/src/runtime/files.rs`: 307, 380, 392, 409
- `crates/batonly-connector/src/runtime/hermes/instances/copy_adapter.rs`: 305, 313, 328, 335, 351, 768
- `crates/batonly-connector/src/runtime/hermes/mod.rs`: 2048
- `crates/batonly-connector/src/runtime/hermes/profile.rs`: 2458
- `crates/batonly-connector/src/runtime/mod.rs`: 691, 701, 722
- `crates/batonly-connector/src/runtime/openclaw/copy_turns.rs`: 207, 211, 225, 251
- `crates/batonly-connector/src/runtime/openclaw/instances.rs`: 559, 822, 4467
- `crates/batonly-connector/src/runtime/openclaw/mod.rs`: 954, 1526, 2210, 2217
- `crates/batonly-connector/src/runtime/openclaw/shared_config.rs`: 599
- `crates/batonly-connector/src/shared_skills.rs`: 525, 786, 822, 860
- `crates/batonly-connector/src/sharing.rs`: 459, 494, 501, 509, 514
- `crates/batonly-connector/src/store.rs`: 290
- `crates/batonly-connector/src/store/starter.rs`: 578
- `docs/dev/beta.md`: 45, 75, 183

### copy

- `crates/batonly-connector/src/config_backup.rs`: 317
- `crates/batonly-connector/src/daemon/config.rs`: 839, 889, 895, 909, 916, 927, 939, 947, 961, 1066, 1190, 2114, 2330, 2333, 2620, 2718, 2747, 2752
- `crates/batonly-connector/src/daemon/copies.rs`: 1051, 1291, 1551, 1615, 1941, 2362, 2399, 2441, 2984, 3075, 3083, 3092, 3158, 3163, 3171, 3366
- `crates/batonly-connector/src/daemon/doctor.rs`: 471, 935, 1028, 1032, 1210
- `crates/batonly-connector/src/daemon/mod.rs`: 6365, 7196, 8354, 8362, 8384
- `crates/batonly-connector/src/daemon/model_login.rs`: 63
- `crates/batonly-connector/src/orchestrator/copies.rs`: 230, 343
- `crates/batonly-connector/src/runtime/hermes/instances/copy_adapter.rs`: 305, 313, 328, 335, 351, 768
- `crates/batonly-connector/src/runtime/hermes/profile.rs`: 2458
- `crates/batonly-connector/src/runtime/openclaw/copy_turns.rs`: 207, 211, 225, 251
- `crates/batonly-connector/src/runtime/openclaw/instances.rs`: 559, 822, 4467
- `crates/batonly-connector/src/runtime/openclaw/mod.rs`: 914, 954, 1526, 2799
- `docs/dev/beta.md`: 45, 49, 75

### grant

- `apps/desktop/src/components/ApprovalsDialog.svelte`: 254
- `crates/batonly-cli/src/activity.rs`: 380, 434
- `crates/batonly-cli/src/agent.rs`: 182, 197, 350
- `crates/batonly-cli/src/audit.rs`: 108, 111, 539, 585, 590, 598
- `crates/batonly-cli/src/connector.rs`: 50, 105, 111, 146, 156, 179, 188, 201, 346, 348, 350, 353, 357, 358, 360, 361, 365, 370, 377, 378, 382, 388, 391, 396, 399, 406, 425, 430, 432, 438, 439, 443, 451, 452, 470, 487, 489, 493, 494, 790, 1306, 1335, 1336, 1339, 1342, 1381, 1393, 1394, 1429, 1444, 1445, 1469, 1479, 1493, 1671, 1685, 1686, 1710, 1752, 1765, 1767, 1784, 1792, 1795, 1826, 1878, 1880, 1881, 1901, 1925, 1935, 1961, 1981, 1989, 2021, 2027, 2031, 2063, 2094, 2127, 2359, 2361, 2370, 2382, 2385, 2393, 2394, 2445, 2484, 2505, 2517, 2567, 2568, 2574, 2581, 2613, 2637, 2645, 2654, 2663, 2681, 2684
- `crates/batonly-cli/src/grant_offer.rs`: 76, 95, 167, 198, 204, 212, 213, 227, 318, 337, 342, 354, 361
- `crates/batonly-cli/src/identity_b.rs`: 61, 63, 286
- `crates/batonly-cli/src/main.rs`: 101
- `crates/batonly-cli/src/pair.rs`: 76, 81, 84, 158, 160, 161
- `crates/batonly-cli/src/pair_b.rs`: 138, 267, 272, 362, 374, 472, 474, 478, 483
- `crates/batonly-cli/src/relay_b.rs`: 148, 162, 254
- `crates/batonly-cli/src/starter.rs`: 425, 527
- `crates/batonly-cli/src/task.rs`: 87, 91, 97, 103, 111, 118, 244, 284, 295, 319, 1524, 1539, 1564, 1621, 2443, 2444
- `crates/batonly-client/src/cards.rs`: 49, 51, 53, 55, 57, 454, 457, 465
- `crates/batonly-client/src/model.rs`: 570
- `crates/batonly-client/src/requester.rs`: 1374, 1395, 1398, 1401, 1406, 1430, 1619, 2861, 3157
- `crates/batonly-client/src/requester/mode2.rs`: 1274, 1276, 1279, 1293, 1310, 2865
- `crates/batonly-client/src/requester/mode3.rs`: 300
- `crates/batonly-client/src/requester/own_caps.rs`: 402, 1175
- `crates/batonly-client/src/requester/resubmit.rs`: 137, 139, 142, 146
- `crates/batonly-client/src/settle.rs`: 267
- `crates/batonly-client/src/validate.rs`: 224
- `crates/batonly-connector/src/audit.rs`: 610
- `crates/batonly-connector/src/daemon/card.rs`: 130
- `crates/batonly-connector/src/daemon/config.rs`: 1441, 1497, 1684, 1698, 1710, 1715, 1720, 1740, 1743, 1754, 1773, 1781, 1787, 1793, 1801, 1812, 1822, 1835, 1877, 2211, 2658
- `crates/batonly-connector/src/daemon/copies.rs`: 1207, 1291, 1384, 1551, 1754, 2441
- `crates/batonly-connector/src/daemon/doctor.rs`: 503, 1032, 1140
- `crates/batonly-connector/src/daemon/grant_preview.rs`: 78
- `crates/batonly-connector/src/daemon/inspect.rs`: 155, 161, 167, 253, 340
- `crates/batonly-connector/src/daemon/mod.rs`: 456, 3779, 3839, 4334, 5011, 5134, 5137, 5194, 5260, 5311, 5328, 5338, 5415, 5463, 7331, 8191, 8384, 8871, 9075, 9082, 9087, 9302, 9310, 9316, 9340, 9345, 9352, 9355
- `crates/batonly-connector/src/daemon/own_rotation_grants.rs`: 134, 200, 315, 632
- `crates/batonly-connector/src/daemon/peers.rs`: 225, 277, 661, 680, 992, 1048, 1054, 1264, 1388, 1648, 1700, 1819, 1950, 1996, 2104, 2590
- `crates/batonly-connector/src/daemon/reverify.rs`: 1146
- `crates/batonly-connector/src/daemon/setup.rs`: 411
- `crates/batonly-connector/src/daemon/starter_ctl.rs`: 211, 582, 640, 950
- `crates/batonly-connector/src/instances/lifecycle.rs`: 308
- `crates/batonly-connector/src/mode2.rs`: 141
- `crates/batonly-connector/src/orchestrator/control.rs`: 484, 2234, 2287, 2327, 2351, 2431, 2459, 2463, 2484
- `crates/batonly-connector/src/orchestrator/mod.rs`: 668, 2143, 2176, 2334
- `crates/batonly-connector/src/policy.rs`: 673, 689, 692, 700, 734, 832, 1114, 1170
- `crates/batonly-connector/src/revocation.rs`: 111, 114, 125
- `crates/batonly-connector/src/shared_skills.rs`: 786
- `crates/batonly-connector/src/sharing.rs`: 459, 501, 509, 514
- `crates/batonly-connector/src/store.rs`: 1747, 2907
- `docs/dev/beta.md`: 15, 45, 153, 154, 158, 177, 178

### pairing

- `apps/desktop/src/App.svelte`: 463, 523, 531, 538, 539, 619
- `apps/desktop/src/components/ApprovalsDialog.svelte`: 332
- `apps/desktop/src/components/PairDialog.svelte`: 171, 241, 245, 250, 264, 275, 297, 300, 303, 354, 374, 407, 413
- `apps/desktop/src/components/PeersDialog.svelte`: 140, 141, 143, 144, 163, 177, 186, 188, 189, 210, 219, 238, 252, 261, 262
- `apps/desktop/src/components/RotationSheet.svelte`: 126
- `apps/desktop/src/components/SettingsDialog.svelte`: 138
- `apps/desktop/src/lib/abandoned.ts`: 16, 17, 37
- `apps/desktop/src/lib/actions.ts`: 18, 21
- `apps/desktop/src/lib/agentNotices.svelte.ts`: 30, 32
- `apps/desktop/src/lib/approval.ts`: 706
- `apps/desktop/src/lib/format.ts`: 594
- `apps/desktop/src/lib/ownRotation.ts`: 12, 37, 45, 55, 59, 61, 62, 70, 90, 107, 109, 110, 128, 150, 152, 156, 172, 174
- `apps/desktop/src/lib/relayErase.ts`: 50
- `apps/desktop/src/lib/renamed.ts`: 18
- `apps/desktop/src/lib/reverify.ts`: 49, 52, 61, 80, 108, 114, 144, 255
- `crates/batonly-cli/src/agent.rs`: 54, 64, 91
- `crates/batonly-cli/src/connector.rs`: 55, 104, 105, 111, 112, 131, 139, 209, 246, 311, 451, 456, 471, 472, 475, 493, 494, 636, 637, 650, 1394, 1799, 2510, 2515, 2516, 2548, 2655
- `crates/batonly-cli/src/grant_offer.rs`: 76, 198, 337
- `crates/batonly-cli/src/host.rs`: 529
- `crates/batonly-cli/src/identity.rs`: 65, 78, 90, 93, 94, 99, 103, 105, 106, 117, 136, 140, 141, 142, 304, 305, 343, 380, 457, 528, 538, 544, 591, 614, 626, 648, 663, 675, 676, 677, 681, 686, 721, 735, 756, 761, 768, 788, 889, 943, 975
- `crates/batonly-cli/src/identity_b.rs`: 62, 118, 252, 360, 365, 466, 510, 519
- `crates/batonly-cli/src/logs.rs`: 65, 86, 99, 357, 494
- `crates/batonly-cli/src/main.rs`: 79, 90, 94, 101
- `crates/batonly-cli/src/pair.rs`: 54, 68, 70, 76, 81, 84, 87, 96, 98, 113, 125, 148, 149, 156, 158, 161, 168, 188, 351, 354, 367, 434, 477, 498, 500, 588, 606, 687, 816, 834, 836, 853, 857, 861, 862, 879, 889, 895, 913, 1233, 1248, 1304, 1322, 1323, 1384, 1387, 1427, 1432, 1444, 1449, 1455, 1464, 1467, 1470, 1560, 1585, 1602, 1626, 1636, 1641, 1654
- `crates/batonly-cli/src/pair_b.rs`: 279, 310, 344, 353, 362, 370, 376, 378, 411, 460, 465, 472, 474, 483, 490, 506
- `crates/batonly-cli/src/pair_own.rs`: 61, 162, 289
- `crates/batonly-cli/src/relay.rs`: 30, 43, 44, 57, 58, 70, 111, 174, 195, 204, 232, 234, 239, 243, 247, 300, 302, 394, 434, 443
- `crates/batonly-cli/src/relay_b.rs`: 32, 88, 145, 148, 162, 185, 224, 242, 254, 271, 273, 274, 285
- `crates/batonly-cli/src/starter.rs`: 432, 476
- `crates/batonly-cli/src/task.rs`: 79, 81, 323, 324, 619, 721, 738, 2214
- `crates/batonly-cli/src/update.rs`: 44, 508, 559, 572
- `crates/batonly-client/src/backend.rs`: 259, 271, 291
- `crates/batonly-client/src/mode3/host.rs`: 1407
- `crates/batonly-client/src/mode3/tunnel_end/server.rs`: 51
- `crates/batonly-client/src/model.rs`: 630, 725, 728
- `crates/batonly-client/src/pairing.rs`: 453, 507, 770, 788, 793, 814, 846, 872, 895, 951, 1000, 1015, 1254, 1258, 1260, 1265, 1267, 1275, 1278, 1281, 1284
- `crates/batonly-client/src/relay_backend.rs`: 913, 1554, 1566, 2998, 3580
- `crates/batonly-client/src/requester.rs`: 210, 876, 2925, 3549
- `crates/batonly-client/src/requester/erase.rs`: 153, 156
- `crates/batonly-client/src/requester/mode2.rs`: 1715
- `crates/batonly-client/src/requester/outbox.rs`: 781, 783
- `crates/batonly-client/src/requester/own_device.rs`: 608, 661, 664, 667, 669, 671, 925
- `crates/batonly-client/src/requester/own_rotation.rs`: 270, 487, 501
- `crates/batonly-client/src/requester/peers.rs`: 206, 507, 746, 1023, 1216, 1293, 1307, 1311, 1313, 1338, 1465
- `crates/batonly-client/src/requester/pin_hold.rs`: 138, 143, 149, 150, 218, 264, 305, 347, 350, 377, 413
- `crates/batonly-client/src/requester/reverify.rs`: 213, 216, 851
- `crates/batonly-client/src/requester/tunnel.rs`: 136
- `crates/batonly-client/src/settle.rs`: 731
- `crates/batonly-connector/src/control/server.rs`: 1344
- `crates/batonly-connector/src/daemon/commands.rs`: 426
- `crates/batonly-connector/src/daemon/doctor.rs`: 327, 428, 493, 523, 526, 1554
- `crates/batonly-connector/src/daemon/erase.rs`: 101, 193
- `crates/batonly-connector/src/daemon/inbox.rs`: 416
- `crates/batonly-connector/src/daemon/mod.rs`: 450, 658, 1872, 2091, 2096, 2115, 2191, 4281, 5231, 5234, 5634, 6265, 8384, 8664
- `crates/batonly-connector/src/daemon/own_device.rs`: 313, 315, 317, 320, 323, 327, 330, 365, 447, 761, 1230
- `crates/batonly-connector/src/daemon/own_rotation.rs`: 111, 534, 541, 798, 813, 819
- `crates/batonly-connector/src/daemon/own_rotation_grants.rs`: 581
- `crates/batonly-connector/src/daemon/own_rotation_send.rs`: 416
- `crates/batonly-connector/src/daemon/peers.rs`: 220, 225, 267, 277, 303, 338, 350, 508, 519, 548, 562, 586, 661, 678, 680, 844, 858, 860, 874, 992, 1232, 1388, 1587, 1648, 1700, 1727, 1819, 1950, 2585, 2590
- `crates/batonly-connector/src/daemon/relay.rs`: 929
- `crates/batonly-connector/src/daemon/relay_url.rs`: 36, 182, 184, 219, 224, 231, 235
- `crates/batonly-connector/src/daemon/reverify.rs`: 182, 185, 380, 443
- `crates/batonly-connector/src/daemon/setup.rs`: 411
- `crates/batonly-connector/src/daemon/stale.rs`: 339
- `crates/batonly-connector/src/daemon/starter_ctl.rs`: 477
- `crates/batonly-connector/src/daemon/supervise.rs`: 696
- `crates/batonly-connector/src/instances/lifecycle.rs`: 305
- `crates/batonly-connector/src/orchestrator/control.rs`: 1304, 1308
- `crates/batonly-connector/src/orchestrator/inbound.rs`: 823, 828, 834, 1432, 1435, 1441
- `crates/batonly-connector/src/orchestrator/mod.rs`: 707, 714
- `crates/batonly-connector/src/policy.rs`: 425
- `crates/batonly-connector/src/service.rs`: 407
- `crates/batonly-connector/src/sharing.rs`: 494
- `docs/dev/beta.md`: 14, 51, 140, 148, 153, 154, 159, 162, 167, 176

### safety words

- `apps/desktop/src/App.svelte`: 463, 504, 513
- `apps/desktop/src/components/PairDialog.svelte`: 383, 398
- `apps/desktop/src/components/PeersDialog.svelte`: 131, 178, 203, 205, 209, 238, 276
- `apps/desktop/src/components/ReverifyDialog.svelte`: 178, 207, 221, 240
- `apps/desktop/src/components/SettingsDialog.svelte`: 138
- `apps/desktop/src/lib/abandoned.ts`: 18, 38
- `apps/desktop/src/lib/actions.ts`: 19
- `apps/desktop/src/lib/approval.ts`: 700
- `apps/desktop/src/lib/format.ts`: 175
- `apps/desktop/src/lib/ownRotation.ts`: 107, 110
- `apps/desktop/src/lib/reverify.ts`: 33, 44, 144, 259, 266, 278, 296, 337, 339, 351, 411, 416
- `crates/batonly-cli/src/identity.rs`: 79, 140, 689, 692, 761
- `crates/batonly-cli/src/identity_b.rs`: 62
- `crates/batonly-cli/src/pair.rs`: 98, 113, 115, 162, 183, 382, 393, 856, 948, 1095, 1152, 1167, 1173, 1220, 1261, 1285, 1302, 1438, 1444, 1626, 1636, 1641
- `crates/batonly-cli/src/pair_b.rs`: 92, 152, 193, 198, 216, 220
- `crates/batonly-cli/src/pair_own.rs`: 289
- `crates/batonly-cli/src/task.rs`: 1564
- `crates/batonly-client/src/backend.rs`: 366
- `crates/batonly-client/src/model.rs`: 633, 636, 639, 642, 667, 670
- `crates/batonly-client/src/requester/own_device.rs`: 661, 664
- `crates/batonly-client/src/requester/peers.rs`: 116, 1020, 1197, 1216, 1465
- `crates/batonly-client/src/requester/pin_hold.rs`: 264, 447
- `crates/batonly-client/src/requester/reverify.rs`: 213, 219, 230, 244, 583
- `crates/batonly-client/src/validate.rs`: 214
- `crates/batonly-connector/src/daemon/grant_preview.rs`: 169
- `crates/batonly-connector/src/daemon/own_device.rs`: 166, 169, 320, 323, 674
- `crates/batonly-connector/src/daemon/own_rotation_grants.rs`: 632
- `crates/batonly-connector/src/daemon/peers.rs`: 1700, 1736, 1969
- `crates/batonly-connector/src/daemon/reverify.rs`: 182, 188, 197, 732
- `crates/batonly-connector/src/orchestrator/control.rs`: 1306
- `docs/dev/beta.md`: 14, 153, 167

### relay

- `apps/desktop/src/App.svelte`: 447, 538
- `apps/desktop/src/components/PairDialog.svelte`: 296, 297, 300, 303, 349
- `apps/desktop/src/components/PeersDialog.svelte`: 252
- `apps/desktop/src/lib/ownRotation.ts`: 39, 70, 71, 74, 75
- `crates/batonly-cli/src/connector.rs`: 55, 103, 106, 109, 110, 112, 132, 138, 195, 304, 310
- `crates/batonly-cli/src/identity.rs`: 85, 93, 130, 302, 303, 304, 316, 343, 354, 358, 457, 666, 697, 698, 701, 705
- `crates/batonly-cli/src/identity_b.rs`: 99, 199, 200, 204, 217, 219, 221, 254, 371, 459, 466
- `crates/batonly-cli/src/logs.rs`: 63
- `crates/batonly-cli/src/main.rs`: 86, 94, 125, 129
- `crates/batonly-cli/src/pair.rs`: 49, 70, 157, 381, 571, 572, 594, 601, 612, 617, 626, 693, 738, 825, 828, 986, 1013, 1067, 1114, 1585
- `crates/batonly-cli/src/pair_b.rs`: 362, 493, 500, 503
- `crates/batonly-cli/src/relay.rs`: 42, 46, 49, 57, 60, 66, 68, 69, 234, 235, 239, 243, 262, 264, 300, 302, 317, 321, 341, 342, 350, 397, 410, 420
- `crates/batonly-cli/src/relay_b.rs`: 30, 31, 101, 145, 148, 162, 167, 224, 239, 274, 275, 277, 285
- `crates/batonly-cli/src/task.rs`: 122, 284, 726, 1031, 1032, 1049, 1050, 1071, 1080, 1232, 1238, 1325, 1327, 1342, 2059, 2101, 2738
- `crates/batonly-client/src/backend.rs`: 332, 355
- `crates/batonly-client/src/blobs.rs`: 191
- `crates/batonly-client/src/pairing.rs`: 822, 857, 1134, 1141
- `crates/batonly-client/src/relay_backend.rs`: 913, 1598, 1600, 1617, 1624, 1663, 1997, 2032, 2083, 2175, 3019, 3558, 3872
- `crates/batonly-client/src/requester/erase.rs`: 159, 162, 172
- `crates/batonly-client/src/requester/outbox.rs`: 522, 621, 964, 1016
- `crates/batonly-client/src/requester/own_rotation.rs`: 530
- `crates/batonly-client/src/requester/peers.rs`: 206, 1739, 1784
- `crates/batonly-client/src/requester/pin_hold.rs`: 244
- `crates/batonly-client/src/settle.rs`: 643, 719
- `crates/batonly-connector/src/daemon/blobs.rs`: 136, 141, 149, 158, 301, 434
- `crates/batonly-connector/src/daemon/doctor.rs`: 1554, 1576, 1581
- `crates/batonly-connector/src/daemon/erase.rs`: 103, 104, 208, 287, 347, 381
- `crates/batonly-connector/src/daemon/mod.rs`: 1421, 1612, 1649, 2099
- `crates/batonly-connector/src/daemon/own_rotation.rs`: 111, 478, 620, 826, 834, 839, 901, 909, 912, 1072, 1487
- `crates/batonly-connector/src/daemon/own_rotation_send.rs`: 278, 293
- `crates/batonly-connector/src/daemon/peers.rs`: 519, 852, 3184, 3233
- `crates/batonly-connector/src/daemon/relay.rs`: 167, 193, 214, 258, 342, 345, 572, 828, 972, 1006, 1040, 1124
- `crates/batonly-connector/src/daemon/relay_url.rs`: 36, 184, 219, 224, 231, 235
- `crates/batonly-connector/src/daemon/setup.rs`: 411
- `crates/batonly-connector/src/daemon/stale.rs`: 432
- `crates/batonly-connector/src/identity_handle.rs`: 36
- `crates/batonly-connector/src/mode3/host.rs`: 260, 1650
- `crates/batonly-connector/src/policy.rs`: 913
- `docs/dev/beta.md`: 11, 40, 47, 85, 130, 138, 153, 162

### sandbox

- `crates/batonly-cli/src/agent.rs`: 39, 52, 61, 80, 84, 197, 228, 265, 272, 277, 278, 308, 317
- `crates/batonly-cli/src/connector.rs`: 261, 405, 412, 2312, 2620
- `crates/batonly-cli/src/connector_mode3.rs`: 22
- `crates/batonly-cli/src/main.rs`: 91
- `crates/batonly-cli/src/pair.rs`: 850
- `crates/batonly-cli/src/pair_own.rs`: 61
- `crates/batonly-cli/src/task.rs`: 130, 2312, 2324, 2342, 2343, 2344, 2353, 2376, 2378
- `crates/batonly-client/src/mode3/host.rs`: 910, 931, 941, 1977, 1983, 3134, 3140, 3336
- `crates/batonly-client/src/mode3/record.rs`: 548
- `crates/batonly-client/src/mode3/tunnel_end.rs`: 700, 801
- `crates/batonly-client/src/mode3/tunnel_end/server.rs`: 43, 44, 45, 47, 49, 50
- `crates/batonly-client/src/mode3/wire.rs`: 121
- `crates/batonly-client/src/requester/mode3.rs`: 223, 310, 319, 331, 352, 361, 378, 466, 492
- `crates/batonly-connector/src/daemon/card.rs`: 139
- `crates/batonly-connector/src/daemon/config.rs`: 1102, 1624
- `crates/batonly-connector/src/daemon/mod.rs`: 8871, 8888
- `crates/batonly-connector/src/lockdown.rs`: 2368
- `crates/batonly-connector/src/mode3/host.rs`: 627, 646, 649, 743, 750, 767, 834, 839, 863, 991, 1233, 1239, 1280, 1415, 1636, 1638, 1642, 1645, 1689, 1765
- `crates/batonly-connector/src/mode3/record.rs`: 414
- `crates/batonly-connector/src/mode3/template.rs`: 104, 667, 1107, 1153, 1157
- `crates/batonly-connector/src/mode3/wrapper.rs`: 267
- `crates/batonly-connector/src/orchestrator/control.rs`: 3081
- `crates/batonly-connector/src/orchestrator/drive.rs`: 60, 355
- `crates/batonly-connector/src/orchestrator/mode3.rs`: 138, 295, 301, 307
- `crates/batonly-connector/src/runtime/mode3_router.rs`: 204
- `crates/batonly-connector/src/runtime/openclaw/control.rs`: 729
- `crates/batonly-connector/src/runtime/openclaw/slot_turns.rs`: 221
- `crates/batonly-connector/src/runtime/openclaw/slots.rs`: 966, 980, 991, 1008
- `docs/dev/beta.md`: 18, 37, 172, 178, 179, 183, 185

### notice

- `apps/desktop/src/components/AgentNoticeList.svelte`: 28
- `apps/desktop/src/components/GrantNoticeList.svelte`: 133
- `crates/batonly-cli/src/connector.rs`: 147
- `crates/batonly-cli/src/identity.rs`: 120, 270, 277, 285, 286, 987, 1008
- `crates/batonly-cli/src/identity_b.rs`: 118, 200
- `crates/batonly-cli/src/pair.rs`: 1422, 1438
- `crates/batonly-cli/src/task.rs`: 1524, 1526, 1539, 1564
- `crates/batonly-client/src/relay_backend.rs`: 1298
- `crates/batonly-client/src/requester.rs`: 1619
- `crates/batonly-connector/src/daemon/own_rotation.rs`: 620
- `crates/batonly-connector/src/daemon/own_rotation_send.rs`: 269, 278
- `crates/batonly-connector/src/notices.rs`: 146, 216
- `crates/batonly-connector/src/runtime/hermes/mod.rs`: 1191, 1853, 1863
- `crates/batonly-connector/src/runtime/hermes/supervisor.rs`: 1524, 1762, 1801, 1804, 1807, 1810
- `crates/batonly-connector/src/runtime/hermes/wire.rs`: 1506, 1508
- `docs/dev/beta.md`: 161
