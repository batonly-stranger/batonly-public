# Usage counts: the privacy notice text (G22b)

The text for the privacy notice that the app's "Read the privacy notice" link opens (`https://batonly.ai/privacy`, outside this repo: Sam puts it there). It must say the same as the app's consent screen and `vitals.rs`. The consent screen is the shorter text: it speaks of our server and does not name Cloudflare, which this notice does.

## Usage counts (beta)

Batonly can send a few usage counts that carry no name and no account, so we can see how the beta is used. **It is off unless you say yes**, once, when Batonly first asks. You can turn it off or on at any time in Settings, and get a new random number it uses.

**What is sent, and nothing else:**

- that Batonly opened, that an update was installed, that sharing was still on when Batonly started a week or more after your yes, and a short code if Batonly crashed;
- a random number made for this install, the Batonly version, the kind of computer (Mac, Windows or Linux) and the time. The number links these counts to each other. It is not made from your name, account or computer.

**Never sent:** your tasks or files, the names of your agents, devices or the people you pair with, folder paths, or anything else about what you share.

**Where it goes and how long it stays:** to Batonly's own server, not to an analytics company. The connection passes through Cloudflare, which sees your internet address and what is sent, the random number included, and may keep its own records. Batonly's server sees your internet address when the counts arrive and does not store it. Single events are deleted after 90 days; daily totals without the random number are kept.

**See it:** Settings, "What was sent", lists the last 100 events Batonly tried to send, exactly as they were sent, with what came back ("no answer" means it may still have arrived). Saying no, or resetting the random number, deletes that list and the number on this computer. Events already received carry no name and no account, and are deleted after 90 days.

## Lines for Sam (outside this repo)

- batonly.ai/privacy: add the section above (the collector's retention is G22a's: 90 days raw, daily counts kept; confirm once G22a is deployed).
- The Beta Terms document: no change is needed unless it says nothing may leave the app; if it does, add "except usage counts you turn on yourself".
