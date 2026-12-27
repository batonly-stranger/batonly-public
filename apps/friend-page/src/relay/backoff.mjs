// Reconnect waits: the app's Backoff (crates/batonly-relay-client/src/client.rs,
// #245), the same rule in the page. Waits double from `min` to `max`, each
// jittered into [w/2, w), so pages that lost the relay at the same moment do
// not come back at once. They start over only after a connection stayed up
// `stableFor`, not merely after a sign-in: a relay that accepts `auth` and
// closes at once still sees the waits grow. A connection that stayed up at
// least as long as the next wait does not double it.

export class Backoff {
  #min;
  #max;
  #stableFor;
  #next;
  #hold = false;
  #random;

  /**
   * @param {{min: number, max: number, stableFor: number, random?: () => number}} o
   */
  constructor({ min, max, stableFor, random = Math.random }) {
    this.#min = min;
    this.#max = Math.max(max, min);
    this.#stableFor = stableFor;
    this.#next = min;
    this.#random = random;
  }

  /** The wait before the next attempt, ms, at least `floor` (a relay's retry_after_ms). */
  wait(floor = 0) {
    const base = Math.max(this.#next, floor);
    const grown = this.#hold ? base : base * 2;
    this.#hold = false;
    this.#next = Math.min(Math.max(grown, this.#min), this.#max);
    const jittered = Math.floor(base * (0.5 + this.#random() / 2));
    return Math.max(jittered, floor);
  }

  /** A connection ended after being up `upMs`. */
  connectionEnded(upMs) {
    if (upMs >= this.#stableFor) {
      this.#next = this.#min;
      this.#hold = false;
    } else {
      this.#hold = upMs >= this.#next;
    }
  }
}
