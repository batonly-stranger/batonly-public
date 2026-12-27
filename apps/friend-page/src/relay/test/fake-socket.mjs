// A WebSocket stand-in the tests play the relay through.

export function fakeSockets() {
  const sockets = [];
  class FakeSocket {
    constructor(url, protocol) {
      this.url = url;
      this.requested = protocol;
      this.protocol = "";
      this.sent = [];
      this.closed = null;
      this.onopen = this.onmessage = this.onclose = this.onerror = null;
      sockets.push(this);
    }
    send(text) {
      if (this.closed) throw new Error("closed");
      this.sent.push(text);
    }
    close(code, reason) {
      if (!this.closed) this.closed = { code, reason, byPage: true };
    }
    // ---- the relay's side ----
    open(protocol = "batonly.relay.v1") {
      this.protocol = protocol;
      this.onopen?.({});
    }
    frame(obj) {
      this.onmessage?.({ data: typeof obj === "string" ? obj : JSON.stringify(obj) });
    }
    hello(extra = {}) {
      this.frame({ op: "hello", v: 1, versions: [1], relay_id: "relay.example", nonce: "bm9uY2U", time: Date.now(), limits: { max_frame: 393216 }, ...extra });
    }
    end(code = 1006) {
      this.closed ??= { code, byPage: false };
      this.onclose?.({ code });
    }
    frames() {
      return this.sent.map((t) => JSON.parse(t));
    }
    last() {
      return JSON.parse(this.sent.at(-1));
    }
  }
  return { FakeSocket, sockets };
}

export const tick = (ms = 0) => new Promise((r) => setTimeout(r, ms));

/** Wait until `f()` is truthy, or fail after `ms`. */
export async function until(f, ms = 2000) {
  const end = Date.now() + ms;
  while (!f()) {
    if (Date.now() > end) throw new Error("timed out waiting");
    await tick(5);
  }
}
