// A refusal from the relay (its errors.md code, such as `relay.not_allowed`),
// or from the page's connection itself (`relay.not_for_page`, `relay.bad_url`,
// `relay.stopped`, `relay.closed`: the connection closed before the answer to
// a request that is not sent again). `code` is stable; `detail` is for logs,
// never shown to the friend.

export class RelayError extends Error {
  /**
   * @param {string} code
   * @param {string} detail
   * @param {{retryAfterMs?: number}} [extra]
   */
  constructor(code, detail, extra = {}) {
    super(`${code}: ${detail}`);
    this.name = "RelayError";
    this.code = code;
    this.detail = detail;
    this.retryAfterMs = extra.retryAfterMs ?? null;
  }
}
