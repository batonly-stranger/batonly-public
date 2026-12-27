// "Use a friend's agent" (C53, #1454): the ID the page gives a card it passes (and a file it seals), made in the app's
// web view. `crypto.randomUUID` is there only in a secure context, and the app's page may not be one (Tess, Mac, 17 Dec:
// Pass did nothing). `crypto.getRandomValues` is there in every context, so the ID is made from it: a version 4 UUID,
// the same form `randomUUID` gives, from 122 random bits, never `Math.random`. The ID stays in this web view: it names a
// card between the page and the app's channel (`friendChannel.ts`), and no request to Rust carries it.

/** `n` random bytes from the web view's own source. */
const webRandom = (n: number) => crypto.getRandomValues(new Uint8Array(n));

/** A random version 4 UUID, as `crypto.randomUUID()` gives, without a secure context. */
export function newPageId(rand: (n: number) => Uint8Array = webRandom): string {
  const b = rand(16);
  if (b.length !== 16) throw new Error("16 random bytes were not given");
  b[6] = 0x40 | (b[6]! & 0x0f);
  b[8] = 0x80 | (b[8]! & 0x3f);
  const h = Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}
