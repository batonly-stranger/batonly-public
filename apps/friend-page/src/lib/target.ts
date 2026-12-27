// The address this build is for, and the only relay and file store it may
// talk to. Set at build time from deploy/targets.mjs; the content policy's
// connect-src names the same two.
export const PAGE_TARGET = Object.freeze(__BATONLY_TARGET__);
