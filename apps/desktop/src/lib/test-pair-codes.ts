// For tests: the pairing failure codes as the backend defines them
// (crates/batonly-client/src/pairing.rs, `pub mod fail_code`), read from
// its source so a code added there without words here fails a test.

import pairingRs from "../../../../crates/batonly-client/src/pairing.rs?raw";

function backendPairFailCodes(): string[] {
  const start = pairingRs.indexOf("pub mod fail_code {");
  if (start < 0) throw new Error("pairing.rs has no fail_code module");
  const body = pairingRs.slice(start, pairingRs.indexOf("\n}", start));
  const codes = [...body.matchAll(/pub const \w+: &str = "([^"]+)";/g)].map((m) => m[1] ?? "");
  if (codes.length === 0) throw new Error("no codes in pairing.rs fail_code");
  return codes;
}

/** Every `PairStage::Failed.code` the backend can send. */
export const BACKEND_PAIR_FAIL_CODES: readonly string[] = backendPairFailCodes();
