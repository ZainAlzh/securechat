// src/crypto/chain.ts
import { payloadHash } from "./canonical";
import type { MessagePayload } from "./types";

/**
 * Tamper-evidence over a stored conversation (spec M1). Asserts that `seq` strictly increments by 1
 * and that each `prevHash` equals the BLAKE2b canonical hash of the previous message (the first
 * message must carry an empty prevHash). Throws on any gap, fork, reorder, or forged link — the client
 * uses this on history load to detect a server that deleted/replayed/reordered messages.
 */
export function verifyChain(payloads: MessagePayload[]): void {
  for (let i = 0; i < payloads.length; i++) {
    const p = payloads[i]!;
    if (i === 0) {
      if (p.prevHash !== "") {
        throw new Error("verifyChain: first message must have an empty prevHash");
      }
      continue;
    }
    const prev = payloads[i - 1]!;
    if (p.seq !== prev.seq + 1) {
      throw new Error("verifyChain: seq must increment by 1 (gap/fork at index " + i + ")");
    }
    if (p.prevHash !== payloadHash(prev)) {
      throw new Error("verifyChain: prevHash mismatch (fork/tamper at index " + i + ")");
    }
  }
}
