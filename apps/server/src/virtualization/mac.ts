import crypto from "node:crypto";

/** A random address in 00:50:56:00:00:00-3F:FF:FF, the only part of VMware's range its hosts accept as a manual address. */
export function randomVmMac(): string {
  const bytes = crypto.randomBytes(3);
  bytes[0]! &= 0x3f;
  return `00:50:56:${bytes.toString("hex").match(/.{2}/g)!.join(":")}`;
}

/** Recorded for a live VM until its host reports the real address. Never sent to a host. */
export const UNKNOWN_MAC = "00:00:00:00:00:00";
