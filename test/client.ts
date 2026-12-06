// The extension's side of the protocol, for driving the Worker.
import { RELAY_PREFIX } from "../src/azure";
import { deriveKey, type TicketPayload } from "../src/ticket";

export const TICKET_TTL_SECONDS = 6 * 60 * 60;

const IV_BYTES = 12;

export function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

export async function sealJson(secret: string, json: string, iv: Uint8Array = crypto.getRandomValues(new Uint8Array(IV_BYTES))): Promise<string> {
  const compressed = await new Response(new Blob([json]).stream().pipeThrough(new CompressionStream("deflate-raw"))).arrayBuffer();
  const encrypted = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await deriveKey(secret), compressed);
  const ticket = new Uint8Array(IV_BYTES + encrypted.byteLength);
  ticket.set(iv);
  ticket.set(new Uint8Array(encrypted), IV_BYTES);
  return toBase64Url(ticket);
}

export interface SealOptions {
  now?: number;
  iv?: Uint8Array;
}

export async function seal(secret: string, payload: TicketPayload, options: SealOptions = {}): Promise<string> {
  const now = options.now ?? Math.floor(Date.now() / 1000);
  return sealJson(secret, JSON.stringify({ u: payload.u, c: payload.c, exp: now + TICKET_TTL_SECONDS }), options.iv);
}

// Pathname and query are carried verbatim so percent-escapes in blob names and SAS signatures survive.
export function sasUrlToRelayPath(sasUrl: string): string {
  const url = new URL(sasUrl);
  const account = url.hostname.slice(0, -".blob.core.windows.net".length);
  return `${RELAY_PREFIX}${account}${url.pathname}${url.search}`;
}
