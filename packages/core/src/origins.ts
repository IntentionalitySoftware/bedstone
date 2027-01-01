import { problem, type Problem } from "./checks.js";

const RP_ID = /^[a-z0-9.-]{1,253}$/;
const HOST = /^[a-z0-9-]+(?:\.[a-z0-9-]+)*$/;
const ORIGIN = /^(https?):\/\/([^/:?#]*)(?::([1-9][0-9]{0,4}))?$/;
const IPV4 = /^(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(?:\.(?!$)|$)){4}$/;

/** A host whose last label is all digits is permitted only as a canonical dotted-quad IPv4 address. */
function isHost(host: string): boolean {
  return HOST.test(host) && (!/(?:^|\.)[0-9]+$/.test(host) || IPV4.test(host));
}

/** A WebAuthn relying party ID (§5.2). */
export function isRpId(rpId: string): boolean {
  return RP_ID.test(rpId) && isHost(rpId);
}

/** Checks the `allowedOrigins` of an inception or a policy against the immutable `rpId` (§5.2, §3.6). */
export function checkOrigins(origins: readonly string[] | undefined, rpId: string, path: string): Problem | undefined {
  const origin = origins?.find((candidate) => !isOriginForRpId(candidate, rpId));
  return origin === undefined ? undefined : problem(path, `${origin} is not an origin of the rpId`);
}

/** An origin that is valid for `rpId` (§5.2). */
export function isOriginForRpId(origin: string, rpId: string): boolean {
  const match = ORIGIN.exec(origin);
  if (match === null) return false;
  const [, scheme, host = "", port] = match;
  if (!isHost(host)) return false;
  if (scheme === "http" && host !== "localhost" && host !== "127.0.0.1") return false;
  if (host !== rpId && (IPV4.test(host) || !host.endsWith(`.${rpId}`))) return false;
  return port === undefined || (Number(port) <= 65535 && Number(port) !== (scheme === "https" ? 443 : 80));
}
