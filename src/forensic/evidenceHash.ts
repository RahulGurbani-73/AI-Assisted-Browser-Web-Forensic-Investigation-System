/**
 * SHA-256 Evidence Integrity Verification Utilities
 * Uses the standard Web Crypto API (SHA-256) so hashes are cryptographically genuine
 * and reproducible against Python's hashlib.sha256().
 */

export async function sha256FromBuffer(buffer: ArrayBuffer): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', buffer);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export async function sha256FromString(input: string): Promise<string> {
  const encoded = new TextEncoder().encode(input);
  return sha256FromBuffer(encoded.buffer);
}

export function shortHash(hash: string, prefix = 10, suffix = 6): string {
  if (!hash || hash.length <= prefix + suffix + 3) return hash;
  return `${hash.slice(0, prefix)}…${hash.slice(-suffix)}`;
}
