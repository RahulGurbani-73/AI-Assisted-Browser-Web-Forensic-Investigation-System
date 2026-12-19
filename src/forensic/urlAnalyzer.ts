import type { UrlAnalysisResult, UrlHeuristicFlag } from '../types/forensics';

const URL_SHORTENERS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'goo.gl',
  'ow.ly',
  'is.gd',
  'buff.ly',
  'rb.gy',
  'cutt.ly',
  'shorturl.at',
]);

const SUSPICIOUS_KEYWORDS = [
  'login',
  'signin',
  'verify',
  'secure',
  'account',
  'update',
  'confirm',
  'wallet',
  'password',
  'credential',
  'reset',
  'auth',
  'billing',
  'invoice',
  'payload',
  'drop',
  'shell',
  'bypass',
  'token',
  'session',
  'archive',
];

const UNUSUAL_TLDS = new Set([
  '.xyz',
  '.top',
  '.click',
  '.zip',
  '.mov',
  '.tk',
  '.ml',
  '.ga',
  '.cf',
  '.gq',
  '.invalid',
  '.test',
  '.onion',
  '.ru',
  '.su',
]);

const IPV4_REGEX = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const IPV6_REGEX = /^\[?[0-9a-fA-F:]+\]?$/;

export function extractDomain(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    return parsed.hostname.toLowerCase();
  } catch {
    const match = rawUrl.match(/^(?:https?:\/\/)?([^/:?#]+)/i);
    return (match?.[1] ?? 'unknown').toLowerCase();
  }
}

export function computeShannonEntropy(str: string): number {
  if (!str) return 0;
  const counts = new Map<string, number>();
  for (const ch of str) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  const len = str.length;
  for (const count of counts.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(3));
}

export function analyzeUrl(rawUrl: string): UrlAnalysisResult {
  const flags: UrlHeuristicFlag[] = [];
  let parsed: URL | null = null;
  try {
    parsed = new URL(rawUrl);
  } catch {
    try {
      parsed = new URL(`http://${rawUrl}`);
    } catch {
      parsed = null;
    }
  }

  const protocol = parsed?.protocol?.replace(':', '').toLowerCase() ?? 'unknown';
  const hostname = (parsed?.hostname ?? extractDomain(rawUrl)).toLowerCase();
  const fullPathAndQuery = `${parsed?.pathname ?? ''}${parsed?.search ?? ''}`.toLowerCase();
  const lowerUrl = rawUrl.toLowerCase();

  const isIpAddress = IPV4_REGEX.test(hostname) || (hostname.includes(':') && IPV6_REGEX.test(hostname));
  const isHttp = protocol === 'http';
  const isShortener = URL_SHORTENERS.has(hostname) || URL_SHORTENERS.has(hostname.replace(/^www\./, ''));

  const hostParts = isIpAddress ? [] : hostname.split('.').filter(Boolean);
  const subdomainCount = hostParts.length > 2 ? hostParts.length - 2 : 0;
  const rootDomain = isIpAddress
    ? hostname
    : hostParts.length >= 2
      ? hostParts.slice(-2).join('.')
      : hostname;

  const tld = isIpAddress ? '' : `.${hostParts[hostParts.length - 1] ?? ''}`;
  const hasSuspiciousTld = UNUSUAL_TLDS.has(tld);

  const matchedKeywords = SUSPICIOUS_KEYWORDS.filter(
    (kw) => hostname.includes(kw) || fullPathAndQuery.includes(kw),
  );

  const entropy = computeShannonEntropy(rawUrl);
  const urlLength = rawUrl.length;

  if (isIpAddress) {
    flags.push({
      code: 'IP_HOST',
      label: 'IP-address host',
      weight: 0.36,
      detail: `URL targets raw IP address (${hostname}) instead of a registered domain name.`,
    });
  }

  if (isHttp) {
    flags.push({
      code: 'INSECURE_HTTP',
      label: 'Unencrypted HTTP',
      weight: 0.18,
      detail: 'Connection uses plaintext HTTP rather than TLS-encrypted HTTPS.',
    });
  }

  if (isShortener) {
    flags.push({
      code: 'SHORTENER',
      label: 'URL shortener',
      weight: 0.22,
      detail: `Hostname (${hostname}) masks the final destination URL.`,
    });
  }

  if (subdomainCount >= 2) {
    flags.push({
      code: 'NESTED_SUBDOMAINS',
      label: 'Nested subdomains',
      weight: subdomainCount >= 3 ? 0.26 : 0.17,
      detail: `Detected ${subdomainCount} subdomain levels inside hostname (${hostname}).`,
    });
  }

  if (hasSuspiciousTld) {
    flags.push({
      code: 'UNUSUAL_TLD',
      label: 'Unusual or test TLD',
      weight: 0.16,
      detail: `Top-level domain (${tld}) warrants additional provenance verification.`,
    });
  }

  if (matchedKeywords.length > 0) {
    const kwWeight = Math.min(0.28, 0.09 * matchedKeywords.length);
    flags.push({
      code: 'SENSITIVE_KEYWORDS',
      label: 'Sensitive keywords',
      weight: kwWeight,
      detail: `Matched term(s): ${matchedKeywords.slice(0, 5).join(', ')}.`,
    });
  }

  if (urlLength > 100) {
    flags.push({
      code: 'LONG_URL',
      label: 'Extended URL length',
      weight: urlLength > 160 ? 0.18 : 0.11,
      detail: `URL length is ${urlLength} characters, exceeding typical navigation paths.`,
    });
  }

  if (entropy > 4.6) {
    flags.push({
      code: 'HIGH_ENTROPY',
      label: 'High character entropy',
      weight: 0.12,
      detail: `Shannon entropy is ${entropy.toFixed(2)} bits/char (obfuscated tokens or long parameters possible).`,
    });
  }

  if (hostname.includes('xn--') || lowerUrl.includes('%2f%2f') || lowerUrl.includes('@')) {
    flags.push({
      code: 'ENCODING_TRICK',
      label: 'Encoded or punycode pattern',
      weight: 0.24,
      detail: 'Contains punycode prefix, embedded @ symbol, or double-encoded redirect pattern.',
    });
  }

  const rawScore = flags.reduce((acc, f) => acc + f.weight, 0);
  const heuristicScore = Number(Math.min(1, rawScore).toFixed(3));

  const classification: UrlAnalysisResult['classification'] =
    heuristicScore >= 0.5 ? 'flagged' : heuristicScore >= 0.22 ? 'unusual' : 'ordinary';

  return {
    url: rawUrl,
    domain: rootDomain,
    hostname,
    protocol,
    subdomainCount,
    urlLength,
    entropy,
    isIpAddress,
    isHttp,
    isShortener,
    hasSuspiciousTld,
    matchedKeywords,
    flags,
    heuristicScore,
    classification,
  };
}
