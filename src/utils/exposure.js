import axios from 'axios';

// Common accidentally-exposed paths — plain GET/HEAD requests only,
// nothing destructive, nothing that submits data or brute-forces anything.
const EXPOSURE_PATHS = [
  '/.env',
  '/.git/config',
  '/.git/HEAD',
  '/wp-admin/',
  '/phpinfo.php',
  '/.well-known/security.txt',
  '/robots.txt',
  '/backup.zip',
  '/config.json',
  '/.aws/credentials',
  '/server-status',
];

const SECURITY_HEADERS = [
  'strict-transport-security',
  'content-security-policy',
  'x-frame-options',
  'x-content-type-options',
  'referrer-policy',
];

export async function checkExposedPaths(baseUrl) {
  const found = [];
  for (const p of EXPOSURE_PATHS) {
    try {
      const res = await axios.get(baseUrl + p, {
        timeout: 6000,
        maxRedirects: 2,
        validateStatus: () => true,
      });
      if (res.status === 200) {
        found.push({ path: p, status: res.status, size: (res.data ? String(res.data).length : 0) });
      }
    } catch { /* unreachable / timeout — skip */ }
  }
  return found;
}

export async function checkSecurityHeaders(baseUrl) {
  try {
    const res = await axios.get(baseUrl, { timeout: 8000, maxRedirects: 3, validateStatus: () => true });
    const headers = res.headers || {};
    const missing = SECURITY_HEADERS.filter(h => !headers[h]);
    return { status: res.status, server: headers['server'] || null, missing };
  } catch (e) {
    return { error: e.message };
  }
}
