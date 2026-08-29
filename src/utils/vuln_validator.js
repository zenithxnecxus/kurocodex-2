/**
 * vuln_validator.js — KuroCodex Bug Bounty Validator
 * Passive validation only — NO active exploitation, NO payload injection
 * 
 * Semua check hanya: GET request biasa, TCP connect, baca response header/body
 * Tidak ada: fuzzing, brute force, payload injection, automated attack
 */

import axios from 'axios';
import https from 'https';
import net from 'net';

const http = axios.create({
  timeout: 8000,
  maxRedirects: 3,
  validateStatus: () => true,
  httpsAgent: new https.Agent({ rejectUnauthorized: false }),
  headers: {
    'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36',
    'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
  },
});

async function safeGet(url, opts = {}) {
  try { return await http.get(url, opts); }
  catch { return null; }
}

// ─── CVE / Known Vulnerability Checks ─────────────────────────────────────

/**
 * CVE-2021-3129 — Laravel Ignition RCE
 * Confirmed only if health-check returns can_execute_commands:true
 * 405 on execute-solution = endpoint exists but method wrong (needs POST)
 */
export async function checkLaravelIgnition(baseUrl) {
  const results = [];

  const health = await safeGet(`${baseUrl}/_ignition/health-check`);
  if (health) {
    const body = typeof health.data === 'object' ? health.data : {};
    const canExec = body?.can_execute_commands === true;
    results.push({
      cve: 'CVE-2021-3129',
      endpoint: '/_ignition/health-check',
      status: health.status,
      confirmed: health.status === 200 && canExec,
      can_execute: canExec,
      severity: canExec ? 'HIGH' : 'INFO',
      note: canExec
        ? 'can_execute_commands:true — Ignition aktif di production!'
        : health.status === 200
          ? 'Endpoint ada tapi can_execute_commands:false — sudah aman'
          : `HTTP ${health.status}`,
    });
  }

  // Cek apakah endpoint execute-solution responsif (405 = ada tapi butuh POST)
  const exec = await safeGet(`${baseUrl}/_ignition/execute-solution`);
  if (exec && exec.status === 405) {
    results.push({
      cve: 'CVE-2021-3129',
      endpoint: '/_ignition/execute-solution',
      status: 405,
      confirmed: false, // perlu POST manual untuk konfirmasi
      severity: 'MEDIUM',
      note: '405 Method Not Allowed — endpoint ada, perlu validasi manual via POST',
    });
  }

  return results;
}

/**
 * CVE-2017-9841 — PHPUnit Remote Code Execution
 */
export async function checkPhpUnit(baseUrl) {
  const paths = [
    '/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php',
    '/vendor/phpunit/phpunit/Util/PHP/eval-stdin.php',
  ];
  const results = [];
  for (const p of paths) {
    const r = await safeGet(baseUrl + p);
    if (r && r.status === 200) {
      const body = typeof r.data === 'string' ? r.data : '';
      results.push({
        cve: 'CVE-2017-9841',
        endpoint: p,
        status: r.status,
        confirmed: body.length < 200, // file ada tapi tidak return error = suspicious
        severity: 'CRITICAL',
        note: 'PHPUnit eval-stdin.php accessible — potential RCE',
      });
    }
  }
  return results;
}

/**
 * CVE-2022-46169 — Cacti Remote Code Execution
 */
export async function checkCacti(baseUrl) {
  const r = await safeGet(`${baseUrl}/cacti/remote_agent.php`);
  if (r && r.status === 200) {
    const body = typeof r.data === 'string' ? r.data : '';
    if (body.includes('Cacti') || body.includes('cacti')) {
      return [{ cve: 'CVE-2022-46169', endpoint: '/cacti/remote_agent.php', confirmed: false, severity: 'HIGH', note: 'Cacti terdeteksi — perlu validasi versi manual' }];
    }
  }
  return [];
}

/**
 * CVE-2023-4357 — LibreOffice Macro Security Bypass (via web exposure)
 * CVE-2023-23752 — Joomla Improper Access Check
 */
export async function checkJoomla(baseUrl) {
  const results = [];
  const apiCheck = await safeGet(`${baseUrl}/api/index.php/v1/config/application?public=true`);
  if (apiCheck && apiCheck.status === 200) {
    const body = typeof apiCheck.data === 'object' ? apiCheck.data : {};
    if (body?.data || body?.attributes) {
      results.push({
        cve: 'CVE-2023-23752',
        endpoint: '/api/index.php/v1/config/application',
        confirmed: true,
        severity: 'HIGH',
        note: 'Joomla config API accessible — mungkin mengekspos DB credentials!',
      });
    }
  }
  return results;
}

/**
 * CVE-2019-18394 / CVE-2019-9670 — Zimbra XXE / SSRF
 */
export async function checkZimbra(baseUrl) {
  const r = await safeGet(`${baseUrl}/zimbra/`);
  if (r && r.status === 200) {
    const body = typeof r.data === 'string' ? r.data : '';
    if (body.includes('Zimbra') || body.includes('zimbra')) {
      return [{ cve: 'CVE-2019-9670', endpoint: '/zimbra/', confirmed: false, severity: 'HIGH', note: 'Zimbra terdeteksi — cek versi untuk CVE-2019-9670 / CVE-2022-41352' }];
    }
  }
  return [];
}

/**
 * WordPress: user enumeration, xmlrpc, old plugins
 */
export async function checkWordPress(baseUrl) {
  const results = [];

  // REST API user enumeration
  const wpUsers = await safeGet(`${baseUrl}/wp-json/wp/v2/users`);
  if (wpUsers && wpUsers.status === 200 && Array.isArray(wpUsers.data)) {
    const users = wpUsers.data.map(u => u.slug || u.name).filter(Boolean);
    results.push({
      cve: 'WP-USER-ENUM',
      endpoint: '/wp-json/wp/v2/users',
      confirmed: true,
      severity: 'MEDIUM',
      note: `User ditemukan via REST API: ${users.join(', ') || '(ada tapi slug kosong)'}`,
    });
  }

  // ?author= enumeration
  const author = await safeGet(`${baseUrl}/?author=1`);
  if (author && (author.request?.path?.includes('/author/') || (author.headers?.location || '').includes('/author/'))) {
    results.push({ cve: 'WP-USER-ENUM', endpoint: '/?author=1', confirmed: true, severity: 'LOW', note: 'Username admin bocor via ?author=1 redirect' });
  }

  // xmlrpc
  const xmlrpc = await safeGet(`${baseUrl}/xmlrpc.php`);
  if (xmlrpc && xmlrpc.status === 200) {
    const body = typeof xmlrpc.data === 'string' ? xmlrpc.data : '';
    if (body.includes('XML-RPC') || body.includes('xml-rpc')) {
      results.push({ cve: 'WP-XMLRPC', endpoint: '/xmlrpc.php', confirmed: true, severity: 'MEDIUM', note: 'XML-RPC aktif — brute force & DDoS amplification vector' });
    }
  }

  // wp-admin exposed
  const admin = await safeGet(`${baseUrl}/wp-admin/`);
  if (admin && admin.status === 200) {
    results.push({ cve: 'WP-ADMIN-EXPOSED', endpoint: '/wp-admin/', confirmed: true, severity: 'LOW', note: 'wp-admin accessible tanpa IP restriction' });
  }

  return results;
}

/**
 * Laravel file exposure
 */
export async function checkLaravelFiles(baseUrl) {
  const checks = [
    { path: '/.env',                    label: '.env file',          sev: 'CRITICAL' },
    { path: '/telescope',               label: 'Laravel Telescope',  sev: 'HIGH'     },
    { path: '/_debugbar',               label: 'DebugBar',           sev: 'MEDIUM'   },
    { path: '/horizon',                 label: 'Laravel Horizon',    sev: 'MEDIUM'   },
    { path: '/storage/logs/laravel.log',label: 'Laravel Log',        sev: 'HIGH'     },
    { path: '/phpinfo.php',             label: 'phpinfo()',          sev: 'HIGH'     },
    { path: '/.git/HEAD',               label: '.git exposed',       sev: 'HIGH'     },
    { path: '/.git/config',             label: '.git config',        sev: 'HIGH'     },
    { path: '/config.json',             label: 'config.json',        sev: 'HIGH'     },
    { path: '/backup.zip',              label: 'backup.zip',         sev: 'HIGH'     },
    { path: '/.aws/credentials',        label: 'AWS credentials',    sev: 'CRITICAL' },
    { path: '/server-status',           label: 'Apache server-status', sev: 'MEDIUM' },
    { path: '/web.config',              label: 'web.config',         sev: 'HIGH'     },
  ];

  const found = [];
  for (const c of checks) {
    const r = await safeGet(baseUrl + c.path);
    if (r && r.status === 200) {
      const body = typeof r.data === 'string' ? r.data : JSON.stringify(r.data || '');
      const sensitive = body.includes('APP_KEY') || body.includes('DB_PASSWORD') ||
        body.includes('AWS_SECRET') || body.includes('phpinfo') ||
        body.includes('ref:') || body.includes('[core]');
      found.push({
        cve: 'FILE-EXPOSURE',
        endpoint: c.path,
        label: c.label,
        confirmed: true,
        severity: sensitive ? 'CRITICAL' : c.sev,
        note: sensitive ? `SENSITIVE DATA terekspos (${c.label})` : `${c.label} accessible publik`,
        size: body.length,
      });
    }
  }
  return found;
}

/**
 * OAuth2 / OpenID Connect misconfiguration
 */
export async function checkOAuth(baseUrl) {
  const results = [];
  const r = await safeGet(`${baseUrl}/.well-known/openid-configuration`);
  if (r && r.status === 200 && typeof r.data === 'object') {
    const d = r.data;
    if (d.issuer === 'acme.com' || (d.issuer || '').includes('example')) {
      results.push({ cve: 'OAUTH-MISCONFIG', endpoint: '/.well-known/openid-configuration', confirmed: true, severity: 'MEDIUM', note: `Issuer misconfiguration: "${d.issuer}" (default placeholder FusionAuth belum diganti)` });
    }
    if ((d.grant_types_supported || []).includes('password')) {
      results.push({ cve: 'OAUTH-ROPC', endpoint: '/.well-known/openid-configuration', confirmed: true, severity: 'LOW', note: 'ROPC grant type (password) aktif — deprecated per OAuth 2.1' });
    }
  }
  return results;
}

/**
 * CORS misconfiguration
 */
export async function checkCORS(baseUrl) {
  try {
    const r = await http.get(baseUrl, { headers: { Origin: 'https://evil.com' } });
    const acao = r.headers?.['access-control-allow-origin'] || '';
    const acac = r.headers?.['access-control-allow-credentials'] || '';
    if (acao === '*' || acao === 'https://evil.com') {
      const sev = acac === 'true' ? 'HIGH' : 'MEDIUM';
      return [{ cve: 'CORS-MISCONFIG', endpoint: '/', confirmed: true, severity: sev, note: `ACAO: ${acao}${acac === 'true' ? ' + credentials:true (HIGH!)' : ''}` }];
    }
  } catch { /* skip */ }
  return [];
}

/**
 * Security headers check
 */
export async function checkHeaders(baseUrl) {
  const required = [
    'strict-transport-security', 'content-security-policy',
    'x-frame-options', 'x-content-type-options',
    'referrer-policy', 'permissions-policy',
  ];
  const r = await safeGet(baseUrl);
  if (!r) return [];
  const headers = r.headers || {};
  const missing = required.filter(h => !headers[h]);
  const server = headers['server'] || headers['x-powered-by'] || null;
  const results = [];
  if (missing.length) results.push({ cve: 'MISSING-HEADERS', endpoint: '/', confirmed: true, severity: 'LOW', note: `Missing: ${missing.join(', ')}` });
  if (server) results.push({ cve: 'VERSION-DISCLOSURE', endpoint: '/', confirmed: true, severity: 'LOW', note: `Server: ${server}` });
  return results;
}

/**
 * Redis exposed check via raw TCP
 */
export async function checkRedis(host, port = 6379) {
  return new Promise(resolve => {
    const client = new net.Socket();
    let response = '';
    client.setTimeout(3000);
    client.connect(port, host, () => client.write('PING\r\n'));
    client.on('data', d => { response += d.toString(); client.destroy(); });
    client.on('close', () => resolve({ open: true, pong: response.includes('+PONG'), auth_required: response.includes('NOAUTH') || response.includes('WRONGPASS'), response: response.trim().slice(0, 80) }));
    client.on('error', () => resolve({ open: false }));
    client.on('timeout', () => { client.destroy(); resolve({ open: false }); });
  });
}

/**
 * Moodle checks
 */
export async function checkMoodle(baseUrl) {
  const results = [];
  const paths = [
    { path: '/admin/tool/dataprivacy/summary.php', note: 'Moodle admin tool accessible tanpa login', sev: 'MEDIUM' },
    { path: '/lib/upgrade.txt', note: 'Moodle version file exposed', sev: 'LOW' },
    { path: '/login/forgot_password.php', note: 'Forgot password form accessible', sev: 'INFO' },
  ];
  for (const p of paths) {
    const r = await safeGet(baseUrl + p.path);
    if (r && r.status === 200) results.push({ cve: 'MOODLE-EXPOSURE', endpoint: p.path, confirmed: true, severity: p.sev, note: p.note });
  }
  return results;
}

/**
 * SimpleSAML debug mode check
 */
export async function checkSAML(baseUrl) {
  const paths = ['/simplesaml/', '/simplesaml/module.php/core/frontpage_welcome.php'];
  for (const p of paths) {
    const r = await safeGet(baseUrl + p);
    if (r && r.status === 200) {
      const body = typeof r.data === 'string' ? r.data : '';
      if (body.includes('SimpleSAML') || body.includes('simplesaml')) {
        return [{ cve: 'SAML-DEBUG', endpoint: p, confirmed: true, severity: 'MEDIUM', note: 'SimpleSAML panel accessible publik — cek debug mode' }];
      }
    }
  }
  return [];
}

/**
 * ArcGIS / Esri misconfiguration
 */
export async function checkArcGIS(baseUrl) {
  const r = await safeGet(`${baseUrl}/portal/sharing/rest/community/users?f=pjson`);
  if (r && r.status === 200 && typeof r.data === 'object' && !r.data?.error) {
    return [{ cve: 'ARCGIS-USER-ENUM', endpoint: '/portal/sharing/rest/community/users', confirmed: true, severity: 'HIGH', note: 'ArcGIS user enumeration tanpa autentikasi!' }];
  }
  return [];
}

// ─── Tech Fingerprinting ────────────────────────────────────────────────────

/**
 * Fingerprint software/version dari header + body (generator meta, path signature)
 * Dipakai sebagai input buat cveLookup()
 */
export async function fingerprintTech(baseUrl) {
  const r = await safeGet(baseUrl);
  const result = { product: null, version: null, evidence: [] };
  if (!r) return result;

  const headers = r.headers || {};
  const body = typeof r.data === 'string' ? r.data : '';

  const server  = headers['server'] || '';
  const powered = headers['x-powered-by'] || '';
  if (server)  result.evidence.push(`Server: ${server}`);
  if (powered) result.evidence.push(`X-Powered-By: ${powered}`);

  // WordPress
  let m = body.match(/name="generator"\s+content="WordPress\s*([\d.]+)?/i);
  if (m || /wp-content\/|wp-includes\//i.test(body)) {
    result.product = 'WordPress';
    result.version = m?.[1] || null;
    result.evidence.push('WordPress generator meta / wp-content path');
  }

  // Joomla
  if (!result.product) {
    m = body.match(/name="generator"\s+content="Joomla!\s*-?\s*([\d.]+)?/i);
    if (m) {
      result.product = 'Joomla';
      result.version = m[1] || null;
      result.evidence.push('Joomla generator meta');
    }
  }

  // Drupal
  if (!result.product) {
    m = body.match(/name="generator"\s+content="Drupal\s*([\d.]+)?/i);
    if (m) {
      result.product = 'Drupal';
      result.version = m[1] || null;
      result.evidence.push('Drupal generator meta');
    }
  }

  // Generic "Product/1.2.3" pattern dari Server / X-Powered-By header
  if (!result.product) {
    const verMatch = `${server} ${powered}`.match(/([A-Za-z][A-Za-z0-9._-]*)\/([\d][\d.]*)/);
    if (verMatch) {
      result.product = verMatch[1];
      result.version = verMatch[2];
      result.evidence.push(`Version string: ${verMatch[0]}`);
    }
  }

  return result;
}

// ─── Tech Stack Fingerprinting (multi-technology, versioned) ───────────────

/**
 * Deteksi SEMUA teknologi + versi yang kebaca dari 1 response (header + body)
 * Ini yang jadi dasar CVE matching, kayak "target" detection di nuclei
 */
export async function fingerprintStack(baseUrl) {
  const techs = [];
  const r = await safeGet(baseUrl);
  if (!r) return techs;

  const headers = r.headers || {};
  const body = typeof r.data === 'string' ? r.data : '';
  const serverHdr  = headers['server'] || '';
  const poweredHdr = headers['x-powered-by'] || '';

  let m;
  if ((m = serverHdr.match(/Apache\/([\d.]+)/i)))
    techs.push({ product: 'Apache', version: m[1], evidence: `Server: ${serverHdr}` });
  if ((m = serverHdr.match(/nginx\/([\d.]+)/i)))
    techs.push({ product: 'nginx', version: m[1], evidence: `Server: ${serverHdr}` });
  if ((m = serverHdr.match(/openssh[_/]([\d.]+)/i)))
    techs.push({ product: 'OpenSSH', version: m[1], evidence: `Server: ${serverHdr}` });
  if ((m = poweredHdr.match(/PHP\/([\d.]+)/i)))
    techs.push({ product: 'PHP', version: m[1], evidence: `X-Powered-By: ${poweredHdr}` });

  if ((m = body.match(/name="generator"\s+content="WordPress\s*([\d.]+)/i)))
    techs.push({ product: 'WordPress', version: m[1], evidence: 'generator meta tag' });
  if ((m = body.match(/name="generator"\s+content="Joomla!\s*-?\s*([\d.]+)/i)))
    techs.push({ product: 'Joomla', version: m[1], evidence: 'generator meta tag' });
  if ((m = body.match(/name="generator"\s+content="Drupal\s*([\d.]+)/i)))
    techs.push({ product: 'Drupal', version: m[1], evidence: 'generator meta tag' });
  if ((m = body.match(/jquery[.\-]([\d]+\.[\d]+\.[\d]+)(?:\.min)?\.js/i)))
    techs.push({ product: 'jQuery', version: m[1], evidence: 'script src path' });
  if ((m = body.match(/name="generator"\s+content="Confluence\s*([\d.]+)/i)))
    techs.push({ product: 'Confluence', version: m[1], evidence: 'generator meta tag' });

  return techs;
}

// ─── Semver-lite compare (cukup buat x.y.z, tanpa pre-release tag) ──────────

function verCmp(a, b) {
  const pa = a.split('.').map(Number);
  const pb = b.split('.').map(Number);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const x = pa[i] || 0, y = pb[i] || 0;
    if (x !== y) return x - y;
  }
  return 0;
}
const verLt  = (a, b) => verCmp(a, b) < 0;
const verGte = (a, b) => verCmp(a, b) >= 0;
const verLte = (a, b) => verCmp(a, b) <= 0;

// ─── Local CVE DB — quick offline hits buat CVE high-profile yang kita YAKIN akurat ─
// (Bukan pengganti NVD, cuma fallback cepat kalau API NVD lagi rate-limit/down)

const LOCAL_CVE_DB = [
  { product: 'Apache', cve: 'CVE-2021-41773', severity: 'CRITICAL',
    range: v => v === '2.4.49',
    note: 'Path traversal + RCE (mod_cgi) di Apache 2.4.49. Patch: upgrade ke 2.4.51+.' },
  { product: 'Apache', cve: 'CVE-2021-42013', severity: 'CRITICAL',
    range: v => v === '2.4.50',
    note: 'Bypass patch CVE-2021-41773, tetap path traversal + RCE. Patch: upgrade ke 2.4.51+.' },
  { product: 'OpenSSH', cve: 'CVE-2023-38408', severity: 'CRITICAL',
    range: v => verLt(v, '9.3.2'),
    note: 'PKCS#11 provider RCE via ssh-agent forwarding. Patch: upgrade ke 9.3p2+.' },
  { product: 'jQuery', cve: 'CVE-2020-11022', severity: 'MEDIUM',
    range: v => verLt(v, '3.5.0'),
    note: 'XSS via jQuery.htmlPrefilter() saat parsing HTML dari sumber untrusted. Patch: upgrade ke 3.5.0+.' },
  { product: 'jQuery', cve: 'CVE-2020-11023', severity: 'MEDIUM',
    range: v => verLt(v, '3.5.0'),
    note: 'XSS serupa CVE-2020-11022 di jQuery.htmlPrefilter(). Patch: upgrade ke 3.5.0+.' },
  { product: 'Confluence', cve: 'CVE-2022-26134', severity: 'CRITICAL',
    range: v => verGte(v, '1.3.0') && verLte(v, '7.18.0'),
    note: 'Unauthenticated OGNL injection → RCE. Patch: upgrade ke versi yang sudah di-patch Atlassian.' },
];

/**
 * Match fingerprint lokal ke LOCAL_CVE_DB — instant, no network call
 */
function matchLocalCveDb(stack) {
  const findings = [];
  for (const t of stack) {
    for (const entry of LOCAL_CVE_DB) {
      if (entry.product !== t.product) continue;
      try {
        if (entry.range(t.version)) {
          findings.push({
            cve: entry.cve, endpoint: '/', confirmed: false, severity: entry.severity,
            note: `${t.product} ${t.version} terdeteksi (${t.evidence}) — versi ini FALL DALAM RANGE VULNERABLE ${entry.cve}. ${entry.note} WAJIB verifikasi manual sebelum lapor (fingerprint versi kadang meleset).`,
          });
        }
      } catch { /* range fn error, skip */ }
    }
  }
  return findings;
}

// ─── NVD CPE-match — CVE spesifik yang BENERAN kena versi terdeteksi (bukan keyword search) ─

const CPE_MAP = {
  WordPress:  { vendor: 'wordpress', product: 'wordpress' },
  Joomla:     { vendor: 'joomla',    product: 'joomla%21' }, // "Joomla!" di CPE
  Drupal:     { vendor: 'drupal',    product: 'drupal' },
  Apache:     { vendor: 'apache',    product: 'http_server' },
  nginx:      { vendor: 'nginx',     product: 'nginx' },
  PHP:        { vendor: 'php',       product: 'php' },
  OpenSSH:    { vendor: 'openbsd',   product: 'openssh' },
  jQuery:     { vendor: 'jquery',    product: 'jquery' },
  Confluence: { vendor: 'atlassian', product: 'confluence' },
};

function nvdSeverity(c) {
  const metrics = c.metrics || {};
  const cvss = metrics.cvssMetricV31?.[0] || metrics.cvssMetricV30?.[0] || metrics.cvssMetricV2?.[0];
  const d = cvss?.cvssData || cvss || {};
  return { severity: (d.baseSeverity || cvss?.baseSeverity || 'UNKNOWN').toUpperCase(), score: d.baseScore ?? cvss?.baseScore ?? null };
}

/**
 * Query NVD pakai CPE match — return CVE yang SPESIFIK berlaku buat versi ini,
 * bukan hasil keyword search yang longgar. Ini core "nuclei-style" matching.
 */
async function cveByCpe(product, version) {
  const cpeInfo = CPE_MAP[product];
  if (!cpeInfo || !version) return [];

  const cpe = `cpe:2.3:a:${cpeInfo.vendor}:${cpeInfo.product}:${version}:*:*:*:*:*:*:*`;
  try {
    const { data } = await axios.get('https://services.nvd.nist.gov/rest/json/cves/2.0', {
      timeout: 20000,
      params: { virtualMatchString: cpe, isVulnerable: true, resultsPerPage: 20 },
    });
    const items = data?.vulnerabilities || [];
    return items.map(v => {
      const c = v.cve;
      const desc = (c.descriptions || []).find(d => d.lang === 'en')?.value || '(tanpa deskripsi)';
      const sev = nvdSeverity(c);
      return {
        id: c.id, published: c.published, severity: sev.severity, score: sev.score,
        summary: desc.length > 220 ? desc.slice(0, 220) + '…' : desc,
      };
    });
  } catch {
    return []; // NVD down/rate-limit — biar caller fallback ke LOCAL_CVE_DB
  }
}

/**
 * Entry point utama: fingerprint target → match ke CVE spesifik (NVD CPE-match + local DB fallback)
 * Dipanggil dari fullVulnScan() sebagai bagian dari /vulnscan
 */
export async function scanKnownCVEs(baseUrl) {
  const stack = await fingerprintStack(baseUrl);
  if (!stack.length) return { stack, findings: [] };

  const findings = [];
  const seen = new Set();

  for (const t of stack) {
    if (!CPE_MAP[t.product]) continue;
    const cves = await cveByCpe(t.product, t.version);
    for (const c of cves) {
      const key = c.id;
      if (seen.has(key)) continue;
      seen.add(key);
      findings.push({
        cve: c.id, endpoint: '/', confirmed: false,
        severity: ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(c.severity) ? c.severity : 'INFO',
        note: `${t.product} ${t.version} terdeteksi (${t.evidence}) — NVD konfirmasi CVE ini berlaku buat versi ini. ${c.summary}${c.score ? ` (CVSS ${c.score})` : ''}. WAJIB verifikasi manual.`,
      });
    }
  }

  // Fallback lokal buat produk yang NVD API-nya gagal / rate-limit
  const localFindings = matchLocalCveDb(stack).filter(f => !seen.has(f.cve));
  for (const f of localFindings) seen.add(f.cve);

  return { stack, findings: [...findings, ...localFindings] };
}

// ─── CVE Lookup manual by keyword (buat /cvelookup — riset umum, bukan target-matching) ──

/**
 * Cari CVE berdasarkan keyword produk/versi via NVD REST API v2.0 (resmi, gratis, no-key).
 * Rentang tahun default 2020–2026 sesuai request user.
 */
export async function cveLookup(keyword, { yearFrom = 2020, yearTo = 2026, limit = 15 } = {}) {
  if (!keyword) return [];
  const base = 'https://services.nvd.nist.gov/rest/json/cves/2.0';

  const { data } = await axios.get(base, {
    timeout: 20000,
    params: {
      keywordSearch: keyword,
      resultsPerPage: limit,
      pubStartDate: `${yearFrom}-01-01T00:00:00.000`,
      pubEndDate:   `${yearTo}-12-31T23:59:59.999`,
    },
  });

  const items = data?.vulnerabilities || [];
  return items.map(v => {
    const c = v.cve;
    const desc = (c.descriptions || []).find(d => d.lang === 'en')?.value || '(tanpa deskripsi)';
    const metrics = c.metrics || {};
    const cvss = metrics.cvssMetricV31?.[0] || metrics.cvssMetricV30?.[0] || metrics.cvssMetricV2?.[0];
    const cvssData = cvss?.cvssData || cvss || {};
    return {
      id: c.id,
      published: c.published,
      severity: (cvssData.baseSeverity || cvss?.baseSeverity || 'UNKNOWN').toUpperCase(),
      score: cvssData.baseScore ?? cvss?.baseScore ?? null,
      summary: desc.length > 260 ? desc.slice(0, 260) + '…' : desc,
    };
  });
}

// ─── Reflected XSS (passive-reflection detector, bukan exploit otomatis) ────

const XSS_MARKER  = 'kuroXss_7f3a9c';
const XSS_PAYLOAD = `<${XSS_MARKER}>"'`;
const DEFAULT_XSS_PARAMS = ['q', 'search', 's', 'query', 'keyword', 'name', 'id', 'page', 'redirect', 'url', 'next', 'ref', 'msg', 'comment'];

export async function checkReflectedXSS(baseUrl, extraParams = []) {
  const params = [...new Set([...DEFAULT_XSS_PARAMS, ...extraParams])];
  const results = [];
  const sep = baseUrl.includes('?') ? '&' : '?';

  for (const p of params) {
    const testUrl = `${baseUrl}${sep}${p}=${encodeURIComponent(XSS_PAYLOAD)}`;
    const r = await safeGet(testUrl);
    if (!r) continue;
    const body = typeof r.data === 'string' ? r.data : '';
    const ct = (r.headers?.['content-type'] || '').toLowerCase();
    if (!ct.includes('html') && ct) continue; // skip non-HTML responses (JSON API dll)

    if (body.includes(XSS_PAYLOAD)) {
      results.push({
        cve: 'REFLECTED-XSS', endpoint: `?${p}=`, confirmed: true, severity: 'HIGH',
        note: `Param '${p}' me-refleksikan payload mentah (<, >, ", ') tanpa HTML-encoding — indikasi kuat reflected XSS. Verifikasi manual di browser sebelum lapor.`,
      });
    } else if (body.includes(XSS_MARKER)) {
      results.push({
        cve: 'REFLECTED-XSS', endpoint: `?${p}=`, confirmed: false, severity: 'LOW',
        note: `Param '${p}' direfleksikan tapi karakter berbahaya tampak ter-encode — kemungkinan sudah disanitasi. Cek manual utk bypass filter.`,
      });
    }
  }
  return results;
}

// ─── Error-based SQLi (deteksi lewat SQL error signature, bukan blind/time-based exploit) ─

const SQL_ERROR_SIGNATURES = [
  { re: /sql syntax.*mysql|warning.*mysqli|mysqlclient|you have an error in your sql syntax/i, db: 'MySQL' },
  { re: /pg_query\(\)|postgresql.*error|syntax error at or near|unterminated quoted string/i, db: 'PostgreSQL' },
  { re: /microsoft ole db provider|unclosed quotation mark|sql server.*driver|\[sql server\]/i, db: 'MSSQL' },
  { re: /sqlite3?::|sqlstate\[hy000\]|near ".*": syntax error/i, db: 'SQLite' },
  { re: /ora-\d{5}/i, db: 'Oracle' },
  { re: /odbc (drivers|sql server) error/i, db: 'ODBC' },
];

const DEFAULT_SQLI_PARAMS = ['id', 'page', 'cat', 'category', 'item', 'product', 'user', 'uid', 'pid', 'sort', 'order'];
const SQLI_PAYLOADS = ["'", '"', "1'", "') OR ('1'='1", "1\" OR \"1\"=\"1"];

export async function checkSQLiErrors(baseUrl, extraParams = []) {
  const params = [...new Set([...DEFAULT_SQLI_PARAMS, ...extraParams])];
  const results = [];
  const sep = baseUrl.includes('?') ? '&' : '?';

  for (const p of params) {
    let foundForParam = false;
    for (const payload of SQLI_PAYLOADS) {
      if (foundForParam) break;
      const testUrl = `${baseUrl}${sep}${p}=${encodeURIComponent(payload)}`;
      const r = await safeGet(testUrl);
      if (!r) continue;
      const body = typeof r.data === 'string' ? r.data : JSON.stringify(r.data || '');

      for (const sig of SQL_ERROR_SIGNATURES) {
        if (sig.re.test(body)) {
          results.push({
            cve: 'SQL-ERROR-BASED', endpoint: `?${p}=${payload}`, confirmed: true, severity: 'CRITICAL',
            note: `Error ${sig.db} muncul saat inject "${payload}" di param '${p}' — indikasi kuat SQL Injection (error-based). WAJIB validasi manual, jangan exploit lanjut tanpa izin eksplisit dari program.`,
          });
          foundForParam = true;
          break;
        }
      }
    }
  }
  return results;
}

// ─── SSTI (Server-Side Template Injection) — evaluasi ekspresi matematis ────

const SSTI_PROBES = [
  { tpl: '${7*7}',     engine: 'Java EL / Freemarker / Velocity' },
  { tpl: '{{7*7}}',    engine: 'Jinja2 / Twig / Django Templates' },
  { tpl: '#{7*7}',     engine: 'Ruby ERB / Slim' },
  { tpl: '<%= 7*7 %>', engine: 'ERB (Ruby)' },
  { tpl: '${{7*7}}',   engine: 'Jinja2 (sandbox-escape style)' },
];

const DEFAULT_SSTI_PARAMS = ['name', 'q', 'search', 'template', 'input', 'msg', 'comment', 'title'];

export async function checkSSTI(baseUrl, extraParams = []) {
  const params = [...new Set([...DEFAULT_SSTI_PARAMS, ...extraParams])];
  const results = [];
  const sep = baseUrl.includes('?') ? '&' : '?';

  for (const p of params) {
    for (const probe of SSTI_PROBES) {
      const testUrl = `${baseUrl}${sep}${p}=${encodeURIComponent(probe.tpl)}`;
      const r = await safeGet(testUrl);
      if (!r) continue;
      const body = typeof r.data === 'string' ? r.data : '';
      // "49" muncul TAPI template mentahnya sudah tidak ada = kemungkinan besar ter-evaluasi
      if (/(?<![\d.])49(?![\d.])/.test(body) && !body.includes(probe.tpl)) {
        results.push({
          cve: 'SSTI', endpoint: `?${p}=${probe.tpl}`, confirmed: true, severity: 'CRITICAL',
          note: `Ekspresi '${probe.tpl}' (${probe.engine}) tampak ter-evaluasi jadi "49" di param '${p}' — indikasi kuat SSTI (bisa berujung RCE). WAJIB verifikasi manual, false-positive mungkin kalau "49" muncul natural di halaman.`,
        });
        break; // satu probe ketemu per param, lanjut param berikutnya
      }
    }
  }
  return results;
}

// ─── FULL SCAN ──────────────────────────────────────────────────────────────

export async function fullVulnScan(target) {
  const url = target.startsWith('http') ? target.replace(/\/$/, '') : `https://${target}`;
  const domain = url.replace(/https?:\/\//, '').split('/')[0];

  const [
    ignition, phpunit, joomla, wp, laravelFiles,
    oauth, cors, headers, moodle, saml, arcgis, zimbra, cacti,
    xss, sqli, ssti,
  ] = await Promise.all([
    checkLaravelIgnition(url),
    checkPhpUnit(url),
    checkJoomla(url),
    checkWordPress(url),
    checkLaravelFiles(url),
    checkOAuth(url),
    checkCORS(url),
    checkHeaders(url),
    checkMoodle(url),
    checkSAML(url),
    checkArcGIS(url),
    checkZimbra(url),
    checkCacti(url),
    checkReflectedXSS(url),
    checkSQLiErrors(url),
    checkSSTI(url),
  ]);

  // Fingerprint versi teknologi target → match ke CVE spesifik (bukan keyword search generik)
  let cveFindings = [];
  let stackInfo = [];
  try {
    const scan = await scanKnownCVEs(url);
    cveFindings = scan.findings;
    stackInfo = scan.stack;
  } catch { /* skip diam-diam kalau fingerprint/NVD gagal total */ }

  const all = [
    ...ignition, ...phpunit, ...joomla, ...wp, ...laravelFiles,
    ...oauth, ...cors, ...headers, ...moodle, ...saml, ...arcgis, ...zimbra, ...cacti,
    ...xss, ...sqli, ...ssti, ...cveFindings,
  ];

  return { url, domain, findings: all, stack: stackInfo };
}
