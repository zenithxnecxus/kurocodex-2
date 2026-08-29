import chalk from 'chalk';
import ora from 'ora';
import { execSync } from 'child_process';
import {
  fullVulnScan, checkRedis,
  checkLaravelIgnition, checkWordPress, checkLaravelFiles,
  checkOAuth, checkCORS, checkHeaders,
  cveLookup,
} from '../utils/vuln_validator.js';

// ─── Terminal UI helpers ────────────────────────────────────────────────────

const C = {
  crit:   chalk.bgRed.white.bold,
  high:   chalk.bgHex('#C55A11').white.bold,
  medium: chalk.bgBlue.white.bold,
  low:    chalk.bgGray.white.bold,
  info:   chalk.bgGreen.black.bold,
  safe:   chalk.bgGreenBright.black.bold,
};

const SEV_PAD = {
  CRITICAL: C.crit(' CRITICAL '),
  HIGH:     C.high('  HIGH   '),
  MEDIUM:   C.medium(' MEDIUM  '),
  LOW:      C.low('  LOW    '),
  INFO:     C.info('  INFO   '),
};

const SYM = {
  ok:     chalk.green('✔'),
  warn:   chalk.yellow('⚠'),
  fail:   chalk.red('✘'),
  bullet: chalk.cyan('›'),
  arrow:  chalk.dim('→'),
  bar:    chalk.dim('│'),
};

function line(char = '─', len = 58, color = chalk.dim) {
  return color(char.repeat(len));
}

function boxTop(title, color = chalk.cyan) {
  const pad = 56 - title.length;
  const lpad = Math.floor(pad / 2);
  const rpad = pad - lpad;
  console.log('');
  console.log(color('┌' + '─'.repeat(58) + '┐'));
  console.log(color('│') + ' '.repeat(lpad) + chalk.bold(title) + ' '.repeat(rpad) + color('│'));
  console.log(color('└' + '─'.repeat(58) + '┘'));
}

function section(label) {
  console.log('');
  console.log(chalk.cyan('  ┌─ ') + chalk.bold.white(label) + chalk.cyan(' ' + '─'.repeat(Math.max(0, 46 - label.length))));
}

function findingRow(f) {
  const sev = SEV_PAD[f.severity] || SEV_PAD.INFO;
  const icon = f.confirmed ? SYM.fail : SYM.warn;
  console.log(`  ${SYM.bar} ${icon}  ${sev}  ${chalk.white(f.cve)}`);
  console.log(`  ${SYM.bar}    ${SYM.arrow} ${chalk.dim('endpoint:')} ${chalk.cyan(f.endpoint)}`);
  console.log(`  ${SYM.bar}    ${SYM.arrow} ${chalk.dim('detail  :')} ${chalk.yellow(f.note)}`);
  console.log(`  ${SYM.bar}`);
}

// ─── Severity sort order ────────────────────────────────────────────────────

const ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
const sort  = arr => [...arr].sort((a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity));

// ─── /vulnscan <target> ─────────────────────────────────────────────────────

export async function cmdVulnScan(target, callAI) {
  if (!target) {
    console.log('');
    console.log(chalk.red('  Usage: /vulnscan <url-or-domain>'));
    console.log(chalk.dim('  Contoh: /vulnscan https://target.com'));
    return;
  }

  const url    = target.startsWith('http') ? target : `https://${target}`;
  const domain = url.replace(/https?:\/\//, '').split('/')[0];

  // ─── Banner ───────────────────────────────────────────────────────────────
  console.log('');
  console.log(chalk.magenta('  ┌─────────────────────────────────────────────────────┐'));
  console.log(chalk.magenta('  │') + chalk.bold.white('         KuroCodex  —  Bug Bounty Validator          ') + chalk.magenta('│'));
  console.log(chalk.magenta('  │') + chalk.dim('       Passive validation · No active exploit         ') + chalk.magenta('│'));
  console.log(chalk.magenta('  └─────────────────────────────────────────────────────┘'));
  console.log('');
  console.log(`  ${SYM.bullet} Target : ${chalk.cyan.bold(url)}`);
  console.log(`  ${SYM.bullet} Domain : ${chalk.dim(domain)}`);
  console.log('');

  // ─── Run scan ─────────────────────────────────────────────────────────────
  const spinner = ora({
    text: chalk.dim('Memulai passive validation...'),
    color: 'cyan',
    prefixText: ' ',
  }).start();

  let result;
  try {
    spinner.text = chalk.dim('Checking Laravel / PHP exposure...');
    await new Promise(r => setTimeout(r, 300));
    spinner.text = chalk.dim('Checking WordPress, CORS, OAuth...');
    await new Promise(r => setTimeout(r, 300));
    spinner.text = chalk.dim('Checking CVE signatures...');

    result = await fullVulnScan(url);
    spinner.succeed(chalk.green('Scan selesai'));
  } catch (e) {
    spinner.fail(chalk.red('Error: ' + e.message));
    return;
  }

  const findings = result.findings;

  // ─── Detected tech stack ─────────────────────────────────────────────────
  if (result.stack?.length) {
    section('Tech Stack Terdeteksi');
    for (const t of result.stack) {
      console.log(`  ${SYM.bar} ${SYM.bullet} ${chalk.bold.white(t.product)} ${chalk.cyan(t.version)}  ${chalk.dim('(' + t.evidence + ')')}`);
    }
    console.log(`  ${SYM.bar}`);
  }

  // ─── Results ──────────────────────────────────────────────────────────────
  if (!findings.length) {
    section('Hasil Scan');
    console.log(`  ${SYM.bar} ${SYM.ok}  ${chalk.green('Tidak ada kerentanan umum yang terdeteksi.')}`);
    console.log(`  ${SYM.bar}`);
  } else {
    const sorted   = sort(findings);
    const confirmed = sorted.filter(f => f.confirmed);
    const unconfirmed = sorted.filter(f => !f.confirmed);

    if (confirmed.length) {
      section('Temuan Terkonfirmasi');
      for (const f of confirmed) findingRow(f);
    }
    if (unconfirmed.length) {
      section('Perlu Validasi Manual');
      for (const f of unconfirmed) findingRow(f);
    }
  }

  // ─── Summary table ────────────────────────────────────────────────────────
  section('Ringkasan');
  const counts = {};
  for (const f of findings) counts[f.severity] = (counts[f.severity] || 0) + 1;
  if (!Object.keys(counts).length) {
    console.log(`  ${SYM.bar} ${SYM.ok}  ${chalk.green('Clean — tidak ada temuan')}`);
  } else {
    for (const sev of ORDER) {
      if (counts[sev]) {
        console.log(`  ${SYM.bar} ${SEV_PAD[sev]}  ${chalk.white(counts[sev] + ' temuan')}`);
      }
    }
  }
  console.log(`  ${SYM.bar}`);
  console.log('');
  console.log(chalk.dim('  Hanya untuk target dengan izin resmi (bug bounty / VDP)'));

  // ─── AI Analysis ──────────────────────────────────────────────────────────
  if (callAI && findings.length) {
    console.log('');
    console.log(chalk.dim('  ─'.repeat(29)));
    console.log('');
    const aiSpinner = ora({ text: chalk.dim('AI menganalisis temuan...'), color: 'magenta', prefixText: ' ' }).start();

    const prompt = `Kamu adalah security researcher profesional.
Berikut hasil passive vulnerability scan terhadap ${url}:

${findings.map((f, i) =>
  `${i + 1}. [${f.severity}] ${f.cve} — ${f.endpoint}\n   ${f.note}\n   Confirmed: ${f.confirmed}`
).join('\n')}

Tulis analisis singkat dalam Bahasa Indonesia (plain text, TANPA markdown, TANPA simbol **, ##, -, * untuk styling):
1. Temuan paling kritis dan kenapa
2. Rekomendasi tindak lanjut manual (apa yang harus dicek selanjutnya)
3. Estimasi severity keseluruhan (1 kalimat)

Gunakan format bersih karena output tampil di terminal, bukan browser.`;

    try {
      const res = await callAI(prompt);
      aiSpinner.succeed(chalk.magenta('Analisis AI'));
      console.log('');
      // Strip markdown symbols yang mungkin muncul dari AI
      const cleaned = (res.answer || res)
        .replace(/\*\*(.*?)\*\*/g, '$1')
        .replace(/\*(.*?)\*/g, '$1')
        .replace(/#{1,6}\s/g, '')
        .replace(/^[-*]\s/gm, '  › ')
        .replace(/`([^`]+)`/g, '$1');
      const lines = cleaned.split('\n');
      for (const l of lines) {
        if (l.trim()) console.log('  ' + l);
        else console.log('');
      }
    } catch (e) {
      aiSpinner.warn(chalk.yellow('AI tidak tersedia: ' + e.message));
    }
  }

  console.log('');
  // TIDAK ada process.exit() — kembali ke prompt utama
}

// ─── /redis <host> [port] ────────────────────────────────────────────────────

export async function cmdRedisCheck(host, portArg) {
  if (!host) {
    console.log('');
    console.log(chalk.red('  Usage: /redis <host> [port]'));
    console.log(chalk.dim('  Default port: 6379'));
    return;
  }
  const port = parseInt(portArg) || 6379;

  console.log('');
  const spinner = ora({ text: chalk.dim(`Checking Redis ${host}:${port}...`), color: 'cyan', prefixText: ' ' }).start();

  try {
    const r = await checkRedis(host, port);

    if (!r.open) {
      spinner.succeed(chalk.green(`Port ${port} tidak accessible dari internet`));
    } else if (r.pong) {
      spinner.fail(chalk.red(`Redis EXPOSED tanpa autentikasi — ${host}:${port}`));
      console.log('');
      console.log(`  ${SEV_PAD.HIGH}  Redis accessible & unauthenticated`);
      console.log(`  ${SYM.arrow} ${chalk.dim('response:')} ${chalk.yellow(r.response)}`);
      console.log(`  ${SYM.arrow} ${chalk.dim('dampak :')} ${chalk.red('Full read/write akses ke Redis cache — token session, data sensitif')}`);
    } else if (r.auth_required) {
      spinner.warn(chalk.yellow(`Redis accessible tapi butuh auth — ${host}:${port}`));
      console.log(`  ${SYM.arrow} ${chalk.dim('response:')} ${chalk.dim(r.response)}`);
    } else {
      spinner.warn(chalk.yellow(`Port ${port} open tapi bukan Redis (atau unknown service)`));
      console.log(`  ${SYM.arrow} ${chalk.dim('response:')} ${chalk.dim(r.response)}`);
    }
  } catch (e) {
    spinner.fail(chalk.red(e.message));
  }

  console.log('');
  // Tidak exit — kembali ke prompt
}

// ─── /cve <target> <cve-id> — single CVE validator ─────────────────────────

export async function cmdCveCheck(target, cveId, callAI) {
  if (!target || !cveId) {
    console.log('');
    console.log(chalk.red('  Usage: /cve <target> <CVE-ID>'));
    console.log(chalk.dim('  Contoh: /cve https://target.com CVE-2021-3129'));
    console.log(chalk.dim('  CVE yang didukung: CVE-2021-3129, WP-USER-ENUM, WP-XMLRPC, CORS-MISCONFIG, OAUTH-MISCONFIG'));
    return;
  }

  const url = target.startsWith('http') ? target : `https://${target}`;
  console.log('');
  console.log(`  ${SYM.bullet} Validasi ${chalk.cyan.bold(cveId)} pada ${chalk.dim(url)}`);
  console.log('');

  const spinner = ora({ text: chalk.dim('Validating...'), color: 'cyan', prefixText: ' ' }).start();

  let results = [];
  try {
    const id = cveId.toUpperCase();
    if (id === 'CVE-2021-3129')   results = await checkLaravelIgnition(url);
    else if (id === 'WP-USER-ENUM' || id === 'WP-XMLRPC') results = (await checkWordPress(url)).filter(f => f.cve === id);
    else if (id === 'CORS-MISCONFIG') results = await checkCORS(url);
    else if (id === 'OAUTH-MISCONFIG' || id === 'OAUTH-ROPC') results = await checkOAuth(url);
    else if (id === 'MISSING-HEADERS' || id === 'VERSION-DISCLOSURE') results = await checkHeaders(url);
    else if (id === 'FILE-EXPOSURE') results = await checkLaravelFiles(url);
    else {
      spinner.warn(chalk.yellow(`CVE ${cveId} belum ada template validator-nya`));
      return;
    }

    spinner.succeed(chalk.green('Validasi selesai'));
  } catch (e) {
    spinner.fail(chalk.red(e.message));
    return;
  }

  if (!results.length) {
    console.log(`  ${SYM.ok} ${chalk.green('Tidak terdeteksi')}`);
  } else {
    for (const f of results) findingRow(f);
  }

  console.log('');
}

// ─── /cvelookup <product> [versi] [tahun-dari] [tahun-sampai] — NVD search ──

export async function cmdCveLookup(product, version, yearFrom, yearTo) {
  if (!product) {
    console.log('');
    console.log(chalk.red('  Usage: /cvelookup <product> [versi] [tahun-dari] [tahun-sampai]'));
    console.log(chalk.dim('  Contoh: /cvelookup WordPress 6.4'));
    console.log(chalk.dim('  Contoh: /cvelookup "Apache Struts" "" 2020 2024'));
    console.log(chalk.dim('  Default rentang: 2020-2026'));
    return;
  }

  const keyword = version ? `${product} ${version}` : product;
  const from = parseInt(yearFrom) || 2020;
  const to   = parseInt(yearTo)   || 2026;

  console.log('');
  console.log(`  ${SYM.bullet} Mencari CVE untuk ${chalk.cyan.bold(keyword)} (${from}-${to}) via NVD ...`);
  const spinner = ora({ text: chalk.dim('Querying NVD...'), color: 'cyan', prefixText: ' ' }).start();

  try {
    const cves = await cveLookup(keyword, { yearFrom: from, yearTo: to, limit: 20 });
    spinner.succeed(chalk.green(`${cves.length} CVE ditemukan`));

    if (!cves.length) {
      console.log(`  ${SYM.ok} ${chalk.dim('Tidak ada hasil untuk keyword ini di rentang tahun tsb.')}`);
    } else {
      console.log('');
      const sevOrder = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, UNKNOWN: 4 };
      const sorted = [...cves].sort((a, b) => (sevOrder[a.severity] ?? 9) - (sevOrder[b.severity] ?? 9));
      for (const c of sorted) {
        const sev = SEV_PAD[c.severity] || SEV_PAD.INFO;
        console.log(`  ${SYM.bar} ${sev}  ${chalk.bold.white(c.id)}  ${chalk.dim(c.score ? `CVSS ${c.score}` : '')}`);
        console.log(`  ${SYM.bar}    ${SYM.arrow} ${chalk.dim(c.published?.slice(0, 10) || '')}`);
        console.log(`  ${SYM.bar}    ${SYM.arrow} ${chalk.yellow(c.summary)}`);
        console.log(`  ${SYM.bar}`);
      }
    }
  } catch (e) {
    spinner.fail(chalk.red(`Gagal query NVD: ${e.message}`));
    log_dim_fallback();
  }
  console.log('');

  function log_dim_fallback() {
    console.log(chalk.dim('  NVD API kadang rate-limit tanpa API key (5 req/30s). Coba lagi sebentar lagi.'));
  }
}
