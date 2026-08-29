import net from 'net';
import dns from 'dns/promises';
import { exec as execCb } from 'child_process';
import { promisify } from 'util';
import axios from 'axios';
import chalk from 'chalk';
import { log } from '../utils/logger.js';

const exec = promisify(execCb);

// ─── Data-returning helpers (reused by the agent AND the /commands below) ────

export async function getWhoisText(domain) {
  const { stdout } = await exec(`whois ${domain.replace(/[^a-zA-Z0-9.\-]/g, '')}`, { timeout: 15000, maxBuffer: 1024 * 1024 });
  return stdout.split('\n').slice(0, 40).join('\n');
}

export async function getDnsRecords(domain) {
  const types = ['A', 'AAAA', 'MX', 'TXT', 'NS', 'CNAME'];
  const out = {};
  for (const type of types) {
    try { out[type] = await dns.resolve(domain, type); }
    catch { out[type] = null; }
  }
  return out;
}

export function checkPort(host, port, timeout = 800) {
  return new Promise(resolve => {
    const socket = new net.Socket();
    let done = false;
    const finish = open => { if (!done) { done = true; socket.destroy(); resolve(open); } };
    socket.setTimeout(timeout);
    socket.once('connect', () => finish(true));
    socket.once('timeout', () => finish(false));
    socket.once('error', () => finish(false));
    socket.connect(port, host);
  });
}

export async function scanPorts(host, start = 1, end = 1000) {
  end = Math.min(end, start + 3000);
  const CONCURRENCY = 100;
  const open = [];
  const ports = [];
  for (let p = start; p <= end; p++) ports.push(p);
  for (let i = 0; i < ports.length; i += CONCURRENCY) {
    const batch = ports.slice(i, i + CONCURRENCY);
    const results = await Promise.all(batch.map(p => checkPort(host, p)));
    results.forEach((isOpen, idx) => { if (isOpen) open.push(batch[idx]); });
  }
  return open;
}

export async function getSubdomains(domain) {
  const { data } = await axios.get(`https://crt.sh/?q=%25.${encodeURIComponent(domain)}&output=json`, { timeout: 20000 });
  const names = new Set();
  for (const row of data) {
    String(row.name_value || '').split('\n').forEach(n => {
      n = n.trim().toLowerCase();
      if (n && n.endsWith(domain) && !n.includes('*')) names.add(n);
    });
  }
  return [...names].sort();
}

// ─── /dns <domain> ────────────────────────────────────────────────────────────

export async function cmdDns(domain) {
  if (!domain) return log.error('Usage: /dns <domain>');
  const records = await getDnsRecords(domain);
  console.log('');
  console.log(chalk.cyan(`  ┌─ DNS · ${domain} ─`));
  for (const [type, val] of Object.entries(records)) {
    console.log(val
      ? `  │  ${chalk.yellow(type.padEnd(6))} ${JSON.stringify(val)}`
      : `  │  ${chalk.dim(type.padEnd(6))} ${chalk.dim('-')}`);
  }
  console.log(chalk.cyan('  └─'));
  console.log('');
}

// ─── /port <host> [range, e.g. 1-1000] ────────────────────────────────────────

export async function cmdPort(host, rangeArg) {
  if (!host) return log.error('Usage: /port <host> [start-end]');
  let start = 1, end = 1000;
  if (rangeArg && /^\d+-\d+$/.test(rangeArg)) {
    [start, end] = rangeArg.split('-').map(Number);
  }
  log.info(`Scanning ${chalk.cyan(host)} ports ${start}-${end} ...`);
  const open = await scanPorts(host, start, end);
  console.log('');
  console.log(open.length ? chalk.green(`  ✔ Open ports: ${open.join(', ')}`) : chalk.dim('  Tidak ada port terbuka di range ini.'));
  console.log('');
}

// ─── /subdomain <domain> — passive enum via crt.sh (certificate transparency) ─

export async function cmdSubdomain(domain) {
  if (!domain) return log.error('Usage: /subdomain <domain>');
  log.info(`Mencari subdomain untuk ${chalk.cyan(domain)} via crt.sh ...`);
  try {
    const list = await getSubdomains(domain);
    console.log('');
    if (!list.length) {
      console.log(chalk.dim('  Tidak ada hasil.'));
    } else {
      list.forEach(n => console.log('  ' + chalk.green(n)));
      console.log(chalk.dim(`\n  Total: ${list.length} subdomain (pasif, dari certificate transparency log)`));
    }
    console.log('');
  } catch (e) {
    log.error(`Gagal query crt.sh: ${e.message}`);
  }
}
