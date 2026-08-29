import chalk from 'chalk';

export function showHelp() {
  console.log('');
  console.log(chalk.cyan('  ┌─ KUROCODEX · Command Reference ───────────────────────────────────────────┐'));
  const rows = [
    ['AI & Config',                                                  ''],
    ['/provider <name>',   'Ganti provider: deepseek / claude / gemini / copilot / 9router'],
    ['/setkey <prov> <k>', 'Simpan API key'],
    ['/status',            'Cek status provider & API key'],
    ['/clear',             'Hapus history chat'],
    ['',                   ''],
    ['File & System',                                                 ''],
    ['/read <path>',       'Baca file lokal (konfirmasi + izin)'],
    ['/exec <cmd>',        'Jalankan command shell (konfirmasi + izin)'],
    ['/debug <path>',      'Debug & analisis file/folder dengan AI'],
    ['/feature <path>',    'Tambahkan fitur baru ke file/folder dengan AI'],
    ['',                   ''],
    ['Recon Agent',                                                   ''],
    ['/pentest <domain>',  'Cek keamanan full otomatis: recon pasif + vuln scan aktif + laporan AI'],
    ['(chat biasa)',       'Ketik "cek keamanan website <domain>" — agent otomatis jalanin semua & validasi'],
    ['',                   ''],
    ['Network / Recon',                                               ''],
    ['/dns <domain>',      'DNS lookup (A, AAAA, MX, TXT, NS, CNAME)'],
    ['/port <host> [a-b]', 'TCP port scan (default 1-1000)'],
    ['/subdomain <domain>','Enumerasi subdomain pasif (crt.sh)'],
    ['/vulnscan <target>', 'Satu command buat cek semua: CVE match, XSS, SQLi, SSTI, WP/Laravel/Joomla, CORS/OAuth, header + AI'],
    ['/cve <target> <id>', 'Validasi 1 CVE spesifik secara manual (mis: CVE-2021-3129, WP-XMLRPC)'],
    ['/cvelookup <product> [ver] [from] [to]', 'Riset manual: cari CVE by keyword via NVD (default 2020-2026)'],
    ['/redis <host> [port]','Validasi Redis exposed publik (default port 6379)'],
    ['/model [alias]',     'Lihat/ganti model 9router (opus-thinking/qwen/kimi/gpt/grok)'],
    ['/model [alias]',     'Lihat/ganti model 9router (opus/qwen/kimi/gpt/grok/opus-thinking)'],
    ['',                   ''],
    ['Localhost / Runner',                                            ''],
    ['/run <file>',        'Jalankan file (js/py/ts/go/rs/rb/php/java/c/cpp/sh...)'],
    ['/run <folder>',      'Jalankan project folder, auto zip jika banyak file'],
    ['',                   ''],
    ['Session',                                                       ''],
    ['/save <name>',       'Simpan session chat'],
    ['/load <name>',       'Load session chat'],
    ['exit / quit',        'Keluar dari KUROCODEX'],
  ];

  for (const [cmd, desc] of rows) {
    if (!cmd && !desc) { console.log('  │'); continue; }
    if (!desc) {
      console.log('  │  ' + chalk.yellow.bold(`── ${cmd}`));
      continue;
    }
    console.log('  │  ' + chalk.green(cmd.padEnd(22)) + chalk.dim(desc));
  }
  console.log(chalk.cyan('  └─────────────────────────────────────────────────────────────────────────────┘'));
  console.log('');
}
