# KuroCodex CLI AI Agent

> Modular · Multi-Provider · by Zenithx

```
  ██╗  ██╗██╗   ██╗██████╗  ██████╗  ██████╗ ██████╗ ██████╗ ███████╗██╗  ██╗
  ██║ ██╔╝██║   ██║██╔══██╗██╔═══██╗██╔════╝██╔═══██╗██╔══██╗██╔════╝╚██╗██╔╝
  █████╔╝ ██║   ██║██████╔╝██║   ██║██║     ██║   ██║██║  ██║█████╗   ╚███╔╝ 
  ██╔═██╗ ██║   ██║██╔══██╗██║   ██║██║     ██║   ██║██║  ██║██╔══╝   ██╔██╗ 
  ██║  ██╗╚██████╔╝██║  ██║╚██████╔╝╚██████╗╚██████╔╝██████╔╝███████╗██╔╝ ██╗
  ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═╝ ╚═════╝  ╚═════╝ ╚═════╝ ╚═════╝ ╚══════╝╚═╝  ╚═╝
```

## Install

```bash
chmod +x install.sh && ./install.sh
```

Atau manual:
```bash
npm install
npm install -g .
```

## Jalankan

```bash
kurocodex
```

## Fitur

| Kategori       | Fitur                                                                    |
|----------------|----------------------------------------------------------------------------|
| 🤖 AI          | DeepSeek, Claude, Gemini, Copilot, ChatGPT, 9router (Qwen/Kimi/GPT/Grok)  |
| 📁 File/Exec   | Read file, execute command (dengan konfirmasi)                           |
| 🌍 Recon       | DNS lookup, TCP port scan, subdomain enum (crt.sh)                       |
| 🤖 Recon Agent | `/pentest <domain>` — whois+DNS+subdomain+port+expose-check otomatis, laporan ditulis AI |
| 💾 Session     | Save/load chat history                                                   |

## Commands

```
/provider <name>       Ganti AI provider (deepseek/claude/gemini/copilot/chatgpt/9router)
/setkey <prov> <key>   Simpan API key
/status                Status provider & keys
/clear                 Hapus history

/read <file>           Baca file lokal
/exec <cmd>            Jalankan shell command

/dns <domain>          DNS lookup
/port <host> [a-b]     TCP port scan (default 1-1000)
/subdomain <domain>    Enumerasi subdomain pasif (crt.sh)
/pentest <domain>      Recon otomatis (whois+dns+subdomain+port+expose) + laporan AI

/save <name>           Simpan session
/load <name>           Load session
exit                   Keluar
```

## Config

Config (default provider, saved API keys, dsb) disimpan sebagai JSON biasa di
`~/.kurocodex/config.json`, mode file `600` dan folder `700` (owner-only).

## Recon — pakai secara bertanggung jawab

`/port`, `/subdomain`, dan `/pentest` hanya untuk target yang **kamu punya izin**
untuk diuji (program bug bounty, aset milik sendiri, atau scope yang sudah
disetujui). `/pentest` (dan trigger natural language seperti "cek kerentanan
<domain>") hanya menjalankan teknik pasif/non-destruktif — whois, DNS, crt.sh,
TCP connect-scan, HTTP GET biasa. Tidak ada payload exploit yang dikirim.
Temuan yang butuh verifikasi aktif (SQLi/XSS/dll) tetap harus kamu jalankan
dan konfirmasi manual sesuai scope izin kamu.

## Requirements

- Node.js ≥ 18
- `whois` (dipakai otomatis oleh `/pentest`): `apt install whois`
