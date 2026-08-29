import fs from 'fs';
import path from 'path';
import { homedir } from 'os';

const CONFIG_DIR  = path.join(homedir(), '.kurocodex');
const CONFIG_FILE = path.join(CONFIG_DIR, 'config.json');

function ensureDir() {
  if (!fs.existsSync(CONFIG_DIR)) {
    fs.mkdirSync(CONFIG_DIR, { recursive: true, mode: 0o700 });
  }
}

const DEFAULT_CONFIG = {
  default_provider:   'deepseek',
  allow_file_read:    false,
  allow_command_exec: false,
  api_keys:           {},
};

export function saveConfig(config) {
  ensureDir();
  fs.writeFileSync(CONFIG_FILE, JSON.stringify(config, null, 2), { mode: 0o600 });
}

export function loadConfig() {
  if (!fs.existsSync(CONFIG_FILE)) {
    saveConfig(DEFAULT_CONFIG);
    return { ...DEFAULT_CONFIG };
  }
  try {
    const raw = fs.readFileSync(CONFIG_FILE, 'utf-8');
    return { ...DEFAULT_CONFIG, ...JSON.parse(raw) };
  } catch {
    return { ...DEFAULT_CONFIG };
  }
}

export function setApiKey(provider, key) {
  const config = loadConfig();
  if (!config.api_keys) config.api_keys = {};
  config.api_keys[provider] = key;
  saveConfig(config);
}

export function getApiKey(provider) {
  const config = loadConfig();
  return config.api_keys?.[provider] || '';
}

export function setConfigValue(key, value) {
  const config = loadConfig();
  config[key] = value;
  saveConfig(config);
}

export { CONFIG_DIR, CONFIG_FILE };
