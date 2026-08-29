import axios from 'axios';
import { getApiKey, loadConfig } from '../utils/config.js';

// Base URL kurocodex-provider (Vercel) — bisa di-override via /setkey 9router_base <url>
const DEFAULT_BASE = 'https://kurocodex-provider.vercel.app/api/v1/chat/completions';

function getBaseUrl() {
  const config = loadConfig();
  return config.api_keys?.['9router_base'] || process.env.ROUTER9_BASE_URL || DEFAULT_BASE;
}

export const ROUTER9_MODELS = {
  'opus-thinking': 'vin/claude-opus-5-thinking',
  'opus':          'vin/claude-opus-5',
  'qwen':          'qwn/qwen3.8-max',
  'kimi':          'bd/moonshotai/Kimi-K3',
  'gpt':           'cx/gpt-5.6-luna',
  'grok':          'gcli/grok-4.6',
};

// List alias -> model string untuk display
export const ROUTER9_MODEL_LIST = Object.entries(ROUTER9_MODELS).map(
  ([alias, model]) => ({ alias, model })
);

function toMessages(prompt, history = []) {
  const msgs = [];
  for (const h of history.slice(-8)) {
    msgs.push({ role: 'user',      content: h.user      });
    msgs.push({ role: 'assistant', content: h.assistant });
  }
  msgs.push({ role: 'user', content: prompt });
  return msgs;
}

export async function router9Chat(prompt, history = [], modelAlias = 'qwen') {
  const apiKey = getApiKey('9router') || process.env.ROUTER9_API_KEY;
  if (!apiKey) throw new Error('9router: API key belum diset. Jalankan /setkey 9router kuro-xxxxx');

  const model = ROUTER9_MODELS[modelAlias] || modelAlias; // support model string langsung
  const baseUrl = getBaseUrl();

  try {
    const { data } = await axios.post(
      baseUrl,
      { model, messages: toMessages(prompt, history) },
      {
        timeout: 120000,
        headers: {
          'Content-Type':  'application/json',
          'Authorization': `Bearer ${apiKey}`,
        },
      }
    );
    const answer = data?.choices?.[0]?.message?.content || '';
    if (!answer) throw new Error(`respons kosong dari model ${model}`);
    return { answer, model };
  } catch (e) {
    const msg = e.response?.data
      ? JSON.stringify(e.response.data).slice(0, 300)
      : e.message;
    throw new Error(`9router gagal [${model}]: ${msg}`);
  }
}
