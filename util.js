const E = new TextEncoder();
export const now = () => Date.now();
export const b64u = (buf) => {
  const a = new Uint8Array(buf);
  let s = '';
  for (let i = 0; i < a.length; i++) s += String.fromCharCode(a[i]);
  return btoa(s).split('+').join('-').split('/').join('_').split('=').join('');
};
export const rnd = (n = 16) => b64u(crypto.getRandomValues(new Uint8Array(n)));
export const sha = async (s) => b64u(await crypto.subtle.digest('SHA-256', E.encode(s)));
export async function hmac(key, data) {
  const k = await crypto.subtle.importKey('raw', E.encode(key || 'dev'), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return b64u(await crypto.subtle.sign('HMAC', k, E.encode(data)));
}
export function eq(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}
export class HttpError extends Error { constructor(status, msg) { super(msg); this.status = status; } }
export const bad = (status, msg) => { throw new HttpError(status, msg); };
export const str = (v, max = 200) => (typeof v === 'string' ? v.trim().slice(0, max) : '');
export const int = (v, d = 0) => { const n = Math.floor(Number(v)); return Number.isFinite(n) ? n : d; };
export const json = (o, status = 200, headers = {}) => new Response(JSON.stringify(o), { status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...headers } });
export const QUESTIONS = {
  q1: 'What was the name of your first pet?',
  q2: 'What city were you born in?',
  q3: 'What was the name of your primary school?',
  q4: 'What was your childhood nickname?',
  q5: "What is your best friend's first name?",
  q6: 'What was the model of your first phone?',
  q7: 'What street did you grow up on?',
  q8: 'What is your favorite food?',
  q9: "What is your favorite teacher's name?",
  q10: "What is your mother's hometown?"
};
