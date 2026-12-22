/**
 * Automatic OpenViking journal. On an agent's Stop hook, append a short entry
 * (time, cwd, session, tail of the last assistant message) to
 * viking://user/<role>/memories/journal/<YYYY-MM-DD>.md so memory accrues even
 * when the agent never calls the OpenViking tools itself.
 *
 * Best-effort and fire-and-forget: a down server, odd transcript or slow write
 * must never touch the hook path. Throttled per agent.
 */
import { openSync, readSync, closeSync, fstatSync } from 'node:fs';
import { vikingUserId, vikingAuth, OPENVIKING_URL } from './hive';

const WRITE_URL = OPENVIKING_URL.replace(/\/mcp$/, '') + '/api/v1/content/write';
const MIN_INTERVAL_MS = 5 * 60_000;
const TAIL_BYTES = 256 * 1024;
const MAX_CHARS = 1200;
const last = new Map<string, number>();

/** Text of the last assistant message in a Claude/Codex jsonl transcript tail. */
export function lastAssistantText(path: string): string {
  const fd = openSync(path, 'r');
  try {
    const size = fstatSync(fd).size;
    const len = Math.min(TAIL_BYTES, size);
    const buf = Buffer.alloc(len);
    readSync(fd, buf, 0, len, size - len);
    const lines = buf.toString('utf8').split('\n');
    if (len < size) lines.shift();
    for (let i = lines.length - 1; i >= 0; i--) {
      const l = lines[i].trim();
      if (!l) continue;
      let o: any;
      try { o = JSON.parse(l); } catch { continue; }
      const m = o?.message ?? o?.payload ?? o;
      if ((o?.type !== 'assistant' && m?.role !== 'assistant')) continue;
      const c = m?.content;
      const text = typeof c === 'string' ? c
        : Array.isArray(c) ? c.filter((b: any) => typeof b?.text === 'string').map((b: any) => b.text).join('\n') : '';
      if (text.trim()) return text.trim();
    }
    return '';
  } finally { closeSync(fd); }
}

export function journalStop(
  meta: { id: string; name?: string } | undefined,
  p: { transcript_path?: string; cwd?: string; session_id?: string },
  now = Date.now()
): void {
  if (!meta || !p.transcript_path) return;
  if (now - (last.get(meta.id) ?? 0) < MIN_INTERVAL_MS) return;
  let text = '';
  try { text = lastAssistantText(p.transcript_path); } catch { return; }
  if (!text) return;
  last.set(meta.id, now);
  const d = new Date(now);
  const day = d.toISOString().slice(0, 10);
  const body = `\n## ${d.toISOString()} - ${p.cwd ?? ''} (session ${p.session_id ?? '?'})\n`
    + (text.length > MAX_CHARS ? text.slice(-MAX_CHARS) : text) + '\n';
  const user = vikingUserId(meta);
  const auth = vikingAuth();
  if (!auth.apiKey) return;
  void fetch(WRITE_URL, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'X-API-Key': auth.apiKey, 'X-OpenViking-Account': auth.account, 'X-OpenViking-User': user },
    body: JSON.stringify({ uri: `viking://user/${user}/memories/journal/${day}.md`, content: body, mode: 'append' }),
    signal: AbortSignal.timeout(5000)
  }).catch(() => { /* best-effort */ });
}
