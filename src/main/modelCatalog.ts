/**
 * Fetch + cache the REMOTE model catalog.
 *
 * Same shape as the hero payload and the skills catalog: served from cache when
 * fresh, refetched otherwise, and NEVER fatal. A failed fetch falls back to the
 * cached copy, and a missing cache falls back to null — which the renderer reads
 * as "keep the catalog compiled into this build".
 *
 * The point of this file: shipping a model was a build. Now it is an edit to
 * docs/model-catalog.json on main, which every installed copy picks up within
 * the TTL. The baked catalog stays the floor, so the pickers are never empty and
 * never wait on the network.
 */
import { existsSync, readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { exec } from 'node:child_process';
import { getText } from './fetchText';
import { parseModelCatalog, parseAgyModels, CATALOG_SCHEMA_VERSION, type ModelCatalog, type CatalogModel } from '../shared/modelCatalogPayload';

const CATALOG_URL =
  'https://raw.githubusercontent.com/chaitanyagiri/munder-difflin/main/docs/model-catalog.json';

/** Models ship on a human timescale, and a stale list costs the user nothing —
 *  every command field in the app stays editable. Six hours matches the hero
 *  payload; a launch after that refreshes in the background. */
const TTL_MS = 6 * 60 * 60 * 1000;

export interface RemoteCatalogResult {
  /** null = nothing usable came back; the caller keeps its baked catalog. */
  catalog: ModelCatalog | null;
  /** 0 when nothing has ever been fetched. */
  fetchedAt: number;
  /** True when this is a cached or absent copy rather than a fresh fetch. */
  stale: boolean;
}

async function loadRemoteCatalog(
  cachePath: string,
  opts: { force?: boolean } = {}
): Promise<RemoteCatalogResult> {
  let cached: { catalog: ModelCatalog; fetchedAt: number } | null = null;
  try {
    if (existsSync(cachePath)) {
      const read = JSON.parse(readFileSync(cachePath, 'utf8'));
      // Re-validate on READ, not only on fetch. The cache is a file on disk that
      // a previous build wrote; a schema bump or a hand-edit must not reach the
      // pickers unchecked just because it once passed.
      const catalog = parseModelCatalog(read?.catalog);
      if (catalog && typeof read.fetchedAt === 'number') {
        cached = { catalog, fetchedAt: read.fetchedAt };
      }
    }
  } catch { cached = null; }

  if (cached && !opts.force && Date.now() - cached.fetchedAt < TTL_MS) {
    return { catalog: cached.catalog, fetchedAt: cached.fetchedAt, stale: false };
  }

  try {
    const body = await getText(CATALOG_URL, { timeoutMs: 8000 });
    // Parse the JSON and the SHAPE separately: valid JSON that is not a catalog
    // must fall back, not reach a picker as undefined rows.
    const catalog = parseModelCatalog(JSON.parse(body));
    if (!catalog) throw new Error('not a model catalog');
    const payload = { catalog, fetchedAt: Date.now() };
    try {
      mkdirSync(dirname(cachePath), { recursive: true });
      writeFileSync(cachePath, JSON.stringify(payload));
    } catch { /* the cache is an optimisation, not the feature */ }
    return { ...payload, stale: false };
  } catch {
    if (cached) return { catalog: cached.catalog, fetchedAt: cached.fetchedAt, stale: true };
    return { catalog: null, fetchedAt: 0, stale: true };
  }
}

// ─── live Antigravity list ──────────────────────────────────────────────────
// `agy models` is the source of truth for what `agy --model` accepts, and it
// changes without an app release (Gemini 3.x Flash vanished from it). So the
// Antigravity picker is overlaid with its output, ahead of both the remote and
// the baked list. Failure (agy missing, offline, timeout) falls back to the last
// good list on disk, then to whatever the remote/baked catalog says.

let agyMemo: { at: number; models: CatalogModel[] } | null = null;

function runAgyModels(): Promise<string | null> {
  return new Promise((resolve) => {
    // `agy` resolves via PATH; a shell lets Windows find agy.exe/.cmd shims.
    exec('agy models', { timeout: 20_000, windowsHide: true }, (err, stdout) =>
      resolve(err ? null : String(stdout)));
  });
}

async function liveAntigravity(cachePath: string, force: boolean): Promise<CatalogModel[] | null> {
  if (agyMemo && !force && Date.now() - agyMemo.at < TTL_MS) return agyMemo.models;
  const file = join(dirname(cachePath), 'agy-models.json');
  const fresh = parseAgyModels(await runAgyModels());
  if (fresh) {
    agyMemo = { at: Date.now(), models: fresh };
    try { mkdirSync(dirname(file), { recursive: true }); writeFileSync(file, JSON.stringify(fresh)); } catch { /* optimisation */ }
    return fresh;
  }
  try {
    // Re-validate on read, same as the remote cache.
    const raw = JSON.parse(readFileSync(file, 'utf8'));
    const again = parseModelCatalog({ version: CATALOG_SCHEMA_VERSION, providers: { antigravity: raw } });
    return again?.providers.antigravity ?? null;
  } catch { return null; }
}

export async function loadModelCatalog(
  cachePath: string,
  opts: { force?: boolean } = {}
): Promise<RemoteCatalogResult> {
  const [remote, agy] = await Promise.all([
    loadRemoteCatalog(cachePath, opts),
    liveAntigravity(cachePath, opts.force === true)
  ]);
  if (!agy) return remote;
  return {
    ...remote,
    catalog: {
      version: CATALOG_SCHEMA_VERSION,
      providers: { ...(remote.catalog?.providers ?? {}), antigravity: agy }
    }
  };
}
