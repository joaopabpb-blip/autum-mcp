import fs from 'node:fs';
import path from 'node:path';
import { stripTypeScriptTypes } from 'node:module';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');

function transformSdkBundle(sdkCode: string): string {
  const match = sdkCode.match(/export\{([^}]+)\};?\s*$/);
  if (!match) {
    throw new Error('Não foi possível encontrar o bloco export{...} no final de app-with-deps.js');
  }
  const mappings = match[1]
    .split(',')
    .map((pair) => pair.trim())
    .filter(Boolean)
    .map((pair) => {
      const parts = pair.split(/\s+as\s+/);
      return { internal: parts[0].trim(), exported: (parts[1] || parts[0]).trim() };
    });

  const wanted = new Set([
    'App',
    'applyDocumentTheme',
    'applyHostStyleVariables',
    'applyHostFonts',
    'getDocumentTheme',
    'PostMessageTransport',
  ]);

  const bindings = mappings
    .filter((m) => wanted.has(m.exported))
    .map((m) => `const ${m.exported} = ${m.internal};`)
    .join('\n');

  if (!bindings.includes('const App =')) {
    throw new Error('Símbolo App não encontrado nas exportações de app-with-deps.js');
  }

  return sdkCode.slice(0, match.index) + '\n' + bindings + '\n';
}

export function buildHtml(): string {
  const sdkPath = path.join(rootDir, 'vendor/ext-apps/dist/src/app-with-deps.js');
  const clientPath = path.join(rootDir, 'src/ui-client.ts');
  const outPath = path.join(rootDir, 'dist/app.html');

  const sdkRaw = fs.readFileSync(sdkPath, 'utf8');
  const sdkTransformed = transformSdkBundle(sdkRaw);

  const clientTs = fs.readFileSync(clientPath, 'utf8');
  const clientJs = stripTypeScriptTypes(clientTs, { mode: 'strip' });

  const combinedModuleJs = `${sdkTransformed}\n// --- UI Client ---\n${clientJs}`;
  if (/<\/script/i.test(combinedModuleJs)) {
    throw new Error('O bundle JS contém </script literal, o que quebraria o HTML inline.');
  }

  const html = `<!DOCTYPE html>
<html lang="pt-BR" data-theme="dark">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>OAuth 2.0 &amp; PostgreSQL User Manager</title>
  <style>
    :root {
      --bg-primary: var(--color-background-primary, #0b1120);
      --bg-secondary: var(--color-background-secondary, #131c31);
      --bg-tertiary: var(--color-background-tertiary, #1e293b);
      --text-primary: var(--color-text-primary, #f8fafc);
      --text-secondary: var(--color-text-secondary, #94a3b8);
      --border-primary: var(--color-border-primary, rgba(148, 163, 184, 0.22));
      --accent: #3b82f6;
      --accent-hover: #2563eb;
      --ok: #10b981;
      --warn: #f59e0b;
      --danger: #ef4444;
      --font-sans-stack: var(--font-sans, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif);
    }

    [data-theme="light"] {
      --bg-primary: var(--color-background-primary, #ffffff);
      --bg-secondary: var(--color-background-secondary, #f8fafc);
      --bg-tertiary: var(--color-background-tertiary, #f1f5f9);
      --text-primary: var(--color-text-primary, #0f172a);
      --text-secondary: var(--color-text-secondary, #475569);
      --border-primary: var(--color-border-primary, rgba(15, 23, 42, 0.14));
    }

    * { box-sizing: border-box; }

    body {
      margin: 0;
      padding: 0;
      background: var(--bg-primary);
      color: var(--text-primary);
      font-family: var(--font-sans-stack);
      font-size: 13px;
      line-height: 1.45;
      -webkit-font-smoothing: antialiased;
    }

    code, pre {
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    }

    .shell {
      display: flex;
      flex-direction: column;
      min-height: 100%;
      width: 100%;
    }

    .topbar {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 10px;
      padding: 12px 16px;
      background: var(--bg-secondary);
      border-bottom: 1px solid var(--border-primary);
    }

    .brand {
      display: flex;
      align-items: center;
      gap: 10px;
    }

    .brand-icon {
      width: 34px;
      height: 34px;
      border-radius: 9px;
      background: linear-gradient(135deg, #2563eb, #10b981);
      color: #fff;
      font-weight: 800;
      font-size: 13px;
      display: grid;
      place-items: center;
      flex-shrink: 0;
    }

    .brand-title { font-weight: 700; font-size: 14px; }
    .brand-sub { font-size: 11px; color: var(--text-secondary); word-break: break-all; }

    .status-cluster {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px;
    }

    .pill {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 4px 10px;
      border-radius: 999px;
      font-size: 11.5px;
      font-weight: 600;
      border: 1px solid var(--border-primary);
      background: var(--bg-tertiary);
    }

    .pill-ok {
      background: rgba(16, 185, 129, 0.14);
      border-color: rgba(16, 185, 129, 0.38);
      color: #10b981;
    }

    .pill-warn {
      background: rgba(245, 158, 11, 0.14);
      border-color: rgba(245, 158, 11, 0.38);
      color: #f59e0b;
    }

    .pill-info {
      background: rgba(59, 130, 246, 0.14);
      border-color: rgba(59, 130, 246, 0.38);
      color: #60a5fa;
    }

    .dot { width: 7px; height: 7px; border-radius: 50%; display: inline-block; }
    .dot-ok { background: #10b981; }
    .dot-warn { background: #f59e0b; }
    .dot-info { background: #60a5fa; }

    .tabs {
      display: flex;
      gap: 4px;
      padding: 0 14px;
      background: var(--bg-secondary);
      border-bottom: 1px solid var(--border-primary);
      overflow-x: auto;
    }

    .tab {
      appearance: none;
      background: transparent;
      border: none;
      border-bottom: 2px solid transparent;
      color: var(--text-secondary);
      padding: 9px 12px;
      font-size: 12.5px;
      font-weight: 600;
      cursor: pointer;
      white-space: nowrap;
      display: inline-flex;
      align-items: center;
      gap: 6px;
    }

    .tab:hover { color: var(--text-primary); }
    .tab.active {
      color: var(--text-primary);
      border-bottom-color: var(--accent);
    }

    .tab-count {
      background: var(--bg-tertiary);
      padding: 1px 6px;
      border-radius: 999px;
      font-size: 11px;
    }

    .content { padding: 14px 16px; }
    .stack { display: flex; flex-direction: column; gap: 12px; }

    .toast {
      margin: 10px 16px 0;
      padding: 9px 12px;
      border-radius: 8px;
      font-size: 12.5px;
      font-weight: 600;
    }
    .toast-ok { background: rgba(16, 185, 129, 0.15); border: 1px solid rgba(16, 185, 129, 0.4); color: #10b981; }
    .toast-err { background: rgba(239, 68, 68, 0.15); border: 1px solid rgba(239, 68, 68, 0.4); color: #f87171; }
    .toast-info { background: rgba(59, 130, 246, 0.15); border: 1px solid rgba(59, 130, 246, 0.4); color: #60a5fa; }

    .toolbar {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      margin-bottom: 12px;
      align-items: center;
    }

    .search-input { flex: 1; min-width: 170px; }

    input, select {
      background: var(--bg-primary);
      color: var(--text-primary);
      border: 1px solid var(--border-primary);
      border-radius: 7px;
      padding: 6px 10px;
      font-size: 12.5px;
      font-family: inherit;
    }

    input:focus, select:focus {
      outline: 2px solid rgba(59, 130, 246, 0.45);
      outline-offset: -1px;
    }

    label {
      display: block;
      font-size: 11px;
      font-weight: 600;
      color: var(--text-secondary);
      margin-bottom: 4px;
    }

    .btn {
      appearance: none;
      border: 1px solid transparent;
      border-radius: 7px;
      font-family: inherit;
      font-weight: 600;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 6px;
      transition: background 0.15s ease;
    }
    .btn-sm { padding: 7px 12px; font-size: 12.5px; }
    .btn-xs { padding: 4px 8px; font-size: 11.5px; }
    .btn-primary { background: var(--accent); color: #fff; }
    .btn-primary:hover { background: var(--accent-hover); }
    .btn-ghost {
      background: var(--bg-tertiary);
      color: var(--text-primary);
      border-color: var(--border-primary);
    }
    .btn-ghost:hover { filter: brightness(1.12); }
    .btn-danger {
      background: rgba(239, 68, 68, 0.14);
      color: #f87171;
      border-color: rgba(239, 68, 68, 0.35);
    }
    .btn-danger:hover { background: rgba(239, 68, 68, 0.25); }

    .card {
      background: var(--bg-secondary);
      border: 1px solid var(--border-primary);
      border-radius: 10px;
      padding: 14px;
    }

    .card-title-row {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 10px;
      margin-bottom: 10px;
      flex-wrap: wrap;
    }

    .form-grid { display: flex; flex-direction: column; gap: 10px; margin-bottom: 12px; }
    .grid-4 { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 10px; }
    .grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 10px; }
    .grid-4 input, .grid-4 select, .grid-2 input, .grid-2 select, #pg-conn-input { width: 100%; }
    .form-actions, .btn-row { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }

    .table-wrap {
      border: 1px solid var(--border-primary);
      border-radius: 10px;
      overflow-x: auto;
      background: var(--bg-secondary);
    }

    table { width: 100%; border-collapse: collapse; text-align: left; }
    th {
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--text-secondary);
      background: var(--bg-tertiary);
      padding: 9px 10px;
      border-bottom: 1px solid var(--border-primary);
    }
    td {
      padding: 9px 10px;
      border-bottom: 1px solid var(--border-primary);
      vertical-align: middle;
    }
    tr:last-child td { border-bottom: none; }
    .row-highlight { background: rgba(16, 185, 129, 0.07); }
    .col-check { width: 32px; text-align: center; }
    .col-actions { width: 80px; text-align: right; }
    .empty-cell { text-align: center; padding: 24px; color: var(--text-secondary); }

    .user-cell { display: flex; align-items: center; gap: 9px; }
    .avatar {
      width: 30px;
      height: 30px;
      border-radius: 50%;
      background: linear-gradient(135deg, #3b82f6, #8b5cf6);
      color: #fff;
      font-weight: 700;
      font-size: 13px;
      display: grid;
      place-items: center;
      flex-shrink: 0;
    }
    .user-name { font-weight: 600; display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
    .user-email, .meta-small { font-size: 11.5px; color: var(--text-secondary); }

    .mini-badge {
      font-size: 10px;
      padding: 1px 6px;
      border-radius: 999px;
      font-weight: 700;
    }
    .mini-ok { background: rgba(16, 185, 129, 0.16); color: #10b981; }
    .provider-tag {
      display: inline-block;
      padding: 2px 7px;
      border-radius: 6px;
      font-size: 11px;
      font-weight: 600;
      background: var(--bg-tertiary);
      border: 1px solid var(--border-primary);
    }

    .inline-select { padding: 4px 7px; font-size: 12px; }
    .status-active { border-color: rgba(16, 185, 129, 0.45); }
    .status-pending { border-color: rgba(245, 158, 11, 0.45); }
    .status-suspended { border-color: rgba(239, 68, 68, 0.45); }

    .host-bar {
      margin-top: 10px;
      padding: 10px 12px;
      border-radius: 9px;
      background: var(--bg-secondary);
      border: 1px solid var(--border-primary);
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 8px;
    }
    .host-bar-info { font-size: 12px; color: var(--text-secondary); }
    .host-bar-btns { display: flex; gap: 8px; flex-wrap: wrap; }

    .code-box, .sql-pre {
      background: var(--bg-primary);
      border: 1px solid var(--border-primary);
      border-radius: 8px;
      padding: 10px 12px;
      font-size: 11.5px;
      font-family: ui-monospace, Menlo, monospace;
      word-break: break-all;
      white-space: pre-wrap;
      margin: 8px 0;
    }

    .pending-banner {
      margin-top: 8px;
      padding: 8px 10px;
      border-radius: 7px;
      background: rgba(245, 158, 11, 0.1);
      border: 1px solid rgba(245, 158, 11, 0.35);
      color: #f59e0b;
      font-size: 12px;
    }

    .preset-chips { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 6px; }
    .chip {
      appearance: none;
      background: var(--bg-tertiary);
      color: var(--text-primary);
      border: 1px solid var(--border-primary);
      border-radius: 999px;
      padding: 4px 10px;
      font-size: 11.5px;
      cursor: pointer;
    }
    .chip:hover { border-color: var(--accent); }

    .redirect-screen.redirecting {
      text-align: center;
      padding: 24px 12px;
      display: flex;
      flex-direction: column;
      align-items: center;
      gap: 8px;
    }

    .receipt-user {
      display: flex;
      align-items: center;
      gap: 10px;
      padding: 10px;
      border-radius: 8px;
      background: var(--bg-primary);
      border: 1px solid var(--border-primary);
      margin-bottom: 10px;
    }

    .r-steps { display: flex; flex-direction: column; gap: 7px; margin-bottom: 10px; }
    .r-step {
      display: flex;
      align-items: flex-start;
      gap: 9px;
      padding: 8px 10px;
      border-radius: 8px;
      background: var(--bg-primary);
      border: 1px solid rgba(16, 185, 129, 0.25);
    }
    .r-num {
      width: 20px;
      height: 20px;
      border-radius: 50%;
      background: var(--ok);
      color: #022c22;
      font-weight: 800;
      font-size: 11px;
      display: grid;
      place-items: center;
      flex-shrink: 0;
    }
    .r-title { font-weight: 600; font-size: 12.5px; }
    .r-detail { font-size: 11px; color: var(--text-secondary); font-family: ui-monospace, Menlo, monospace; word-break: break-all; }
    .badge-role { color: var(--ok); font-weight: 600; }

    .sql-logs { display: flex; flex-direction: column; gap: 8px; max-height: 260px; overflow-y: auto; }
    .sql-log-item {
      padding: 8px 10px;
      border-radius: 7px;
      background: var(--bg-primary);
      border: 1px solid var(--border-primary);
    }
    .sql-err { border-color: rgba(239, 68, 68, 0.45); }
    .sql-log-meta {
      display: flex;
      justify-content: space-between;
      font-size: 11px;
      color: var(--text-secondary);
      margin-bottom: 4px;
    }
    .sql-log-query { font-family: ui-monospace, Menlo, monospace; font-size: 11.5px; word-break: break-word; }
    .sql-log-error { color: #f87171; font-size: 11.5px; margin-top: 4px; }

    .loading-box {
      padding: 36px;
      display: flex;
      flex-direction: column;
      align-items: center;
      gap: 10px;
      color: var(--text-secondary);
    }
    .spinner {
      width: 24px;
      height: 24px;
      border: 3px solid var(--border-primary);
      border-top-color: var(--accent);
      border-radius: 50%;
      animation: spin 0.8s linear infinite;
    }
    @keyframes spin { to { transform: rotate(360deg); } }
  </style>
</head>
<body>
  <div id="app"></div>
  <script type="module">
${combinedModuleJs}
  </script>
</body>
</html>
`;

  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, html, 'utf8');
  return outPath;
}

const outFile = buildHtml();
const stats = fs.statSync(outFile);
console.error(`Built ${outFile} (${(stats.size / 1024).toFixed(1)} KiB)`);
