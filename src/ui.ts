// HTML do laboratório. Sem framework: só strings e CSS inline.

import { config, modeLabel, users } from "./config";

const style = `
  :root { color-scheme: light; }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
         background: #f4f6f8; color: #1f2933; }
  header { background: #1f2933; color: #fff; padding: 14px 22px; display: flex;
           align-items: center; justify-content: space-between; }
  header h1 { font-size: 18px; margin: 0; font-weight: 600; }
  .badge { padding: 4px 10px; border-radius: 999px; font-size: 12px; font-weight: 700;
           letter-spacing: .04em; }
  .badge.vuln { background: #b42318; }
  .badge.safe { background: #067647; }
  main { max-width: 980px; margin: 24px auto 60px; padding: 0 18px; }
  .card { background: #fff; border: 1px solid #d9e2ec; border-radius: 10px;
          padding: 18px 20px; margin-bottom: 18px; }
  .card h2 { font-size: 15px; margin: 0 0 12px; text-transform: uppercase;
             letter-spacing: .05em; color: #52606d; }
  .row { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; }
  a.button, button { display: inline-block; background: #1f2933; color: #fff;
          border: 0; border-radius: 8px; padding: 9px 14px; font-size: 14px;
          text-decoration: none; cursor: pointer; }
  a.button.secondary, button.secondary { background: #e4e7eb; color: #1f2933; }
  a.button.danger { background: #b42318; }
  a.button.safe { background: #067647; }
  code, pre { font-family: "SFMono-Regular", ui-monospace, Menlo, Consolas, monospace; }
  pre { background: #0f172a; color: #cbd5e1; padding: 14px; border-radius: 8px;
        overflow: auto; font-size: 12.5px; line-height: 1.45; white-space: pre-wrap;
        word-break: break-word; }
  table { width: 100%; border-collapse: collapse; font-size: 14px; }
  th, td { text-align: left; padding: 7px 8px; border-bottom: 1px solid #eef2f6; }
  th { color: #52606d; font-size: 12px; text-transform: uppercase; letter-spacing: .04em; }
  .muted { color: #7b8794; font-size: 13px; }
  .ok { color: #067647; font-weight: 600; }
  .bad { color: #b42318; font-weight: 600; }
  .kv { display: grid; grid-template-columns: 150px 1fr; gap: 6px 12px; font-size: 14px; }
  .kv span:first-child { color: #7b8794; }
  footer { text-align: center; color: #9aa5b1; font-size: 12px; margin: 30px 0; }
`;

function page(title: string, body: string): string {
  const label = modeLabel();
  const cls = config.vuln ? "vuln" : "safe";
  return `<!doctype html>
<html lang="pt-BR">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title}</title><style>${style}</style></head>
<body>
<header>
  <h1>DCC075 · Laboratório OAuth2 / OIDC</h1>
  <span class="badge ${cls}">MODO ${label}</span>
</header>
<main>${body}</main>
<footer>Uso exclusivamente didático, em ambiente local. ${config.vuln ? "VULN_MODE=true" : "VULN_MODE=false"}</footer>
</body></html>`;
}

export type HomeState = {
  session: {
    user: { sub: string; name: string; email: string; role: string };
    tokens: { access_token: string; id_token: string; scope: string };
    createdAt: number;
  } | null;
  claims: Record<string, unknown> | null;
  sinkCodes: { code: string; time: string; redirectUri: string }[];
  message?: string;
  error?: string;
};

function scopeList(): string {
  return config.vuln ? config.scopesVuln : `${config.scopesSafeUser} (login de user) / ${config.scopesSafeAdmin} (login de admin)`;
}

export function renderHome(state: HomeState): string {
  const session = state.session;
  const claims = state.claims;
  const mode = config.vuln
    ? `<p class="bad">Falhas ativas: redirect_uri permissivo, state não validado e escopos excessivos.</p>`
    : `<p class="ok">Proteções ativas: redirect_uri exato, state de uso único e escopo mínimo.</p>`;

  const status = session
    ? `<div class="kv">
         <span>Usuário</span><span>${session.user.name} (${session.user.email})</span>
         <span>sub</span><span><code>${session.user.sub}</code></span>
         <span>Papel</span><span><code>${session.user.role}</code></span>
         <span>Escopos</span><span><code>${session.tokens.scope}</code></span>
         <span>Início</span><span>${new Date(session.createdAt).toLocaleString("pt-BR")}</span>
       </div>`
    : `<p class="muted">Nenhuma sessão ativa. Use um dos botões de login.</p>`;

  const tokenCard = claims
    ? `<div class="card"><h2>Token de acesso (claims)</h2>
       <pre>${JSON.stringify(claims, null, 2).replace(/</g, "&lt;")}</pre></div>`
    : "";

  const sink = state.sinkCodes.length
    ? `<table><thead><tr><th>#</th><th>Código</th><th>redirect_uri</th><th>Hora</th></tr></thead><tbody>
       ${state.sinkCodes
         .map(
           (c, i) =>
             `<tr><td>${i + 1}</td><td><code>${c.code}</code></td><td><code>${c.redirectUri}</code></td><td>${c.time}</td></tr>`,
         )
         .join("")}
       </tbody></table>`
    : `<p class="muted">Nenhum código capturado ainda. O endpoint <code>/attacker-sink</code> registra aqui o que receber.</p>`;

  const message = state.message ? `<p class="ok">${state.message}</p>` : "";
  const error = state.error ? `<p class="bad">${state.error}</p>` : "";

  return page(
    "Laboratório OAuth2/OIDC",
    `${message}${error}
     <div class="card">
       <h2>Estado do laboratório</h2>
       ${mode}
       <div class="kv">
         <span>Cliente (client_id)</span><span><code>${config.clientId}</code></span>
         <span>redirect_uri registrada</span><span><code>${config.redirectUri}</code></span>
         <span>Escopos solicitados</span><span><code>${scopeList()}</code></span>
       </div>
       <div class="row" style="margin-top:14px">
         <a class="button safe" href="/login?user=user">Entrar como user</a>
         <a class="button danger" href="/login?user=admin">Entrar como admin</a>
         ${session ? `<a class="button secondary" href="/logout">Sair</a>` : ""}
       </div>
     </div>

     <div class="card">
       <h2>Sessão do cliente</h2>
       ${status}
       <div class="row" style="margin-top:14px">
         <a class="button secondary" href="/api/profile">GET /api/profile</a>
         <a class="button secondary" href="/api/admin/audit">GET /api/admin/audit</a>
       </div>
     </div>

     ${tokenCard}

     <div class="card">
       <h2>Códigos capturados em /attacker-sink</h2>
       ${sink}
     </div>`,
  );
}

// Página do Authorization Server quando não há login_hint.
export function renderLoginPicker(params: string): string {
  const buttons = Object.entries(users)
    .map(
      ([key, u]) =>
        `<a class="button ${u.role === "admin" ? "danger" : "safe"}" href="/authorize?${params}&login_hint=${key}">Entrar como ${u.name} (${u.role})</a>`,
    )
    .join(" ");
  return page(
    "Autorização",
    `<div class="card"><h2>Authorization Server simulado</h2>
     <p>Escolha com qual usuário de teste autenticar. A autenticação é simulada para o laboratório.</p>
     <div class="row">${buttons}</div></div>`,
  );
}

export function renderError(title: string, message: string, detail?: Record<string, string>): string {
  const rows = detail
    ? `<pre>${JSON.stringify(detail, null, 2).replace(/</g, "&lt;")}</pre>`
    : "";
  return page(
    title,
    `<div class="card"><h2>${title}</h2><p class="bad">${message}</p>${rows}
     <p><a class="button secondary" href="/">Voltar para o início</a></p></div>`,
  );
}

export function renderSink(codes: { code: string; time: string; redirectUri: string }[]): string {
  const last = codes[codes.length - 1];
  return page(
    "/attacker-sink",
    `<div class="card"><h2>Endpoint do atacante</h2>
     <p>Este endpoint simula um servidor controlado por um atacante. Ele registra o authorization code
     recebido, mas nunca deveria recebê-lo.</p>
     ${last ? `<p class="bad">Código capturado: <code>${last.code}</code></p>` : `<p class="muted">Nenhum código recebido.</p>`}
     <p class="muted">Total capturado: ${codes.length}</p>
     <p><a class="button secondary" href="/">Voltar para o início</a></p></div>`,
  );
}
