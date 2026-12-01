// Authorization Server simulado (OAuth2 + OpenID Connect).
// Endpoints: GET /authorize, POST /token, GET /userinfo.
// O "login" é simulado: o parâmetro login_hint escolhe um dos dois usuários de teste.

import { config, isVuln, users } from "./config";
import {
  htmlResponse,
  jsonResponse,
  parseForm,
  queryParams,
  randomToken,
  redirectResponse,
  sha256Base64Url,
  signToken,
  verifyToken,
} from "./cryptoUtils";
import { renderError, renderLoginPicker } from "./ui";

type CodeRecord = {
  code: string;
  clientId: string;
  redirectUri: string;
  userKey: string;
  scope: string;
  challenge: string;
  method: string;
  createdAt: number;
  used: boolean;
};

const codes = new Map<string, CodeRecord>();

// Pequena trilha de auditoria em memória, usada pelo endpoint /api/admin/audit.
export const auditLog: { time: string; event: string; detail: string }[] = [];

export function logEvent(event: string, detail: string): void {
  const entry = { time: new Date().toISOString(), event, detail };
  auditLog.push(entry);
  if (auditLog.length > 200) auditLog.shift();
  console.log(`[AS] ${entry.time} ${event} ${detail}`);
}

function badRequest(title: string, description: string, detail?: Record<string, string>): Response {
  logEvent("authorize_error", `${title}: ${description}`);
  return htmlResponse(renderError(title, description, detail), 400);
}

function appendParams(base: string, params: Record<string, string>): string {
  const url = new URL(base);
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== "") url.searchParams.set(k, v);
  }
  return url.toString();
}

async function handleAuthorize(url: URL): Promise<Response> {
  const q = queryParams(url);
  const mode = isVuln() ? "vuln" : "safe";
  logEvent("authorize", `mode=${mode} client_id=${q.client_id ?? "-"} redirect_uri=${q.redirect_uri ?? "-"} scope=${q.scope ?? "-"} state=${q.state ?? "-"}`);

  if (q.client_id !== config.clientId) {
    return badRequest("client_id inválido", "O client_id informado não está registrado neste Authorization Server.", { client_id: q.client_id ?? "(ausente)" });
  }
  if (q.response_type !== "code") {
    return badRequest("response_type inválido", "Este servidor só suporta o Authorization Code Flow (response_type=code).", { response_type: q.response_type ?? "(ausente)" });
  }
  if (!q.redirect_uri) {
    return badRequest("redirect_uri ausente", "O parâmetro redirect_uri é obrigatório.", {});
  }

  // FALHA 1 / CORREÇÃO 1: validação do redirect_uri.
  if (!isVuln()) {
    if (q.redirect_uri !== config.redirectUri) {
      return badRequest(
        "redirect_uri não registrada",
        "No modo seguro o redirect_uri precisa ser exatamente igual ao valor registrado para o cliente.",
        { recebido: q.redirect_uri, esperado: config.redirectUri },
      );
    }
  } else {
    logEvent("vuln_redirect_uri", `redirect_uri aceita sem validação: ${q.redirect_uri}`);
  }

  // PKCE é obrigatório nos dois modos (a falha 2 é sobre o state, não sobre PKCE).
  if (!q.code_challenge || q.code_challenge_method !== "S256") {
    return badRequest("PKCE obrigatório", "Envie code_challenge com code_challenge_method=S256.", {
      code_challenge: q.code_challenge ?? "(ausente)",
      code_challenge_method: q.code_challenge_method ?? "(ausente)",
    });
  }

  // FALHA 2 / CORREÇÃO 2: exigência do state no lado do servidor.
  if (!isVuln() && !q.state) {
    return badRequest("state ausente", "No modo seguro o Authorization Server exige o parâmetro state.", {});
  }

  const scopes = (q.scope ?? "openid").split(/\s+/).filter(Boolean);
  for (const scope of scopes) {
    if (!config.allowedScopes.has(scope)) {
      return badRequest("escopo desconhecido", `O escopo "${scope}" não é suportado por este servidor.`, { scope: q.scope ?? "" });
    }
  }

  const userKey = q.login_hint && users[q.login_hint] ? q.login_hint : "";
  if (!userKey) {
    const params = url.searchParams.toString();
    return htmlResponse(renderLoginPicker(params), 200);
  }

  const code = randomToken(24);
  codes.set(code, {
    code,
    clientId: q.client_id,
    redirectUri: q.redirect_uri,
    userKey,
    scope: scopes.join(" "),
    challenge: q.code_challenge,
    method: q.code_challenge_method,
    createdAt: Date.now(),
    used: false,
  });
  logEvent("code_issued", `user=${userKey} code=${code.slice(0, 8)}… redirect_uri=${q.redirect_uri}`);

  const target = appendParams(q.redirect_uri, { code, state: q.state ?? "" });
  return redirectResponse(target);
}

async function handleToken(req: Request): Promise<Response> {
  const form = await parseForm(req);
  logEvent("token_request", `code=${(form.code ?? "").slice(0, 8)}… redirect_uri=${form.redirect_uri ?? "-"}`);

  if (form.grant_type !== "authorization_code") {
    return jsonResponse({ error: "unsupported_grant_type", error_description: "Use grant_type=authorization_code." }, 400);
  }
  const record = codes.get(form.code ?? "");
  if (!record) {
    return jsonResponse({ error: "invalid_grant", error_description: "Código de autorização desconhecido." }, 400);
  }
  if (record.used) {
    return jsonResponse({ error: "invalid_grant", error_description: "Código já utilizado (uso único)." }, 400);
  }
  if (Date.now() - record.createdAt > config.codeTtlMs) {
    return jsonResponse({ error: "invalid_grant", error_description: "Código expirado." }, 400);
  }
  if (form.client_id !== record.clientId) {
    return jsonResponse({ error: "invalid_grant", error_description: "client_id não corresponde ao código." }, 400);
  }
  if (form.redirect_uri !== record.redirectUri) {
    return jsonResponse({ error: "invalid_grant", error_description: "redirect_uri diferente da usada em /authorize." }, 400);
  }
  if (!form.code_verifier) {
    return jsonResponse({ error: "invalid_grant", error_description: "code_verifier ausente." }, 400);
  }
  const expected = sha256Base64Url(form.code_verifier);
  if (expected !== record.challenge) {
    return jsonResponse({ error: "invalid_grant", error_description: "code_verifier não confere com o code_challenge." }, 400);
  }

  record.used = true;
  const user = users[record.userKey];
  const now = Math.floor(Date.now() / 1000);
  const base = {
    iss: config.asBase,
    sub: user.sub,
    aud: config.clientId,
    role: user.role,
    scope: record.scope,
    name: user.name,
    email: user.email,
    iat: now,
    exp: now + config.tokenTtlSec,
    jti: randomToken(12),
  };

  const accessToken = await signToken(base);
  const idToken = await signToken({
    iss: config.asBase,
    sub: user.sub,
    aud: config.clientId,
    name: user.name,
    email: user.email,
    role: user.role,
    iat: now,
    exp: now + config.tokenTtlSec,
    auth_time: now,
  });

  logEvent("token_issued", `user=${record.userKey} scope=${record.scope} role=${user.role}`);

  return jsonResponse({
    access_token: accessToken,
    id_token: idToken,
    token_type: "Bearer",
    expires_in: config.tokenTtlSec,
    scope: record.scope,
  });
}

async function handleUserInfo(req: Request): Promise<Response> {
  const header = req.headers.get("authorization") ?? "";
  const token = header.toLowerCase().startsWith("bearer ") ? header.slice(7).trim() : "";
  if (!token) {
    return jsonResponse({ error: "invalid_token", error_description: "Envie o header Authorization: Bearer <token>." }, 401, { "WWW-Authenticate": "Bearer" });
  }
  const payload = await verifyToken(token);
  if (!payload || payload.iss !== config.asBase) {
    return jsonResponse({ error: "invalid_token", error_description: "Token inválido ou expirado." }, 401, { "WWW-Authenticate": 'Bearer error="invalid_token"' });
  }
  logEvent("userinfo", `sub=${payload.sub}`);
  return jsonResponse({
    sub: payload.sub,
    name: payload.name,
    email: payload.email,
    role: payload.role,
    scope: payload.scope,
  });
}

export function createIdp(): { fetch: (req: Request) => Promise<Response> } {
  return {
    fetch: async (req: Request): Promise<Response> => {
      const url = new URL(req.url);
      const path = url.pathname;

      if (req.method === "GET" && path === "/authorize") return handleAuthorize(url);
      if (req.method === "POST" && path === "/token") return handleToken(req);
      if (req.method === "GET" && path === "/userinfo") return handleUserInfo(req);

      if (path === "/" || path === "/health") {
        return jsonResponse({
          service: "authorization-server",
          mode: isVuln() ? "vulnerable" : "safe",
          endpoints: ["/authorize", "/token", "/userinfo"],
          client_id: config.clientId,
          redirect_uri: config.redirectUri,
          scopes_safe_user: config.scopesSafeUser,
          scopes_safe_admin: config.scopesSafeAdmin,
          scopes_vuln: config.scopesVuln,
        });
      }
      return jsonResponse({ error: "not_found" }, 404);
    },
  };
}
