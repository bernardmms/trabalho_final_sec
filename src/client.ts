// Cliente OAuth2/OIDC (Authorization Code Flow + PKCE).
// Também hospeda a interface HTML, os endpoints protegidos e o /attacker-sink.

import { config, isVuln, scopesFor, users } from "./config";
import {
  buildCookie,
  clearCookie,
  htmlResponse,
  jsonResponse,
  parseCookies,
  queryParams,
  randomToken,
  redirectResponse,
  safeEqual,
  sha256Base64Url,
} from "./cryptoUtils";
import { auditLog, logEvent } from "./idp";
import { checkAccess, verifyAccessToken, type Claims } from "./rbac";
import { renderError, renderHome, renderSink } from "./ui";

type Session = {
  sid: string;
  user: { sub: string; name: string; email: string; role: string };
  tokens: { access_token: string; id_token: string; scope: string };
  createdAt: number;
};

type PendingLogin = {
  verifier: string;
  createdAt: number;
};

const sessions = new Map<string, Session>();
const pending = new Map<string, PendingLogin>();
const sinkCodes: { code: string; time: string; redirectUri: string }[] = [];

function getSession(req: Request): Session | null {
  const sid = parseCookies(req)[config.cookieNames.session];
  if (!sid) return null;
  const session = sessions.get(sid);
  if (!session) return null;
  if (Date.now() - session.createdAt > config.sessionTtlMs) {
    sessions.delete(sid);
    return null;
  }
  return session;
}

async function claimsOf(session: Session): Promise<Claims | null> {
  return verifyAccessToken(session.tokens.access_token);
}

function handleLogin(url: URL): Response {
  const userKey = url.searchParams.get("user") ?? "user";
  const loginHint = users[userKey] ? userKey : "user";

  const verifier = randomToken(32);
  const challenge = sha256Base64Url(verifier);
  const state = randomToken(16);

  const cookies: string[] = [];
  if (!isVuln()) {
    pending.set(state, { verifier, createdAt: Date.now() });
    cookies.push(buildCookie(config.cookieNames.state, state, { maxAge: 300 }));
  } else {
    // No modo vulnerável não há state: o verificador PKCE vai em cookie próprio.
    cookies.push(buildCookie(config.cookieNames.verifier, verifier, { maxAge: 300 }));
  }

  const params = new URLSearchParams({
    response_type: "code",
    client_id: config.clientId,
    redirect_uri: config.redirectUri,
    scope: scopesFor(loginHint),
    code_challenge: challenge,
    code_challenge_method: "S256",
    login_hint: loginHint,
  });
  if (!isVuln()) params.set("state", state);

  logEvent("login_started", `user=${loginHint} vuln=${isVuln()} scope=${scopesFor(loginHint)}`);
  return redirectResponse(`${config.asBase}/authorize?${params.toString()}`, cookies);
}

async function handleCallback(req: Request, url: URL): Promise<Response> {
  const q = queryParams(url);
  const cookies = parseCookies(req);

  if (!q.code) {
    return htmlResponse(renderError("Callback sem código", "A resposta do Authorization Server não trouxe o parâmetro code."), 400);
  }

  let verifier = "";
  if (!isVuln()) {
    const cookieState = cookies[config.cookieNames.state] ?? "";
    if (!q.state || !cookieState || !safeEqual(q.state, cookieState)) {
      logEvent("callback_rejected", "state ausente ou diferente do cookie");
      return htmlResponse(
        renderError(
          "State inválido",
          "A requisição de callback não apresentou o state esperado. O login foi recusado para evitar CSRF.",
          { state_recebido: q.state ?? "(ausente)", state_esperado: cookieState || "(sem cookie)" },
        ),
        400,
      );
    }
    const entry = pending.get(q.state);
    if (!entry) {
      logEvent("callback_rejected", "state desconhecido ou já utilizado");
      return htmlResponse(renderError("State reutilizado", "Este state já foi usado ou expirou. Inicie o login novamente."), 400);
    }
    pending.delete(q.state);
    verifier = entry.verifier;
  } else {
    // FALHA 2: state não é exigido nem validado.
    verifier = cookies[config.cookieNames.verifier] ?? "";
    if (!q.state) logEvent("vuln_no_state", "callback processado sem state");
  }

  const body = new URLSearchParams({
    grant_type: "authorization_code",
    code: q.code,
    redirect_uri: config.redirectUri,
    client_id: config.clientId,
    code_verifier: verifier,
  });

  const tokenRes = await fetch(`${config.asBase}/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: body.toString(),
  });
  const payload = await tokenRes.json().catch(() => ({}));

  if (!tokenRes.ok) {
    logEvent("token_exchange_failed", JSON.stringify(payload));
    return htmlResponse(
      renderError("Falha na troca do código", "O Authorization Server recusou a troca do code por token.", payload as Record<string, string>),
      400,
    );
  }

  const data = payload as { access_token: string; id_token: string; scope: string };
  const claims = await verifyAccessToken(data.access_token);
  if (!claims) {
    return htmlResponse(renderError("Token inválido", "O token emitido não pôde ser validado."), 500);
  }

  const sid = randomToken(24);
  const session: Session = {
    sid,
    user: {
      sub: claims.sub,
      name: (claims.name as string) ?? claims.sub,
      email: (claims.email as string) ?? "",
      role: claims.role,
    },
    tokens: { access_token: data.access_token, id_token: data.id_token, scope: data.scope },
    createdAt: Date.now(),
  };
  sessions.set(sid, session);
  logEvent("login_completed", `user=${claims.sub} role=${claims.role} scope=${data.scope}`);

  return redirectResponse("/?login=ok", [
    buildCookie(config.cookieNames.session, sid, { maxAge: config.sessionTtlMs / 1000 }),
    clearCookie(config.cookieNames.state),
    clearCookie(config.cookieNames.verifier),
  ]);
}

async function handleProfile(req: Request): Promise<Response> {
  const session = getSession(req);
  if (!session) return jsonResponse({ error: "unauthenticated", error_description: "Faça login para acessar este recurso." }, 401);
  const claims = await claimsOf(session);
  if (!claims) return jsonResponse({ error: "invalid_token", error_description: "Token inválido ou expirado." }, 401);

  const decision = checkAccess(claims, { scope: "profile:read" });
  if (!decision.ok) return jsonResponse({ error: decision.error, error_description: decision.description, role: claims.role, scope: claims.scope }, decision.status);

  const userinfo = await fetch(`${config.asBase}/userinfo`, {
    headers: { authorization: `Bearer ${session.tokens.access_token}` },
  }).then((r) => r.json());

  return jsonResponse({
    source: "GET /api/profile",
    required: { scope: "profile:read", role: "user ou admin" },
    token: { sub: claims.sub, role: claims.role, scope: claims.scope },
    userinfo,
  });
}

async function handleAdminAudit(req: Request): Promise<Response> {
  const session = getSession(req);
  if (!session) return jsonResponse({ error: "unauthenticated", error_description: "Faça login para acessar este recurso." }, 401);
  const claims = await claimsOf(session);
  if (!claims) return jsonResponse({ error: "invalid_token", error_description: "Token inválido ou expirado." }, 401);

  const decision = checkAccess(claims, { scope: "admin:audit", role: "admin" });
  if (!decision.ok) {
    logEvent("audit_denied", `sub=${claims.sub} role=${claims.role} scope=${claims.scope} motivo=${decision.error}`);
    return jsonResponse(
      {
        error: decision.error,
        error_description: decision.description,
        required: { scope: "admin:audit", role: "admin" },
        token: { sub: claims.sub, role: claims.role, scope: claims.scope },
      },
      decision.status,
    );
  }

  logEvent("audit_granted", `sub=${claims.sub}`);
  return jsonResponse({
    source: "GET /api/admin/audit",
    required: { scope: "admin:audit", role: "admin" },
    token: { sub: claims.sub, role: claims.role, scope: claims.scope },
    events: auditLog.slice(-25).reverse(),
  });
}

async function handleHome(req: Request, url: URL): Promise<Response> {
  const session = getSession(req);
  const message = url.searchParams.get("login") === "ok" ? "Login concluído com sucesso." : undefined;
  const error = url.searchParams.get("error") ?? undefined;
  const render = (claims: Record<string, unknown> | null) =>
    htmlResponse(
      renderHome({
        session: session
          ? { user: session.user, tokens: { access_token: session.tokens.access_token, id_token: session.tokens.id_token, scope: session.tokens.scope }, createdAt: session.createdAt }
          : null,
        claims,
        sinkCodes,
        message,
        error,
      }),
    );

  if (!session) return render(null);
  const claims = await claimsOf(session);
  return render(claims as unknown as Record<string, unknown> | null);
}

function handleAttackerSink(url: URL): Response {
  const code = url.searchParams.get("code") ?? "";
  if (code) {
    sinkCodes.push({ code, time: new Date().toLocaleString("pt-BR"), redirectUri: `${url.origin}/attacker-sink` });
    logEvent("attacker_sink_captured", code);
    console.log(`[SINK] código capturado: ${code}`);
  }
  return htmlResponse(renderSink(sinkCodes));
}

export function createClient(): { fetch: (req: Request) => Promise<Response> } {
  return {
    fetch: async (req: Request): Promise<Response> => {
      const url = new URL(req.url);
      const path = url.pathname;

      if (req.method === "GET" && path === "/") return handleHome(req, url);
      if (req.method === "GET" && path === "/login") return handleLogin(url);
      if (req.method === "GET" && path === "/callback") return handleCallback(req, url);
      if (req.method === "GET" && path === "/logout") {
        const sid = parseCookies(req)[config.cookieNames.session];
        if (sid) sessions.delete(sid);
        return redirectResponse("/", [clearCookie(config.cookieNames.session)]);
      }
      if (req.method === "GET" && path === "/api/profile") return handleProfile(req);
      if (req.method === "GET" && path === "/api/admin/audit") return handleAdminAudit(req);
      if (req.method === "GET" && path === "/attacker-sink") return handleAttackerSink(url);
      if (req.method === "GET" && path === "/attacker-codes") {
        return jsonResponse({ captured: sinkCodes.length, codes: sinkCodes });
      }
      if (req.method === "GET" && path === "/api/whoami") {
        const session = getSession(req);
        if (!session) return jsonResponse({ authenticated: false }, 200);
        const claims = await claimsOf(session);
        return jsonResponse({
          authenticated: true,
          sub: session.user.sub,
          name: session.user.name,
          role: session.user.role,
          scope: session.tokens.scope,
          exp: claims?.exp,
        });
      }
      return htmlResponse(renderError("404", `Rota não encontrada: ${path}`), 404);
    },
  };
}
