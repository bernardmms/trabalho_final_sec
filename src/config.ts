// Configuração central do laboratório.
// Tudo vem de variáveis de ambiente (Bun.env), sem dependências externas.
// A flag VULN_MODE liga e desliga as três falhas didáticas.

const vuln = (Bun.env.VULN_MODE ?? "false").toLowerCase() === "true";

const clientPort = Number(Bun.env.CLIENT_PORT ?? 3000);
const asPort = Number(Bun.env.AS_PORT ?? 3002);

export const config = {
  vuln,
  clientPort,
  asPort,
  clientBase: Bun.env.CLIENT_BASE ?? `http://localhost:${clientPort}`,
  asBase: Bun.env.AS_BASE ?? `http://localhost:${asPort}`,
  clientId: "lab-client",
  redirectUri: Bun.env.REDIRECT_URI ?? `http://localhost:${clientPort}/callback`,
  signingSecret: Bun.env.SIGNING_SECRET ?? `lab-${crypto.randomUUID()}`,
  codeTtlMs: 60_000,
  tokenTtlSec: Number(Bun.env.TOKEN_TTL ?? 900),
  sessionTtlMs: 60 * 60 * 1000,
  // Escopos mínimos: no modo seguro o usuário comum pede só profile:read.
  // O fluxo administrativo pede admin:audit porque é o único que usa esse escopo.
  scopesSafeUser: "openid profile:read",
  scopesSafeAdmin: "openid profile:read admin:audit",
  // No modo vulnerável todo login pede os escopos amplos, inclusive o do usuário comum.
  scopesVuln: "openid profile:read admin:audit",
  allowedScopes: new Set(["openid", "profile:read", "admin:audit"]),
  cookieNames: {
    session: "lab_session",
    state: "lab_state",
    verifier: "lab_verifier",
  },
};

// Usuários de teste do Authorization Server simulado.
// A autenticação é simulada: o login_hint escolhe o usuário.
export const users: Record<string, { sub: string; name: string; email: string; role: string }> = {
  user: { sub: "u-1001", name: "Ana Usuária", email: "ana@lab.local", role: "user" },
  admin: { sub: "u-2001", name: "Bruno Admin", email: "bruno@lab.local", role: "admin" },
};

export function scopesFor(userKey: string): string {
  if (vuln) return config.scopesVuln;
  return userKey === "admin" ? config.scopesSafeAdmin : config.scopesSafeUser;
}

export function isVuln(): boolean {
  return config.vuln;
}

export function modeLabel(): string {
  return config.vuln ? "VULNERÁVEL" : "SEGURO";
}
