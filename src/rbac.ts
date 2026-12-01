// Controle de acesso baseado em escopos (scopes) e papéis (roles).
// O token de acesso é assinado pelo Authorization Server (HS256) e validado
// a cada requisição, sem consultar a memória do servidor.

import { config } from "./config";
import { verifyToken } from "./cryptoUtils";

export type Claims = {
  iss: string;
  aud: string;
  sub: string;
  role: string;
  scope: string;
  name?: string;
  email?: string;
  iat: number;
  exp: number;
  jti: string;
  [key: string]: unknown;
};

export type Requirement = {
  scope?: string;
  role?: string;
};

export type AccessDecision =
  | { ok: true }
  | { ok: false; status: number; error: string; description: string };

export async function verifyAccessToken(token: string): Promise<Claims | null> {
  const payload = await verifyToken(token);
  if (!payload) return null;
  if (payload.iss !== config.asBase) return null;
  if (payload.aud !== config.clientId) return null;
  if (typeof payload.scope !== "string" || typeof payload.role !== "string") return null;
  return payload as Claims;
}

export function hasScope(claims: Claims, scope: string): boolean {
  return claims.scope.split(/\s+/).filter(Boolean).includes(scope);
}

// Retorna 401 quando o token é inválido, 403 quando é válido mas sem permissão.
export function checkAccess(claims: Claims, requirement: Requirement): AccessDecision {
  if (requirement.role && claims.role !== requirement.role) {
    return {
      ok: false,
      status: 403,
      error: "insufficient_role",
      description: `O papel "${claims.role}" não atende ao requisito "${requirement.role}".`,
    };
  }
  if (requirement.scope && !hasScope(claims, requirement.scope)) {
    return {
      ok: false,
      status: 403,
      error: "insufficient_scope",
      description: `O token não possui o escopo "${requirement.scope}".`,
    };
  }
  return { ok: true };
}
