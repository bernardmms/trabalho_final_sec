// Utilidades de criptografia, cookies e HTTP.
// Usa apenas APIs nativas: Bun.CryptoHasher, Web Crypto e Buffer.

import { CryptoHasher } from "bun";
import { config } from "./config";

const encoder = new TextEncoder();

export function toBase64Url(input: Uint8Array | string): string {
  const bytes = typeof input === "string" ? encoder.encode(input) : input;
  return Buffer.from(bytes).toString("base64url");
}

export function fromBase64Url(value: string): Uint8Array {
  return new Uint8Array(Buffer.from(value, "base64url"));
}

export function randomToken(bytes = 32): string {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  return toBase64Url(buf);
}

// SHA-256 do verificador PKCE, calculado com Bun.CryptoHasher.
export function sha256Base64Url(value: string): string {
  const hasher = new CryptoHasher("sha256");
  hasher.update(value);
  return toBase64Url(hasher.digest());
}

async function hmacKey(): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "raw",
    encoder.encode(config.signingSecret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"],
  );
}

export async function hmacSign(data: string): Promise<Uint8Array> {
  const key = await hmacKey();
  const sig = await crypto.subtle.sign("HMAC", key, encoder.encode(data));
  return new Uint8Array(sig);
}

export async function hmacVerify(data: string, signature: Uint8Array): Promise<boolean> {
  const key = await hmacKey();
  return crypto.subtle.verify("HMAC", key, signature, encoder.encode(data));
}

// Token assinado (HS256) no formato compacto: header.payload.signature
export async function signToken(payload: Record<string, unknown>): Promise<string> {
  const header = toBase64Url(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const body = toBase64Url(JSON.stringify(payload));
  const signature = toBase64Url(await hmacSign(`${header}.${body}`));
  return `${header}.${body}.${signature}`;
}

export async function verifyToken(token: string): Promise<Record<string, any> | null> {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const ok = await hmacVerify(`${parts[0]}.${parts[1]}`, fromBase64Url(parts[2]));
  if (!ok) return null;
  try {
    const payload = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
    if (typeof payload.exp === "number" && payload.exp * 1000 < Date.now()) return null;
    return payload;
  } catch {
    return null;
  }
}

export function decodeToken(token: string): Record<string, any> | null {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  try {
    return JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
  } catch {
    return null;
  }
}

// Comparação de strings em tempo constante, para não vazar o state por tempo.
export function safeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

export function parseCookies(req: Request): Record<string, string> {
  const header = req.headers.get("cookie") ?? "";
  const out: Record<string, string> = {};
  for (const part of header.split(";")) {
    const [rawName, ...rest] = part.trim().split("=");
    if (!rawName || rest.length === 0) continue;
    out[rawName] = decodeURIComponent(rest.join("="));
  }
  return out;
}

type CookieOptions = {
  maxAge?: number;
  httpOnly?: boolean;
  sameSite?: "Lax" | "Strict" | "None";
  path?: string;
};

export function buildCookie(name: string, value: string, opts: CookieOptions = {}): string {
  const parts = [`${name}=${encodeURIComponent(value)}`];
  parts.push(`Path=${opts.path ?? "/"}`);
  if (opts.maxAge !== undefined) parts.push(`Max-Age=${opts.maxAge}`);
  if (opts.httpOnly !== false) parts.push("HttpOnly");
  parts.push(`SameSite=${opts.sameSite ?? "Lax"}`);
  return parts.join("; ");
}

export function clearCookie(name: string): string {
  return buildCookie(name, "", { maxAge: 0 });
}

export function jsonResponse(data: unknown, status = 200, extraHeaders: Record<string, string | string[]> = {}): Response {
  const headers = new Headers({ "Content-Type": "application/json; charset=utf-8" });
  for (const [k, v] of Object.entries(extraHeaders)) {
    const values = Array.isArray(v) ? v : [v];
    for (const item of values) headers.append(k, item);
  }
  return new Response(JSON.stringify(data, null, 2), { status, headers });
}

export function htmlResponse(body: string, status = 200, extraHeaders: Record<string, string | string[]> = {}): Response {
  const headers = new Headers({ "Content-Type": "text/html; charset=utf-8" });
  for (const [k, v] of Object.entries(extraHeaders)) {
    const values = Array.isArray(v) ? v : [v];
    for (const item of values) headers.append(k, item);
  }
  return new Response(body, { status, headers });
}

export function redirectResponse(location: string, cookies: string[] = []): Response {
  const headers = new Headers({ Location: location });
  for (const cookie of cookies) headers.append("Set-Cookie", cookie);
  return new Response(null, { status: 302, headers });
}

export async function parseForm(req: Request): Promise<Record<string, string>> {
  const type = req.headers.get("content-type") ?? "";
  if (!type.includes("application/x-www-form-urlencoded")) return {};
  const text = await req.text();
  const out: Record<string, string> = {};
  for (const [k, v] of new URLSearchParams(text)) out[k] = v;
  return out;
}

export function queryParams(url: URL): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of url.searchParams) out[k] = v;
  return out;
}
