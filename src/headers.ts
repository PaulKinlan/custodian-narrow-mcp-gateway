export const PAGE_CSP_HEADER = [
  "default-src 'self'",
  "script-src 'self'",
  "worker-src 'self'",
  "style-src 'self' https://fonts.googleapis.com",
  "font-src 'self' https://fonts.gstatic.com",
  "img-src 'self' data:",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "frame-ancestors 'self' https://aifoc.us https://*.aifoc.us http://localhost:* http://127.0.0.1:*",
].join("; ");

export const LOCKED_WORKER_CSP =
  "default-src 'none'; script-src 'self'; connect-src 'self'";

export const PERMISSIVE_WORKER_CSP =
  "default-src 'self'; script-src 'self'; connect-src *";

export function applySecurityHeaders(
  headers: Headers,
  options: { isHtml?: boolean; workerCsp?: string } = {}
): void {
  headers.delete("X-Frame-Options");
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "no-referrer");
  headers.set("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  if (options.isHtml) {
    headers.set("Content-Security-Policy", PAGE_CSP_HEADER);
  } else if (options.workerCsp) {
    headers.set("Content-Security-Policy", options.workerCsp);
  }
}

export function jsonResponse(
  body: unknown,
  status: number,
  extraHeaders: Record<string, string> = {},
  method = "GET"
): Response {
  const headers = new Headers({
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    ...extraHeaders,
  });
  applySecurityHeaders(headers);
  const serialized = method === "HEAD" ? null : JSON.stringify(body, null, 2);
  return new Response(serialized, { status, headers });
}
