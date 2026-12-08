// Security headers sent with every response. One place, used by server.mjs.

// The web app must never talk to the network: connect-src 'none' blocks
// fetch/XHR/WebSocket/beacons, form-action 'none' blocks form posts.
// Scripts and styles only from this site; no inline code, no eval, and
// Trusted Types make DOM-injection bugs fail closed.
const csp = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self'",
  "font-src 'self'",
  "connect-src 'none'",
  "manifest-src 'self'",
  "worker-src 'none'",
  "object-src 'none'",
  "frame-src 'none'",
  "frame-ancestors 'none'",
  "form-action 'none'",
  "base-uri 'none'",
  "require-trusted-types-for 'script'",
  "trusted-types 'none'",
];

export function securityHeaders({ production }) {
  const headers = {
    "Content-Security-Policy": (production ? [...csp, "upgrade-insecure-requests"] : csp).join("; "),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Embedder-Policy": "require-corp",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy":
      "accelerometer=(), autoplay=(), camera=(), display-capture=(), geolocation=(), gyroscope=(), hid=(), " +
      "magnetometer=(), microphone=(), midi=(), payment=(), publickey-credentials-create=(), " +
      "publickey-credentials-get=(), serial=(), usb=(), xr-spatial-tracking=()",
    // Files aren't fingerprinted, so browsers always revalidate (cheap, via
    // ETag): security fixes reach visitors on their next load.
    "Cache-Control": "no-cache",
  };
  if (production) headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains";
  return headers;
}
