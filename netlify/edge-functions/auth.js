// Password-protects every path on the site with a custom password page.
// Set the SITE_PASSWORD environment variable in Netlify (Site configuration > Environment variables).
//
// Flow: no valid cookie -> password page. Correct password -> signed cookie (7 days) -> redirect.
// The cookie is an HMAC keyed with the password, so changing SITE_PASSWORD logs everyone out.

const COOKIE = "ng_auth";
const MAX_AGE = 60 * 60 * 24 * 7;
const enc = new TextEncoder();

const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");

const sha256 = async (text) => new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(text)));

// Compare SHA-256 digests (not the raw strings) in constant time.
const safeEqual = async (a, b) => {
  const [x, y] = await Promise.all([sha256(a), sha256(b)]);
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x[i] ^ y[i];
  return diff === 0;
};

const sessionToken = async (password) => {
  const key = await crypto.subtle.importKey("raw", enc.encode(password), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return hex(await crypto.subtle.sign("HMAC", key, enc.encode("ngdeck-session-v1")));
};

const getCookie = (request, name) => {
  const match = (request.headers.get("cookie") || "").split(/;\s*/).find((c) => c.startsWith(name + "="));
  return match ? match.slice(name.length + 1) : "";
};

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

// Only allow redirects to paths on this site.
const safeNext = (value) => (typeof value === "string" && value.startsWith("/") && !value.startsWith("//") && !value.startsWith("/\\") ? value : "/");

const loginPage = (next, error) => `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta name="robots" content="noindex">
<title>Nrityagram Deck</title>
<link href="https://fonts.googleapis.com/css2?family=Cormorant+Garamond:ital,wght@0,400;1,400&family=Playfair+Display:wght@400&display=swap" rel="stylesheet">
<style>
  * { box-sizing: border-box; }
  html, body { margin: 0; height: 100%; background: #070707; color: #F6EEDC; }
  body { display: flex; align-items: center; justify-content: center; font-family: 'Cormorant Garamond', Georgia, serif; }
  main { width: min(420px, 88vw); text-align: center; }
  h1 { font-family: 'Playfair Display', Georgia, serif; font-weight: 400; font-size: 34px; margin: 0 0 8px; }
  p.sub { margin: 0 0 36px; font-style: italic; font-size: 20px; letter-spacing: .08em; opacity: .75; }
  input { width: 100%; height: 48px; padding: 0 16px; border-radius: 6px; border: 1px solid #3a3a3a; background: #141414; color: #F6EEDC; font-size: 18px; text-align: center; letter-spacing: .1em; outline: none; }
  input:focus { border-color: #F6EEDC; }
  button { width: 100%; height: 48px; margin-top: 14px; border: 0; border-radius: 6px; background: #F6EEDC; color: #070707; font-family: inherit; font-size: 17px; letter-spacing: .3em; text-transform: uppercase; cursor: pointer; }
  button:hover { background: #fff; }
  .err { margin: 0 0 14px; color: #e58a8a; font-size: 18px; }
</style>
</head>
<body>
<main>
  <h1>Nrityagram Deck</h1>
  <p class="sub">Enter the password to continue</p>
  ${error ? '<p class="err">That password is not correct.</p>' : ""}
  <form method="POST" action="/__login">
    <input type="hidden" name="next" value="${esc(next)}">
    <input type="password" name="password" placeholder="Password" autocomplete="current-password" autofocus required>
    <button type="submit">Enter</button>
  </form>
</main>
</body>
</html>`;

const htmlResponse = (body, status) =>
  new Response(body, { status, headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", "X-Robots-Tag": "noindex" } });

export default async (request, context) => {
  const password = Netlify.env.get("SITE_PASSWORD");
  if (!password) {
    return new Response("Site password is not configured.", { status: 500, headers: { "Cache-Control": "no-store" } });
  }

  const url = new URL(request.url);
  const token = await sessionToken(password);

  // Login form submission.
  if (request.method === "POST" && url.pathname === "/__login") {
    let supplied = "";
    let next = "/";
    try {
      const form = await request.formData();
      supplied = String(form.get("password") || "");
      next = safeNext(String(form.get("next") || "/"));
    } catch (_) {
      // treat as a failed attempt
    }
    if (supplied && (await safeEqual(supplied, password))) {
      return new Response(null, {
        status: 303,
        headers: {
          Location: next,
          "Set-Cookie": `${COOKIE}=${token}; Max-Age=${MAX_AGE}; Path=/; HttpOnly; Secure; SameSite=Lax`,
          "Cache-Control": "no-store",
        },
      });
    }
    return htmlResponse(loginPage(next, true), 401);
  }

  // Already signed in.
  const cookie = getCookie(request, COOKIE);
  if (cookie && (await safeEqual(cookie, token))) return context.next();

  // Not signed in: page navigations get the password page, everything else a plain 401.
  const wantsHtml = request.method === "GET" && (request.headers.get("accept") || "").includes("text/html");
  if (wantsHtml) return htmlResponse(loginPage(safeNext(url.pathname + url.search), false), 401);
  return new Response("Authentication required.", { status: 401, headers: { "Cache-Control": "no-store" } });
};

export const config = { path: "/*" };
