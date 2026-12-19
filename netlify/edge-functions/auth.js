// Password-protects every path on the site with HTTP Basic auth.
// Set the SITE_PASSWORD environment variable in Netlify (Site configuration > Environment variables).
// Visitors get the browser's login prompt; the username can be anything.

const sha256 = async (text) =>
  new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));

// Compare digests (not the raw strings) in constant time.
const safeEqual = async (a, b) => {
  const [x, y] = await Promise.all([sha256(a), sha256(b)]);
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x[i] ^ y[i];
  return diff === 0;
};

export default async (request, context) => {
  const password = Netlify.env.get("SITE_PASSWORD");
  if (!password) {
    return new Response("Site password is not configured.", { status: 500 });
  }

  const header = request.headers.get("authorization") || "";
  if (header.startsWith("Basic ")) {
    try {
      const decoded = atob(header.slice(6));
      const supplied = decoded.slice(decoded.indexOf(":") + 1);
      if (await safeEqual(supplied, password)) return context.next();
    } catch (_) {
      // fall through to the 401 below
    }
  }

  return new Response("Authentication required.", {
    status: 401,
    headers: {
      "WWW-Authenticate": 'Basic realm="Nrityagram Deck", charset="UTF-8"',
      "Cache-Control": "no-store",
    },
  });
};

export const config = { path: "/*" };
