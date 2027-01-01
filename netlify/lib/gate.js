// Shared logic for the password-protected sections.
// The password lives in the SECTION_PASSWORD environment variable. Never put it
// in this repository.

const COOKIE = 'ccs_section_access'
const SESSION_SECONDS = 7 * 24 * 60 * 60

// Pages on this site that need the password.
const PAGES = {
  '/first-steps': 'First Steps',
  '/establish-an-entity': 'Establish an Entity',
  '/bizcall-phone-setup': 'Business Phone Line',
}

// Partner links that need the password. Pages link to /go/<name>, so the real
// address is only revealed once the visitor has unlocked it.
const LINKS = {
  '/go/operational': ['Operational (Privacy)', 'https://www.anytimemailbox.com/?_ef_transaction_id=87a8a737baee492b96703aa9aba73b1e&affkeyef=2100'],
  '/go/mailing-address': ['Business Mailing Address', 'https://alliancevirtualoffices.sjv.io/9Lzrg4'],
  '/go/credit-monitoring': ['Business Credit Monitoring', 'https://member.myscoreiq.com/business-credit-max.aspx?offercode=432132P3'],
  '/go/ecredible': ['Ecredible', 'https://business.ecredable.com/build-credit-with-everyday-payments-business?cr=11969&bid=ac1dfed6'],
  '/go/growegy': ['Growegy', 'https://growegy.com/small-business/net30-application/ref/peakimpactmanagementllc/'],
  '/go/coast-to-coast': ['Coast To Coast', 'https://www.coasttocoastofficesupply.com/register?track=COS-P6VWA'],
  '/go/bluevine': ['Bluevine', 'https://www.bluevine.com/'],
  '/go/billcutterz': ['BillCutterz', 'https://billcutterz.com/for-business.html?p=GLOBALCONSUMERNETWORKINGINC'],
  '/go/fair-figure': ['Fair Figure', 'https://fairfigure.com/?fpr=michelle52'],
}

// Reduce the different spellings of a URL (case, encoding, index.html, extra
// slashes) to one form, so none of them slips past the password check.
export function normalizePath(pathname) {
  let path = pathname
  try {
    path = decodeURIComponent(pathname)
  } catch {
    // Malformed encoding: match on the raw path.
  }
  path = path.toLowerCase().replace(/[\\/]+/g, '/')
  path = path.replace(/\/index(\.html?)?\/?$/, '/').replace(/\.html?$/, '')
  return path.length > 1 ? path.replace(/\/$/, '') : path
}

export function findSection(pathname) {
  const path = normalizePath(pathname)
  if (Object.hasOwn(LINKS, path)) return { path, label: LINKS[path][0], target: LINKS[path][1] }
  const page = Object.keys(PAGES).find((p) => path === p || path.startsWith(`${p}/`))
  return page ? { path: `${page}/`, label: PAGES[page] } : null
}

const getPassword = () => Netlify.env.get('SECTION_PASSWORD')

async function hmac(key, message) {
  const enc = new TextEncoder()
  const cryptoKey = await crypto.subtle.importKey('raw', enc.encode(key), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', cryptoKey, enc.encode(message)))
  return Array.from(sig, (b) => b.toString(16).padStart(2, '0')).join('')
}

function safeEqual(a, b) {
  if (a.length !== b.length) return false
  let diff = 0
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i)
  return diff === 0
}

export async function passwordMatches(input) {
  const password = getPassword()
  if (!password) return false
  return safeEqual(await hmac(password, `login:${input}`), await hmac(password, `login:${password}`))
}

// The cookie is signed with the password, so changing the password signs
// everyone out.
export async function grantAccess(context) {
  const expires = Math.floor(Date.now() / 1000) + SESSION_SECONDS
  context.cookies.set({
    name: COOKIE,
    value: `${expires}.${await hmac(getPassword(), `session:${expires}`)}`,
    path: '/',
    httpOnly: true,
    secure: true,
    sameSite: 'Lax',
    maxAge: SESSION_SECONDS,
  })
}

export async function hasAccess(context) {
  const password = getPassword()
  const [expires, signature] = (context.cookies.get(COOKIE) || '').split('.')
  if (!password || !signature || !(Number(expires) > Date.now() / 1000)) return false
  return safeEqual(signature, await hmac(password, `session:${expires}`))
}

export function passwordPage(section, { wrongPassword = false } = {}) {
  const configured = Boolean(getPassword())
  const form = configured
    ? `<form method="POST" action="/unlock">
        <input type="hidden" name="next" value="${section.path}" />
        <label for="password">Password</label>
        <input id="password" name="password" type="password" autocomplete="current-password" required autofocus${wrongPassword ? ' aria-invalid="true" aria-describedby="error"' : ''} />
        ${wrongPassword ? '<p id="error" class="gate-error" role="alert">That password is not correct. Passwords are case-sensitive.</p>' : ''}
        <button class="btn btn-primary btn-lg" type="submit">Continue</button>
      </form>`
    : '<p class="gate-error" role="alert">This section is temporarily unavailable. Please contact us for help.</p>'

  const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="robots" content="noindex" />
  <title>Password Required | Corporate Credit Solutions</title>
  <link href="https://fonts.googleapis.com/css2?family=Montserrat:wght@600;700;800&family=Open+Sans:wght@400;600;700&display=swap" rel="stylesheet" />
  <link rel="stylesheet" href="/assets/css/style.css?v=8" />
  <link rel="icon" type="image/png" href="/assets/images/ccs-logo.png" />
  <style>
    body { min-height: 100vh; min-height: 100dvh; display: grid; place-items: center; padding: 1.5rem; background: var(--ccs-bg-soft); }
    .gate { width: 100%; max-width: 440px; padding: 2.25rem 2rem; background: #fff; border: 1px solid var(--ccs-border); border-radius: var(--radius-lg); box-shadow: var(--shadow-lg); }
    .gate img { display: block; height: 72px; width: auto; margin: 0 auto 1.5rem; }
    .gate h1 { font-size: 1.5rem; text-align: center; margin: 0 0 .5rem; }
    .gate p { text-align: center; color: var(--ccs-text-muted); margin: 0 0 1.5rem; }
    .gate label { display: block; font-weight: 600; margin-bottom: .4rem; }
    .gate input[type=password] { width: 100%; box-sizing: border-box; padding: .8rem .9rem; font: inherit; border: 1px solid #8795a1; border-radius: var(--radius-sm); }
    .gate input[aria-invalid] { border-color: #b3261e; }
    .gate .gate-error { color: #b3261e; text-align: left; margin: .6rem 0 0; font-size: .92rem; }
    .gate button { width: 100%; margin-top: 1.1rem; }
    .gate .gate-help { margin: 1.5rem 0 0; font-size: .92rem; }
  </style>
</head>
<body>
  <main class="gate">
    <a href="/" aria-label="Corporate Credit Solutions home"><img src="/assets/images/ccs-logo.png" alt="Corporate Credit Solutions" /></a>
    <h1>${section.label}</h1>
    <p>This section is for clients. Enter your password to continue.</p>
    ${form}
    <p class="gate-help">Need the password? Call <a href="tel:+18009056862">(800) 905-6862</a> or <a href="/contact">contact us</a>.</p>
  </main>
</body>
</html>`

  return new Response(html, {
    status: configured ? 401 : 503,
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'private, no-store',
      'X-Robots-Tag': 'noindex',
    },
  })
}
