import { findSection, hasAccess, normalizePath, passwordPage } from '../lib/gate.js'

// Asks for the password before serving a protected page or partner link.
export default async (req, context) => {
  const { pathname } = new URL(req.url)

  // The whole repository is published, so keep this source code off the site.
  if (/^\/netlify(\/|$)/.test(normalizePath(pathname))) {
    return new Response('Not found', { status: 404 })
  }

  const section = findSection(pathname)
  if (!section) return
  if (!(await hasAccess(context))) return passwordPage(section)

  if (section.target) {
    return new Response(null, {
      status: 302,
      headers: { Location: section.target, 'Cache-Control': 'private, no-store' },
    })
  }

  const page = await context.next()
  const response = new Response(page.body, page)
  response.headers.set('Cache-Control', 'private, no-store')
  response.headers.set('X-Robots-Tag', 'noindex')
  return response
}

// Runs on every page so that no spelling of a protected URL is missed. Don't
// exclude '/': that lets //first-steps through without a password.
export const config = {
  path: '/*',
  excludedPath: ['/assets/*', '/unlock'],
}
