import { findSection, grantAccess, passwordMatches, passwordPage } from '../lib/gate.js'

// Checks a submitted password and sends the visitor on to what they asked for.
export default async (req, context) => {
  if (req.method !== 'POST') return Response.redirect(new URL('/', req.url), 302)

  let form
  try {
    form = await req.formData()
  } catch {
    return new Response('Bad request', { status: 400 })
  }

  // Only known sections are accepted, so this can't redirect to other sites.
  const section = findSection(String(form.get('next') || '')) || findSection('/first-steps')

  if (!(await passwordMatches(String(form.get('password') || '').trim()))) {
    return passwordPage(section, { wrongPassword: true })
  }

  await grantAccess(context)
  return new Response(null, {
    status: 303,
    headers: { Location: section.path, 'Cache-Control': 'private, no-store' },
  })
}

export const config = {
  path: '/unlock',
  // Slow down password guessing.
  rateLimit: { windowLimit: 10, windowSize: 60, aggregateBy: ['ip', 'domain'] },
}
