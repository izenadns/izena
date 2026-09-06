;(() => {
  const title = document.querySelector('#browser-flow-title')
  const status = document.querySelector('#browser-flow-status')
  if (!title || !status) return

  function fail(heading, message) {
    title.textContent = heading
    status.textContent = message
  }

  if (!window.isSecureContext || !navigator.locks?.request) {
    fail('Browser unsupported', 'Use a current browser to sign in.')
    return
  }

  async function initialize() {
    // No browser-flow cookie is set by the document response. Creating it
    // inside this origin-wide lock prevents simultaneous cold tabs from
    // replacing each other's cookie after authorization state is bound.
    await navigator.locks.request('izena-browser-flow-initialization', async () => {
      const endpoint = new URL('/auth/login', window.location.origin)
      endpoint.searchParams.set('initialize_browser_flow', 'create')
      const created = await fetch(endpoint, {
        method: 'POST',
        credentials: 'same-origin',
        redirect: 'error',
        cache: 'no-store',
      })
      if (created.status !== 204) throw new Error('initialization unavailable')

      // A successful Set-Cookie response does not prove the browser accepted
      // it. Detect blocked cookies instead of repeatedly reloading this page.
      endpoint.searchParams.set('initialize_browser_flow', 'check')
      const checked = await fetch(endpoint, {
        credentials: 'same-origin',
        redirect: 'error',
        cache: 'no-store',
      })
      if (checked.status === 409) {
        fail('Cookies required', 'Allow cookies to sign in.')
        return
      }
      if (checked.status !== 204) throw new Error('initialization unavailable')
      window.location.replace(window.location.href)
    })
  }

  void initialize().catch(() => {
    fail('Sign-in unavailable', 'Reload this page to try again.')
  })
})()
