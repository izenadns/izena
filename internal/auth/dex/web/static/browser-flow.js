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

  const login = new URL(window.location.href)
  if (login.searchParams.has('browser_flow_initialized')) {
    login.searchParams.delete('browser_flow_initialized')
    window.history.replaceState(null, '', login)
    fail('Cookies required', 'Allow cookies to sign in.')
    return
  }

  async function initialize() {
    // No browser-flow cookie is set by the document response. Creating it
    // inside this origin-wide lock prevents simultaneous cold tabs from
    // replacing each other's cookie after authorization state is bound.
    await navigator.locks.request('izena-browser-flow-initialization', async () => {
      const created = await fetch('/auth/login', {
        method: 'POST',
        credentials: 'same-origin',
        redirect: 'error',
        cache: 'no-store',
      })
      if (created.status !== 204) throw new Error('initialization unavailable')

      // If the cookie is blocked, the login request renders this page again.
      login.searchParams.set('browser_flow_initialized', '1')
      window.location.replace(login)
    })
  }

  void initialize().catch(() => {
    fail('Sign-in unavailable', 'Reload this page to try again.')
  })
})()
