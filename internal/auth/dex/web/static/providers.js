;(() => {
  const container = document.querySelector('#federated-providers')
  const divider = document.querySelector('#federated-provider-divider')
  if (!container || !divider) return

  const baseURL = container.dataset.baseUrl
  if (!baseURL) return

  const primaryOIDCId = container.dataset.primaryOidcId
  if (!primaryOIDCId) return

  const url = new URL(baseURL, window.location.href)
  url.pathname = `${url.pathname.replace(/\/$/, '')}/${encodeURIComponent(primaryOIDCId)}`

  const link = document.createElement('a')
  link.className = 'theme-provider'
  link.href = url.toString()
  link.target = '_self'

  const mark = document.createElement('span')
  mark.className = 'theme-provider__mark'
  mark.setAttribute('aria-hidden', 'true')
  mark.dataset.providerType = 'oidc'

  const label = document.createElement('span')
  label.className = 'theme-provider__label'
  label.textContent = 'Sign in with OIDC'

  link.append(mark, label)
  container.append(link)

  divider.hidden = false
  container.hidden = false
})()
