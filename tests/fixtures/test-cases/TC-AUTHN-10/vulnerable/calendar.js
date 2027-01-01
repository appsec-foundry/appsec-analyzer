export async function connect (code) {
  const answer = await fetch('/oauth/exchange', { method: 'POST', body: new URLSearchParams({ code }) })
  const tokens = await answer.json()
  localStorage.setItem('calendar_access_token', tokens.access_token)
  localStorage.setItem('calendar_refresh_token', tokens.refresh_token)
}

export function consentUrl (state) {
  const query = new URLSearchParams({
    client_id: 'shop',
    response_type: 'code',
    access_type: 'offline',
    state,
    scope: 'openid https://www.googleapis.com/auth/calendar https://www.googleapis.com/auth/drive'
  })
  return `https://accounts.example.com/authorize?${query}`
}

export async function nextDeliveries () {
  const token = localStorage.getItem('calendar_access_token')
  const answer = await fetch('https://calendar.example.com/events', { headers: { Authorization: `Bearer ${token}` } })
  return answer.json()
}

export function disconnect () {
  location.assign('/account')
}
