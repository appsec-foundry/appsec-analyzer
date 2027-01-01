const { encrypt, decrypt } = require('./envelope')
const { connections } = require('./store')

const SCOPE = 'openid https://www.googleapis.com/auth/calendar.readonly'

async function save (userId, tokens) {
  await connections.replace(userId, { refresh: encrypt(tokens.refresh_token) })
}

async function accessToken (userId) {
  const { refresh } = await connections.of(userId)
  const answer = await fetch('https://accounts.example.com/token', {
    method: 'POST',
    body: new URLSearchParams({
      grant_type: 'refresh_token',
      refresh_token: decrypt(refresh),
      client_id: process.env.CLIENT_ID,
      client_secret: process.env.CLIENT_SECRET
    })
  })
  const tokens = await answer.json()
  if (tokens.refresh_token) await save(userId, tokens)
  return tokens.access_token
}

async function disconnect (userId) {
  const { refresh } = await connections.of(userId)
  await fetch('https://accounts.example.com/revoke', {
    method: 'POST',
    body: new URLSearchParams({ token: decrypt(refresh) })
  })
  await connections.remove(userId)
}

module.exports = { SCOPE, accessToken, disconnect, save }
