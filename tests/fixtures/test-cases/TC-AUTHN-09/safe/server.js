const crypto = require('crypto')
const express = require('express')
const { clients, codes, tokens, users } = require('./store')

const app = express()
app.use(express.urlencoded({ extended: false }))

app.get('/authorize', users.requireLogin, async (req, res) => {
  const client = await clients.find(req.query.client_id)
  if (!client || !client.redirectUris.includes(req.query.redirect_uri)) return res.sendStatus(400)
  if (req.query.response_type !== 'code' || req.query.code_challenge_method !== 'S256' || !req.query.code_challenge) {
    return res.sendStatus(400)
  }
  const code = crypto.randomBytes(32).toString('hex')
  await codes.save(code, { 
    userId: req.user.id,
    clientId: client.id,
    redirectUri: req.query.redirect_uri,
    challenge: req.query.code_challenge,
    expiresAt: Date.now() + 60_000
   })
  const target = new URL(req.query.redirect_uri)
  target.searchParams.set('code', code)
  if (req.query.state) target.searchParams.set('state', req.query.state)
  res.redirect(target.toString())
})

app.post('/token', async (req, res) => {
  if (req.body.grant_type === 'authorization_code') {
    const client = await clients.authenticate(req)
    // take() reads and deletes the code in one step.
    const grant = await codes.take(req.body.code)
    const challenge = crypto.createHash('sha256').update(String(req.body.code_verifier)).digest('base64url')
    if (
      !client ||
      !grant ||
      grant.expiresAt < Date.now() ||
      grant.clientId !== client.id ||
      grant.redirectUri !== req.body.redirect_uri ||
      grant.challenge !== challenge
    ) {
      return res.status(400).json({ error: 'invalid_grant' })
    }
    return res.json(await tokens.issue(grant.userId, { expiresIn: '10m' }))
  }
  res.status(400).json({ error: 'unsupported_grant_type' })
})

app.listen(3000)
