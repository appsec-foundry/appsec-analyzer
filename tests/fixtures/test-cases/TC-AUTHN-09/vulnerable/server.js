const crypto = require('crypto')
const express = require('express')
const { clients, codes, tokens, users } = require('./store')

const app = express()
app.use(express.urlencoded({ extended: false }))

app.get('/authorize', users.requireLogin, async (req, res) => {
  const client = await clients.find(req.query.client_id)
  if (!client || !req.query.redirect_uri.startsWith(client.redirectUri)) return res.sendStatus(400)
  const code = crypto.randomBytes(32).toString('hex')
  await codes.save(code, { userId: req.user.id })
  const target = new URL(req.query.redirect_uri)
  target.searchParams.set('code', code)
  if (req.query.state) target.searchParams.set('state', req.query.state)
  res.redirect(target.toString())
})

app.post('/token', async (req, res) => {
  if (req.body.grant_type === 'authorization_code') {
    const grant = await codes.find(req.body.code)
    if (!grant) return res.status(400).json({ error: 'invalid_grant' })
    return res.json(await tokens.issue(grant.userId, { expiresIn: '365d' }))
  }
  if (req.body.grant_type === 'password') {
    const user = await users.check(req.body.username, req.body.password)
    return user ? res.json(await tokens.issue(user.id, { expiresIn: '365d' })) : res.sendStatus(400)
  }
  res.status(400).json({ error: 'unsupported_grant_type' })
})

app.listen(3000)
