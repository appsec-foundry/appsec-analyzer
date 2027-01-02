const jwt = require('jsonwebtoken')
const store = require('./store')

const keys = JSON.parse(process.env.API_SIGNING_KEYS)
const current = process.env.API_SIGNING_KEY_ID

exports.issue = async (client) => {
  const id = await store.create(client.id)
  return jwt.sign({ sub: client.id, scope: client.scope, jti: id }, keys[current], { keyid: current, expiresIn: '30d' })
}

exports.check = async (token) => {
  const { header } = jwt.decode(token, { complete: true })
  if (!Object.hasOwn(keys, header.kid)) throw new Error('unknown key')
  const claims = jwt.verify(token, keys[header.kid], { algorithms: ['HS256'] })
  if (await store.isRevoked(claims.jti)) throw new Error('revoked')
  return claims
}
