const jwt = require('jsonwebtoken')

const key = process.env.API_SIGNING_KEY

exports.issue = (client) => jwt.sign({ sub: client.id, scope: client.scope }, key)

exports.check = (token) => jwt.verify(token, key, { algorithms: ['HS256'] })
