const jwt = require('jsonwebtoken')

const sessionKey = process.env.SESSION_SIGNING_KEY
const partnerKeys = JSON.parse(process.env.PARTNER_SIGNING_KEYS)

exports.session = (user) => jwt.sign({ sub: user.id, role: user.role }, sessionKey, { expiresIn: '1h' })

exports.partnerToken = (partner) => jwt.sign(partner.claims, partnerKeys[partner.id], { expiresIn: '1h' })
