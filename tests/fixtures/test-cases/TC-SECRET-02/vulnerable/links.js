const crypto = require('crypto')
const jwt = require('jsonwebtoken')

const key = process.env.APP_KEY

exports.session = (user) => jwt.sign({ sub: user.id, role: user.role }, key, { expiresIn: '1h' })

exports.partnerToken = (partner) => jwt.sign(partner.claims, key, { expiresIn: '1h' })

exports.sharedWithPartner = (partner) => partner.send({ verifyWith: key })
