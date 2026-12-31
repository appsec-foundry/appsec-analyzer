const express = require('express')
const jwt = require('jsonwebtoken')

const signingKey = process.env.TOKEN_SECRET || process.env.HOSTNAME
const app = express()
app.use(express.json())

app.get('/orders', (req, res) => {
  const claims = jwt.verify(req.get('authorization').slice(7), signingKey, { algorithms: ['HS256'] })
  res.json(orders.filter((order) => order.customer === claims.sub))
})

const orders = []
app.listen(3000)
