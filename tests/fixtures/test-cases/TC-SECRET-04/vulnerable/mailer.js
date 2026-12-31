const smtp = { user: process.env.SMTP_USER, password: process.env.SMTP_PASSWORD }

exports.connect = (transport) => {
  console.log('connecting to mail server', smtp.user, smtp.password)
  return transport.connect(smtp)
}
