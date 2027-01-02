const revoked = new Set()
let next = 1

exports.create = async () => String(next++)
exports.revoke = async (id) => revoked.add(id)
exports.isRevoked = async (id) => revoked.has(id)
