const { timingSafeEqual, createHash } = require('node:crypto');

function configured() {
  return /^[\x21-\x7e]{32,}$/.test(process.env.ADMIN_TOKEN || '');
}

function authorized(req) {
  if (!configured()) return false;
  const match = /^Bearer ([^\s]+)$/i.exec(req.get('X-Pulseboard-Authorization') || req.get('Authorization') || '');
  if (!match) return false;
  const digest = value => createHash('sha256').update(value).digest();
  return timingSafeEqual(digest(match[1]), digest(process.env.ADMIN_TOKEN));
}

function requireAdmin(req, res, next) {
  if (!configured()) return res.status(403).json({ error: 'Admin access is not configured.' });
  if (!authorized(req)) return res.status(401).json({ error: 'Admin authorization required.' });
  next();
}

module.exports = { configured, authorized, requireAdmin };
