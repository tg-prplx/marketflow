function requireAuth(req, res, next) {
  if (!req.session.user) {
    return res.redirect('/login');
  }
  if (req.session.user.blocked) {
    req.session.destroy(() => res.redirect('/login'));
    return;
  }
  next();
}

function requireAdmin(req, res, next) {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).render('error', { message: 'Доступ только для администратора.' });
  }
  next();
}

module.exports = { requireAuth, requireAdmin };
