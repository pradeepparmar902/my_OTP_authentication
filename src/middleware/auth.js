import { safeEqual } from '../utils/crypto.js';
import { extractRequestOrigin, HttpError } from '../utils/http.js';

export function requireApp(req, authService, { res } = {}) {
  const apiKey = req.headers['x-app-key'];
  const app = authService.resolveAppByApiKey(apiKey);

  if (app.status && app.status !== 'active') {
    throw new HttpError(
      403,
      'This app API key has been revoked by the administrator.',
      'APP_REVOKED'
    );
  }

  const allowed = Array.isArray(app.allowedOrigins) ? app.allowedOrigins : ['*'];
  const reqOrigin = extractRequestOrigin(req);

  if (!allowed.includes('*')) {
    if (reqOrigin && !allowed.includes(reqOrigin)) {
      if (res) {
        res.setHeader('Access-Control-Allow-Origin', 'null');
      }
      throw new HttpError(
        403,
        `Website "${reqOrigin}" is not registered for app "${app.name}". Allowed: ${allowed.join(', ')}`,
        'ORIGIN_NOT_ALLOWED'
      );
    }
    if (res && reqOrigin) {
      res.setHeader('Access-Control-Allow-Origin', reqOrigin);
      res.setHeader('Vary', 'Origin');
    }
  }

  return app;
}

export function requireAdmin(req, config) {
  const secret = req.headers['x-admin-secret'];
  if (!secret || typeof secret !== 'string' || !safeEqual(secret, config.adminSecret)) {
    throw new HttpError(401, 'Invalid or missing X-Admin-Secret header', 'UNAUTHORIZED_ADMIN');
  }
}

export function extractBearerToken(req) {
  const authHeader = req.headers.authorization;
  if (!authHeader || typeof authHeader !== 'string') {
    return null;
  }
  const [scheme, token] = authHeader.split(' ');
  if (scheme?.toLowerCase() !== 'bearer' || !token) {
    return null;
  }
  return token.trim();
}

export function requireAuth(req, authService) {
  const token = extractBearerToken(req);
  if (!token) {
    throw new HttpError(401, 'Missing Authorization Bearer token', 'MISSING_TOKEN');
  }
  return authService.verifyAccessToken(token);
}
