import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  extractBearerToken,
  requireAdmin,
  requireApp,
  requireAuth,
} from '../middleware/auth.js';
import {
  applySecurityHeaders,
  getClientIp,
  HttpError,
  readJsonBody,
  sendJson,
} from '../utils/http.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.resolve(__dirname, '../../public');
const SDK_PATH = path.resolve(__dirname, '../../sdk/otp-auth-client.js');
const WIDGET_PATH = path.resolve(__dirname, '../../sdk/auth-widget.js');

function serveFile(res, filePath, contentType) {
  if (!fs.existsSync(filePath)) {
    sendJson(res, 404, { error: 'Not found' });
    return;
  }
  const content = fs.readFileSync(filePath);
  res.writeHead(200, {
    'Content-Type': contentType,
    'Content-Length': content.length,
  });
  res.end(content);
}

function buildStandaloneAuthSdk() {
  const clientCode = fs
    .readFileSync(SDK_PATH, 'utf8')
    .replace(/export\s+default\s+OtpAuthClient;\s*$/m, '');
  const widgetCode = fs
    .readFileSync(WIDGET_PATH, 'utf8')
    .replace(/^import\s+\{\s*OtpAuthClient\s*\}\s+from\s+['"]\.\/otp-auth-client\.js['"];\s*/m, '')
    .replace(/^export\s+\{\s*OtpAuthClient\s*\};\s*/m, '');
  return `// Standalone Drop-In Auth SDK + Self-Adapting Login Widget\n// Copy this single file into any project folder — zero external dependencies.\n\n${clientCode.trim()}\n\n${widgetCode.trim()}\n`;
}

export function createRequestHandler({ authService, config }) {
  return async function handleRequest(req, res) {
    const origin = req.headers.origin;
    applySecurityHeaders(res, origin, ['*']);

    if (req.method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    const pathname = url.pathname;
    const method = req.method.toUpperCase();

    try {
      // --- Static Demo UI & Browser SDK ---
      if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        serveFile(res, path.join(PUBLIC_DIR, 'index.html'), 'text/html; charset=utf-8');
        return;
      }

      if (method === 'GET' && pathname === '/sdk/otp-auth-client.js') {
        serveFile(res, SDK_PATH, 'application/javascript; charset=utf-8');
        return;
      }

      if (method === 'GET' && pathname === '/sdk/auth-widget.js') {
        serveFile(res, WIDGET_PATH, 'application/javascript; charset=utf-8');
        return;
      }

      if (method === 'GET' && pathname === '/sdk/splitsynch-auth.js') {
        const bundle = Buffer.from(buildStandaloneAuthSdk(), 'utf8');
        const headers = {
          'Content-Type': 'application/javascript; charset=utf-8',
          'Content-Length': bundle.length,
        };
        if (url.searchParams.get('download') === '1') {
          headers['Content-Disposition'] = 'attachment; filename="splitsynch-auth.js"';
        }
        res.writeHead(200, headers);
        res.end(bundle);
        return;
      }

      // --- Health ---
      if (method === 'GET' && pathname === '/health') {
        sendJson(res, 200, {
          status: 'ok',
          env: config.nodeEnv,
          providers: config.providers,
          timestamp: new Date().toISOString(),
        });
        return;
      }

      // --- Self-Service Developer App Registration (Email OTP Verified) ---
      if (method === 'POST' && pathname === '/api/v1/apps/register/request') {
        const body = await readJsonBody(req);
        const result = await authService.requestAppRegistration({
          name: body.name,
          ownerName: body.ownerName,
          ownerEmail: body.ownerEmail,
          websiteUrl: body.websiteUrl,
          allowedOrigins: body.allowedOrigins,
          userPool: body.userPool || 'isolated',
          authMode: body.authMode || 'both',
          description: body.description,
          ipAddress: getClientIp(req),
        });
        sendJson(res, 200, result);
        return;
      }

      if (method === 'POST' && pathname === '/api/v1/apps/register/verify') {
        const body = await readJsonBody(req);
        const result = authService.verifyAppRegistration({
          registrationId: body.registrationId,
          ownerEmail: body.ownerEmail,
          otp: body.otp,
        });
        sendJson(res, 201, result);
        return;
      }

      // --- App Auth Mode Discovery (so frontend apps dynamically render Password / OTP / Both / Either) ---
      if (method === 'GET' && pathname === '/api/v1/auth/config') {
        const app = requireApp(req, authService, { res });
        sendJson(res, 200, authService.getAuthConfig(app));
        return;
      }

      // --- Email + Password + Email OTP (2-Step Auth & Recovery) ---
      if (method === 'POST' && pathname === '/api/v1/auth/signup') {
        const app = requireApp(req, authService, { res });
        const body = await readJsonBody(req);
        const result = await authService.signUp({
          app,
          email: body.email,
          password: body.password,
          username: body.username,
          phone: body.phone,
          name: body.name,
          ipAddress: getClientIp(req),
          userAgent: req.headers['user-agent'],
        });
        sendJson(res, 200, result);
        return;
      }

      if (method === 'POST' && pathname === '/api/v1/auth/signup/verify') {
        const app = requireApp(req, authService, { res });
        const body = await readJsonBody(req);
        const result = authService.verifySignUp({
          app,
          email: body.email,
          otp: body.otp,
          ipAddress: getClientIp(req),
          userAgent: req.headers['user-agent'],
        });
        sendJson(res, 200, result);
        return;
      }

      if (method === 'POST' && pathname === '/api/v1/auth/signin') {
        const app = requireApp(req, authService, { res });
        const body = await readJsonBody(req);
        const result = await authService.signIn({
          app,
          email: body.email,
          identifier: body.identifier,
          password: body.password,
          deviceToken: body.deviceToken,
          ipAddress: getClientIp(req),
          userAgent: req.headers['user-agent'],
        });
        sendJson(res, 200, result);
        return;
      }

      if (method === 'POST' && pathname === '/api/v1/auth/signin/verify') {
        const app = requireApp(req, authService, { res });
        const body = await readJsonBody(req);
        const result = authService.verifySignIn({
          app,
          email: body.email,
          otp: body.otp,
          ipAddress: getClientIp(req),
          userAgent: req.headers['user-agent'],
        });
        sendJson(res, 200, result);
        return;
      }

      if (method === 'POST' && pathname === '/api/v1/auth/password/forgot') {
        const app = requireApp(req, authService, { res });
        const body = await readJsonBody(req);
        const result = await authService.forgotPassword({
          app,
          email: body.email,
          ipAddress: getClientIp(req),
        });
        sendJson(res, 200, result);
        return;
      }

      if (method === 'POST' && pathname === '/api/v1/auth/password/reset') {
        const app = requireApp(req, authService, { res });
        const body = await readJsonBody(req);
        const result = authService.resetPassword({
          app,
          email: body.email,
          otp: body.otp,
          newPassword: body.newPassword,
        });
        sendJson(res, 200, result);
        return;
      }

      if (method === 'POST' && pathname === '/api/v1/auth/password/change') {
        const { user } = requireAuth(req, authService);
        const body = await readJsonBody(req);
        const result = authService.changePassword({
          userId: user.id,
          currentPassword: body.currentPassword,
          newPassword: body.newPassword,
        });
        sendJson(res, 200, result);
        return;
      }

      if (method === 'POST' && pathname === '/api/v1/auth/email/forgot') {
        const app = requireApp(req, authService, { res });
        const body = await readJsonBody(req);
        const result = await authService.forgotEmail({
          app,
          username: body.username,
          phone: body.phone,
          query: body.query,
          ipAddress: getClientIp(req),
        });
        sendJson(res, 200, result);
        return;
      }

      // --- Public Auth Endpoints (require X-App-Key) ---
      if (method === 'POST' && pathname === '/api/v1/auth/otp/request') {
        const app = requireApp(req, authService, { res });
        const body = await readJsonBody(req);
        const result = await authService.requestOtp({
          app,
          identifier: body.identifier,
          channel: body.channel || 'email',
          ipAddress: getClientIp(req),
        });
        sendJson(res, 200, result);
        return;
      }

      if (method === 'POST' && pathname === '/api/v1/auth/otp/verify') {
        const app = requireApp(req, authService, { res });
        const body = await readJsonBody(req);
        const result = authService.verifyOtp({
          app,
          identifier: body.identifier,
          channel: body.channel || 'email',
          otp: body.otp,
          ipAddress: getClientIp(req),
          userAgent: req.headers['user-agent'],
        });
        sendJson(res, 200, result);
        return;
      }

      if (method === 'POST' && pathname === '/api/v1/auth/token/refresh') {
        const app = requireApp(req, authService, { res });
        const body = await readJsonBody(req);
        const result = authService.refreshSession({
          app,
          refreshToken: body.refreshToken,
          ipAddress: getClientIp(req),
          userAgent: req.headers['user-agent'],
        });
        sendJson(res, 200, result);
        return;
      }

      if (method === 'POST' && pathname === '/api/v1/auth/logout') {
        requireApp(req, authService, { res });
        const body = await readJsonBody(req);
        let userId = null;
        const bearer = extractBearerToken(req);
        if (bearer) {
          try {
            const { user } = authService.verifyAccessToken(bearer);
            userId = user.id;
          } catch {
            // Allow logout with just refreshToken even if access token expired
          }
        }
        const result = authService.logout({
          refreshToken: body.refreshToken,
          userId,
          allDevices: Boolean(body.allDevices),
        });
        sendJson(res, 200, result);
        return;
      }

      // --- Authenticated User Endpoints ---
      if (method === 'GET' && pathname === '/api/v1/auth/me') {
        const { user, payload } = requireAuth(req, authService);
        sendJson(res, 200, { user, tokenPayload: payload });
        return;
      }

      if (method === 'PUT' && pathname === '/api/v1/auth/me') {
        const { user } = requireAuth(req, authService);
        const body = await readJsonBody(req);
        const updated = authService.updateUserProfile(user.id, body.metadata);
        sendJson(res, 200, { user: updated });
        return;
      }

      // Helper for other backend services (Python/PHP/Go/etc.) to introspect a JWT
      if (method === 'POST' && pathname === '/api/v1/auth/verify-token') {
        requireApp(req, authService, { res });
        const body = await readJsonBody(req);
        const token = body.token || extractBearerToken(req);
        const { user, payload } = authService.verifyAccessToken(token);
        sendJson(res, 200, { valid: true, user, payload });
        return;
      }

      // --- Admin Endpoints (manage multiple apps) ---
      if (method === 'POST' && pathname === '/api/v1/admin/apps') {
        requireAdmin(req, config);
        const body = await readJsonBody(req);
        const created = authService.registerApp({
          name: body.name,
          ownerName: body.ownerName,
          ownerEmail: body.ownerEmail,
          websiteUrl: body.websiteUrl,
          userPool: body.userPool || 'shared',
          allowedOrigins: body.allowedOrigins || ['*'],
          description: body.description,
          dailyOtpLimit: body.dailyOtpLimit,
          authMode: body.authMode,
          smsEnabled: body.smsEnabled,
          smsCredits: body.smsCredits,
          whatsappEnabled: body.whatsappEnabled,
          whatsappCredits: body.whatsappCredits,
        });
        sendJson(res, 201, created);
        return;
      }

      if (method === 'GET' && pathname === '/api/v1/admin/dashboard') {
        requireAdmin(req, config);
        const appId = url.searchParams.get('appId') || null;
        const email = url.searchParams.get('email') || null;
        const dashboard = authService.getUsageDashboard({ appId, email });
        sendJson(res, 200, dashboard);
        return;
      }

      if (method === 'GET' && pathname === '/api/v1/admin/apps') {
        requireAdmin(req, config);
        sendJson(res, 200, { apps: authService.listApps() });
        return;
      }

      if (method === 'POST' && pathname.startsWith('/api/v1/admin/apps/') && pathname.endsWith('/sms-credits')) {
        requireAdmin(req, config);
        const appId = decodeURIComponent(
          pathname.slice('/api/v1/admin/apps/'.length, -'/sms-credits'.length)
        );
        const body = await readJsonBody(req);
        const result = authService.refillAppSmsCredits(appId, {
          amount: body.amount,
          reason: body.reason,
          activateSms: body.activateSms !== undefined ? Boolean(body.activateSms) : true,
        });
        sendJson(res, 200, result);
        return;
      }

      if (
        method === 'POST' &&
        pathname.startsWith('/api/v1/admin/apps/') &&
        pathname.endsWith('/whatsapp-credits')
      ) {
        requireAdmin(req, config);
        const appId = decodeURIComponent(
          pathname.slice('/api/v1/admin/apps/'.length, -'/whatsapp-credits'.length)
        );
        const body = await readJsonBody(req);
        const result = authService.refillAppWhatsappCredits(appId, {
          amount: body.amount,
          reason: body.reason,
          activateWhatsapp: body.activateWhatsapp !== undefined ? Boolean(body.activateWhatsapp) : true,
        });
        sendJson(res, 200, result);
        return;
      }

      if (method === 'PATCH' && pathname.startsWith('/api/v1/admin/apps/')) {
        requireAdmin(req, config);
        const appId = decodeURIComponent(pathname.slice('/api/v1/admin/apps/'.length));
        const body = await readJsonBody(req);
        const updated = authService.updateApp(appId, {
          websiteUrl: body.websiteUrl,
          allowedOrigins: body.allowedOrigins,
          status: body.status,
          description: body.description,
          dailyOtpLimit: body.dailyOtpLimit,
          authMode: body.authMode,
          smsEnabled: body.smsEnabled,
          smsCredits: body.smsCredits,
          whatsappEnabled: body.whatsappEnabled,
          whatsappCredits: body.whatsappCredits,
        });
        sendJson(res, 200, { app: updated });
        return;
      }

      if (method === 'GET' && pathname === '/api/v1/admin/users') {
        requireAdmin(req, config);
        sendJson(res, 200, { users: authService.listUsers() });
        return;
      }

      if (method === 'DELETE' && pathname.startsWith('/api/v1/admin/users/')) {
        requireAdmin(req, config);
        const userId = decodeURIComponent(pathname.slice('/api/v1/admin/users/'.length));
        const result = authService.deleteUser(userId);
        sendJson(res, 200, result);
        return;
      }

      sendJson(res, 404, {
        error: `Route not found: ${method} ${pathname}`,
        code: 'NOT_FOUND',
      });
    } catch (err) {
      if (err instanceof HttpError) {
        sendJson(res, err.status, {
          error: err.message,
          code: err.code,
          ...(err.details ? { details: err.details } : {}),
        });
        return;
      }

      console.error('[OTP-AUTH] Unhandled error:', err);
      sendJson(res, 500, {
        error: 'Internal server error',
        code: 'INTERNAL_ERROR',
      });
    }
  };
}
