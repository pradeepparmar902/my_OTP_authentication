import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { after, before, describe, it } from 'node:test';
import { OtpAuthClient } from '../sdk/otp-auth-client.js';
import { createAuthServer } from '../src/app.js';

/**
 * In-process fetch adapter that invokes the HTTP request handler directly.
 * Keeps tests fast and deterministic without binding TCP ports.
 */
function createInProcessFetch(handler) {
  return async function inProcessFetch(url, options = {}) {
    const parsed = new URL(url);
    const req = new EventEmitter();
    req.method = (options.method || 'GET').toUpperCase();
    req.url = parsed.pathname + parsed.search;
    req.headers = { host: parsed.host };
    for (const [k, v] of Object.entries(options.headers || {})) {
      req.headers[k.toLowerCase()] = v;
    }
    req.socket = { remoteAddress: '127.0.0.1' };
    req.destroy = () => {};

    const resHeaders = new Map();
    let statusCode = 200;
    const chunks = [];

    const responseReady = new Promise((resolve) => {
      const res = {
        setHeader(name, value) {
          resHeaders.set(name.toLowerCase(), value);
        },
        writeHead(status, headers = {}) {
          statusCode = status;
          for (const [k, v] of Object.entries(headers)) {
            resHeaders.set(k.toLowerCase(), v);
          }
        },
        end(chunk) {
          if (chunk) {
            chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk)));
          }
          const raw = Buffer.concat(chunks).toString('utf8');
          resolve({
            status: statusCode,
            ok: statusCode >= 200 && statusCode < 300,
            headers: resHeaders,
            text: async () => raw,
            json: async () => JSON.parse(raw),
          });
        },
      };

      // Invoke handler and stream body on next tick
      const handlerPromise = handler(req, res);
      queueMicrotask(() => {
        if (options.body !== undefined) {
          req.emit('data', Buffer.from(String(options.body), 'utf8'));
        }
        req.emit('end');
      });
      void handlerPromise;
    });

    return responseReady;
  };
}

describe('OTP Auth Server — Full Integration Suite', () => {
  let instance;
  let fetchImpl;
  const baseUrl = 'http://localhost:4000';
  const adminSecret = 'test_admin_secret_123';
  const demoKey = 'demo_test_key_123';

  before(() => {
    instance = createAuthServer({
      port: 0,
      host: '127.0.0.1',
      dbPath: ':memory:',
      nodeEnv: 'test',
      jwtSecret: 'test_jwt_secret_very_long_and_secure',
      otpSecret: 'test_otp_secret_very_long_and_secure',
      adminSecret,
      demoAppApiKey: demoKey,
      seedDemoApp: true,
      devReturnOtp: true,
      otpResendCooldownSeconds: 0,
      otpMaxAttempts: 3,
      rateLimitIdentifierMax: 10,
      rateLimitIpMax: 100,
      emailProvider: 'console',
      emailFallbackProvider: '',
      smsProvider: 'console',
      whatsappProvider: 'console',
    });
    fetchImpl = createInProcessFetch(instance.handler);
  });

  after(() => {
    instance.db.close();
  });

  it('GET /health returns ok status', async () => {
    const res = await fetchImpl(`${baseUrl}/health`);
    assert.equal(res.status, 200);
    const data = await res.json();
    assert.equal(data.status, 'ok');
    assert.equal(data.providers.email, 'console');
  });

  it('Completes full Email OTP login, profile update, token refresh, and logout via SDK', async () => {
    // Enable passwordless OTP on Demo App for passwordless tests
    await fetchImpl(`${baseUrl}/api/v1/admin/apps/app_demo`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', 'X-Admin-Secret': adminSecret },
      body: JSON.stringify({ authMode: 'either' }),
    });
    const client = new OtpAuthClient({ baseUrl, appKey: demoKey, fetchImpl });

    // 1. Request OTP
    const reqRes = await client.requestOtp({
      identifier: 'Alice@Example.com',
      channel: 'email',
    });
    assert.equal(reqRes.sent, true);
    assert.equal(reqRes.identifier, 'alice@example.com');
    assert.match(reqRes.devOtp, /^\d{6}$/);

    // 2. Verify OTP
    const loginRes = await client.verifyOtp({
      identifier: 'alice@example.com',
      channel: 'email',
      otp: reqRes.devOtp,
    });
    assert.equal(loginRes.isNewUser, true);
    assert.equal(loginRes.user.email, 'alice@example.com');
    assert.equal(loginRes.user.emailVerified, true);
    assert.ok(loginRes.accessToken);
    assert.ok(loginRes.refreshToken);

    // 3. Reusing the same OTP must fail (single-use)
    await assert.rejects(
      () =>
        client.verifyOtp({
          identifier: 'alice@example.com',
          channel: 'email',
          otp: reqRes.devOtp,
        }),
      (err) => err.code === 'OTP_NOT_FOUND'
    );

    // 4. Access protected /me & update metadata
    const profile = await client.getProfile();
    assert.equal(profile.user.id, loginRes.user.id);

    const updated = await client.updateProfile({ name: 'Alice', plan: 'pro' });
    assert.equal(updated.user.metadata.name, 'Alice');
    assert.equal(updated.user.metadata.plan, 'pro');

    // 5. Refresh token rotation
    const oldRefresh = loginRes.refreshToken;
    const refreshed = await client.refreshSession();
    assert.notEqual(refreshed.refreshToken, oldRefresh);
    assert.ok(refreshed.accessToken);

    // Old refresh token must now be rejected
    const reuseRes = await fetchImpl(`${baseUrl}/api/v1/auth/token/refresh`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-App-Key': demoKey },
      body: JSON.stringify({ refreshToken: oldRefresh }),
    });
    assert.equal(reuseRes.status, 401);

    // 6. Logout revokes current refresh token
    const currentRefresh = refreshed.refreshToken;
    await client.logout();
    const afterLogout = await fetchImpl(`${baseUrl}/api/v1/auth/token/refresh`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-App-Key': demoKey },
      body: JSON.stringify({ refreshToken: currentRefresh }),
    });
    assert.equal(afterLogout.status, 401);
  });

  it('Locks out OTP after max wrong attempts', async () => {
    // Refill & activate SMS credits for Demo App before SMS OTP test
    await fetchImpl(`${baseUrl}/api/v1/admin/apps/app_demo/sms-credits`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Admin-Secret': adminSecret },
      body: JSON.stringify({ amount: 5, activateSms: true }),
    });
    const client = new OtpAuthClient({ baseUrl, appKey: demoKey, fetchImpl });
    const reqRes = await client.requestOtp({
      identifier: '+919876543210',
      channel: 'sms',
    });
    const wrongOtp = reqRes.devOtp === '000000' ? '111111' : '000000';

    // 3 wrong tries (otpMaxAttempts = 3)
    for (let i = 0; i < 3; i++) {
      await assert.rejects(
        () =>
          client.verifyOtp({
            identifier: '+919876543210',
            channel: 'sms',
            otp: wrongOtp,
          }),
        (err) => err.code === 'INVALID_OTP'
      );
    }

    // Even the correct OTP should now be locked/consumed
    await assert.rejects(
      () =>
        client.verifyOtp({
          identifier: '+919876543210',
          channel: 'sms',
          otp: reqRes.devOtp,
        }),
      (err) => err.code === 'OTP_NOT_FOUND'
    );
  });

  it('Supports multi-app registration with isolated vs shared user pools', async () => {
    const createApp = async (name, userPool) => {
      const res = await fetchImpl(`${baseUrl}/api/v1/admin/apps`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Admin-Secret': adminSecret,
        },
        body: JSON.stringify({ name, userPool, authMode: 'either' }),
      });
      assert.equal(res.status, 201);
      return res.json();
    };

    const appShared = await createApp('SharedApp', 'shared');
    const appIsolated = await createApp('IsolatedApp', 'isolated');

    const cDemo = new OtpAuthClient({ baseUrl, appKey: demoKey, fetchImpl });
    const cShared = new OtpAuthClient({ baseUrl, appKey: appShared.apiKey, fetchImpl });
    const cIsolated = new OtpAuthClient({ baseUrl, appKey: appIsolated.apiKey, fetchImpl });

    // Login same email on Demo App (shared) and SharedApp (shared) -> same user ID (SSO)
    const r1 = await cDemo.requestOtp({ identifier: 'sso@example.com', channel: 'email' });
    const l1 = await cDemo.verifyOtp({
      identifier: 'sso@example.com',
      channel: 'email',
      otp: r1.devOtp,
    });

    const r2 = await cShared.requestOtp({ identifier: 'sso@example.com', channel: 'email' });
    const l2 = await cShared.verifyOtp({
      identifier: 'sso@example.com',
      channel: 'email',
      otp: r2.devOtp,
    });
    assert.equal(l2.user.id, l1.user.id);
    assert.equal(l2.isNewUser, false);

    // Login same email on IsolatedApp -> brand new separate user ID
    const r3 = await cIsolated.requestOtp({ identifier: 'sso@example.com', channel: 'email' });
    const l3 = await cIsolated.verifyOtp({
      identifier: 'sso@example.com',
      channel: 'email',
      otp: r3.devOtp,
    });
    assert.notEqual(l3.user.id, l1.user.id);
    assert.equal(l3.isNewUser, true);
  });

  it('Verifies tokens via /api/v1/auth/verify-token for external microservices', async () => {
    const client = new OtpAuthClient({ baseUrl, appKey: demoKey, fetchImpl });
    const req = await client.requestOtp({ identifier: 'svc@example.com', channel: 'email' });
    const login = await client.verifyOtp({
      identifier: 'svc@example.com',
      channel: 'email',
      otp: req.devOtp,
    });

    const res = await fetchImpl(`${baseUrl}/api/v1/auth/verify-token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-App-Key': demoKey },
      body: JSON.stringify({ token: login.accessToken }),
    });
    assert.equal(res.status, 200);
    const data = await res.json();
    assert.equal(data.valid, true);
    assert.equal(data.user.email, 'svc@example.com');
  });

  it('Completes full Sign-Up, 2-step Password + Email OTP Sign-In, Forgot Email, and Forgot Password', async () => {
    // Set Demo App back to 'both' (Password + Email OTP required)
    await fetchImpl(`${baseUrl}/api/v1/admin/apps/app_demo`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', 'X-Admin-Secret': adminSecret },
      body: JSON.stringify({ authMode: 'both' }),
    });
    const client = new OtpAuthClient({ baseUrl, appKey: demoKey, fetchImpl });

    // 1. Weak password must be rejected
    await assert.rejects(
      () => client.signUp({ email: 'pradeep@example.com', password: 'short' }),
      (err) => err.code === 'INVALID_INPUT'
    );

    // 2. Sign-Up with email, strong password, username, phone
    const suRes = await client.signUp({
      email: 'Pradeep.Parmar@example.com',
      password: 'Password123',
      username: 'pradeep_p',
      phone: '+919900112233',
      name: 'Pradeep',
    });
    assert.equal(suRes.otpRequired, true);
    assert.equal(suRes.purpose, 'signup');
    assert.equal(suRes.email, 'pradeep.parmar@example.com');
    assert.match(suRes.devOtp, /^\d{6}$/);

    // 3. Purpose isolation: signup OTP cannot be used on signin/verify
    await assert.rejects(
      () =>
        client.verifySignIn({
          email: 'pradeep.parmar@example.com',
          otp: suRes.devOtp,
        }),
      (err) => err.code === 'OTP_NOT_FOUND'
    );

    // 4. Verify Sign-Up OTP
    const suVerified = await client.verifySignUp({
      email: 'pradeep.parmar@example.com',
      otp: suRes.devOtp,
    });
    assert.equal(suVerified.user.emailVerified, true);
    assert.equal(suVerified.user.hasPassword, true);
    assert.equal(suVerified.user.username, 'pradeep_p');
    assert.equal(suVerified.user.password_hash, undefined);
    assert.ok(suVerified.accessToken);
    const originalRefreshToken = suVerified.refreshToken;

    // 5. Wrong password on Sign-In must fail
    await assert.rejects(
      () =>
        client.signIn({
          email: 'pradeep.parmar@example.com',
          password: 'WrongPassword99',
        }),
      (err) => err.code === 'INVALID_CREDENTIALS'
    );

    // 6. Sign-In Step 1 on a NEW device / after restart (no deviceToken) using username + password -> emails OTP
    client.clearDeviceTrust();
    const siStep1 = await client.signIn({
      identifier: 'pradeep_p',
      password: 'Password123',
    });
    assert.equal(siStep1.otpRequired, true);
    assert.equal(siStep1.purpose, 'signin_2fa');
    assert.equal(siStep1.maskedEmail, 'pr***@example.com');
    assert.match(siStep1.devOtp, /^\d{6}$/);

    // 7. Sign-In Step 2: verify OTP to complete sign-in (issues trusted deviceToken)
    const siStep2 = await client.verifySignIn({
      email: siStep1.email,
      otp: siStep1.devOtp,
    });
    assert.equal(siStep2.user.id, suVerified.user.id);
    assert.ok(siStep2.accessToken);
    assert.ok(siStep2.deviceToken);

    // 7b. Signing in again on the SAME trusted device skips Email OTP completely!
    const siTrusted = await client.signIn({
      identifier: 'pradeep_p',
      password: 'Password123',
    });
    assert.equal(siTrusted.otpRequired, false);
    assert.equal(siTrusted.trustedDevice, true);
    assert.ok(siTrusted.accessToken);

    // 8. Forgot Email by username & by phone
    const feByUser = await client.forgotEmail({ username: 'pradeep_p' });
    assert.equal(feByUser.found, true);
    assert.equal(feByUser.maskedEmail, 'pr***@example.com');
    assert.equal(feByUser.reminderSent, true);

    const feByPhone = await client.forgotEmail({ phone: '+919900112233' });
    assert.equal(feByPhone.found, true);
    assert.equal(feByPhone.maskedEmail, 'pr***@example.com');

    const feUnknown = await client.forgotEmail({ username: 'nobody_here' });
    assert.equal(feUnknown.found, false);

    // 9. Forgot Password -> Reset Password via Email OTP
    const fpRes = await client.forgotPassword({ email: 'pradeep.parmar@example.com' });
    assert.equal(fpRes.sent, true);
    assert.match(fpRes.devOtp, /^\d{6}$/);

    const resetRes = await client.resetPassword({
      email: 'pradeep.parmar@example.com',
      otp: fpRes.devOtp,
      newPassword: 'NewPassword456',
    });
    assert.equal(resetRes.passwordReset, true);

    // Old refresh token must be revoked after password reset
    const refreshAfterReset = await fetchImpl(`${baseUrl}/api/v1/auth/token/refresh`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-App-Key': demoKey },
      body: JSON.stringify({ refreshToken: originalRefreshToken }),
    });
    assert.equal(refreshAfterReset.status, 401);

    // Old password must no longer work
    await assert.rejects(
      () => client.signIn({ email: 'pradeep.parmar@example.com', password: 'Password123' }),
      (err) => err.code === 'INVALID_CREDENTIALS'
    );

    // New password works and triggers 2-step Email OTP
    const siNew = await client.signIn({
      email: 'pradeep.parmar@example.com',
      password: 'NewPassword456',
    });
    assert.equal(siNew.otpRequired, true);
    const siNewDone = await client.verifySignIn({
      email: siNew.email,
      otp: siNew.devOtp,
    });
    assert.ok(siNewDone.accessToken);

    // 10. Authenticated Change Password
    const changeRes = await client.changePassword({
      currentPassword: 'NewPassword456',
      newPassword: 'FinalPassword789',
    });
    assert.equal(changeRes.passwordChanged, true);
  });

  it('Resolves both gmail and brevo email providers cleanly', () => {
    const gmailServer = createAuthServer({
      dbPath: ':memory:',
      nodeEnv: 'test',
      emailProvider: 'gmail',
    });
    assert.equal(gmailServer.config.providers.email, 'gmail');
    gmailServer.db.close();

    const brevoServer = createAuthServer({
      dbPath: ':memory:',
      nodeEnv: 'test',
      emailProvider: 'brevo',
    });
    assert.equal(brevoServer.config.providers.email, 'brevo');
    brevoServer.db.close();
  });

  it('Lists and deletes users via Admin API', async () => {
    const listRes = await fetchImpl(`${baseUrl}/api/v1/admin/users`, {
      headers: { 'X-Admin-Secret': adminSecret },
    });
    assert.equal(listRes.status, 200);
    const listData = await listRes.json();
    assert.ok(listData.users.length >= 1);

    const target = listData.users.find((u) => u.email === 'pradeep.parmar@example.com');
    assert.ok(target);

    const delRes = await fetchImpl(`${baseUrl}/api/v1/admin/users/${target.id}`, {
      method: 'DELETE',
      headers: { 'X-Admin-Secret': adminSecret },
    });
    assert.equal(delRes.status, 200);
    const delData = await delRes.json();
    assert.equal(delData.deleted, true);

    const afterRes = await fetchImpl(`${baseUrl}/api/v1/admin/users`, {
      headers: { 'X-Admin-Secret': adminSecret },
    });
    const afterData = await afterRes.json();
    assert.equal(
      afterData.users.some((u) => u.id === target.id),
      false
    );
  });

  it('Enforces OTP-verified self-service app registration, strict website origin checks, and app revocation', async () => {
    // 1. Wildcard "*" must be rejected on public self-service registration
    const badReq = await fetchImpl(`${baseUrl}/api/v1/apps/register/request`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: 'Wildcard App',
        ownerName: 'Dev',
        ownerEmail: 'dev@example.com',
        allowedOrigins: '*',
      }),
    });
    assert.equal(badReq.status, 400);

    // 1b. Multiple comma-separated websites must be rejected (strict 1 website per app)
    const multiSiteReq = await fetchImpl(`${baseUrl}/api/v1/apps/register/request`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: 'Multi Site App',
        ownerName: 'Dev',
        ownerEmail: 'dev@example.com',
        websiteUrl: 'http://localhost:4000, https://myevents.com',
      }),
    });
    assert.equal(multiSiteReq.status, 400);

    // 2. Valid self-service app registration Step 1 (single website) -> sends verification OTP
    const regReq = await fetchImpl(`${baseUrl}/api/v1/apps/register/request`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: 'My Restricted Site',
        ownerName: 'Pradeep',
        ownerEmail: 'owner@example.com',
        websiteUrl: 'http://localhost:4000/login',
        authMode: 'either',
        userPool: 'isolated',
        description: 'Event check-in portal',
      }),
    });
    assert.equal(regReq.status, 200);
    const regData = await regReq.json();
    assert.equal(regData.otpRequired, true);
    assert.deepEqual(regData.allowedOrigins, ['http://localhost:4000']);
    assert.match(regData.devOtp, /^\d{6}$/);

    // 3. Step 2: Verify OTP -> returns website-locked API key
    const verifyRes = await fetchImpl(`${baseUrl}/api/v1/apps/register/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        registrationId: regData.registrationId,
        otp: regData.devOtp,
      }),
    });
    assert.equal(verifyRes.status, 201);
    const created = await verifyRes.json();
    assert.ok(created.apiKey.startsWith('otp_live_'));
    assert.equal(created.app.ownerName, 'Pradeep');
    assert.equal(created.app.ownerEmail, 'owner@example.com');
    assert.equal(created.app.status, 'active');

    // 4. Request from REGISTERED website -> ALLOWED (200)
    const allowedRes = await fetchImpl(`${baseUrl}/api/v1/auth/otp/request`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-App-Key': created.apiKey,
        Origin: 'http://localhost:4000',
      },
      body: JSON.stringify({ identifier: 'validuser@example.com', channel: 'email' }),
    });
    assert.equal(allowedRes.status, 200);

    // 5. Request from UNREGISTERED website -> BLOCKED (403 ORIGIN_NOT_ALLOWED)
    const blockedOriginRes = await fetchImpl(`${baseUrl}/api/v1/auth/otp/request`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-App-Key': created.apiKey,
        Origin: 'https://evil-site.com',
      },
      body: JSON.stringify({ identifier: 'hacker@example.com', channel: 'email' }),
    });
    assert.equal(blockedOriginRes.status, 403);
    const blockedData = await blockedOriginRes.json();
    assert.equal(blockedData.code, 'ORIGIN_NOT_ALLOWED');

    // 6. Request with UNREGISTERED Referer -> BLOCKED (403 ORIGIN_NOT_ALLOWED)
    const blockedRefRes = await fetchImpl(`${baseUrl}/api/v1/auth/otp/request`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-App-Key': created.apiKey,
        Referer: 'https://unauthorized.org/signin',
      },
      body: JSON.stringify({ identifier: 'hacker2@example.com', channel: 'email' }),
    });
    assert.equal(blockedRefRes.status, 403);

    // 7. Admin revokes the app -> even registered website is now BLOCKED (403 APP_REVOKED)
    const revokeRes = await fetchImpl(`${baseUrl}/api/v1/admin/apps/${created.app.id}`, {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        'X-Admin-Secret': adminSecret,
      },
      body: JSON.stringify({ status: 'revoked' }),
    });
    assert.equal(revokeRes.status, 200);

    const afterRevokeRes = await fetchImpl(`${baseUrl}/api/v1/auth/otp/request`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-App-Key': created.apiKey,
        Origin: 'http://localhost:4000',
      },
      body: JSON.stringify({ identifier: 'validuser2@example.com', channel: 'email' }),
    });
    assert.equal(afterRevokeRes.status, 403);
    const afterRevokeData = await afterRevokeRes.json();
    assert.equal(afterRevokeData.code, 'APP_REVOKED');
  });

  it('Returns OTP usage dashboard grouped by website/app and email with filters', async () => {
    const res = await fetchImpl(`${baseUrl}/api/v1/admin/dashboard`, {
      headers: { 'X-Admin-Secret': adminSecret },
    });
    assert.equal(res.status, 200);
    const data = await res.json();

    assert.ok(data.summary.emailsToday >= 1);
    assert.equal(data.summary.dailyLimit, 500);
    assert.ok(data.byApp.length >= 2);
    assert.ok(data.byEmail.length >= 1);
    assert.ok(data.recent.length >= 1);

    const restrictedApp = data.byApp.find((a) => a.website === 'http://localhost:4000');
    assert.ok(restrictedApp);
    assert.equal(restrictedApp.otpsToday, 1);

    // Filter by email substring
    const filteredRes = await fetchImpl(
      `${baseUrl}/api/v1/admin/dashboard?email=validuser@example.com`,
      { headers: { 'X-Admin-Secret': adminSecret } }
    );
    assert.equal(filteredRes.status, 200);
    const filtered = await filteredRes.json();
    assert.equal(filtered.byEmail.length, 1);
    assert.equal(filtered.byEmail[0].email, 'validuser@example.com');
    assert.equal(filtered.byEmail[0].website, 'http://localhost:4000');
  });

  it('Enforces per-app daily OTP limits and supports Gmail -> Brevo fallback quota', async () => {
    // 1. Create an app capped at 2 OTPs/day
    const createRes = await fetchImpl(`${baseUrl}/api/v1/admin/apps`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Admin-Secret': adminSecret,
      },
      body: JSON.stringify({
        name: 'Capped App',
        websiteUrl: 'http://localhost:4500',
        dailyOtpLimit: 2,
        authMode: 'otp_only',
      }),
    });
    assert.equal(createRes.status, 201);
    const { app, apiKey } = await createRes.json();
    assert.equal(app.dailyOtpLimit, 2);

    const sendFromCapped = (email) =>
      fetchImpl(`${baseUrl}/api/v1/auth/otp/request`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-App-Key': apiKey,
          Origin: 'http://localhost:4500',
        },
        body: JSON.stringify({ identifier: email, channel: 'email' }),
      });

    // 1st and 2nd OTPs succeed
    assert.equal((await sendFromCapped('u1@example.com')).status, 200);
    assert.equal((await sendFromCapped('u2@example.com')).status, 200);

    // 3rd OTP on same day is blocked with 429 APP_DAILY_LIMIT_REACHED
    const thirdRes = await sendFromCapped('u3@example.com');
    assert.equal(thirdRes.status, 429);
    const thirdData = await thirdRes.json();
    assert.equal(thirdData.code, 'APP_DAILY_LIMIT_REACHED');

    // Raising the limit via Admin PATCH immediately unblocks it
    const raiseRes = await fetchImpl(`${baseUrl}/api/v1/admin/apps/${app.id}`, {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        'X-Admin-Secret': adminSecret,
      },
      body: JSON.stringify({ dailyOtpLimit: 5 }),
    });
    assert.equal(raiseRes.status, 200);
    assert.equal((await sendFromCapped('u3@example.com')).status, 200);

    // 2. Verify Gmail -> Brevo fallback configuration reports combined 800/day quota
    const fallbackServer = createAuthServer({
      dbPath: ':memory:',
      nodeEnv: 'test',
      emailProvider: 'gmail',
      emailFallbackProvider: 'brevo',
    });
    const dash = fallbackServer.authService.getUsageDashboard();
    assert.equal(dash.summary.dailyLimit, 800);
    assert.match(dash.provider, /gmail -> brevo/);
    fallbackServer.db.close();
  });

  it('Enforces all 4 auth modes: password_only, otp_only, both, and either', async () => {
    const makeApp = async (name, authMode) => {
      const res = await fetchImpl(`${baseUrl}/api/v1/admin/apps`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Admin-Secret': adminSecret },
        body: JSON.stringify({ name, userPool: 'isolated', authMode }),
      });
      assert.equal(res.status, 201);
      return res.json();
    };

    // 1. password_only: Sign Up + Sign In work with 0 OTPs; passwordless OTP is blocked
    const pwApp = await makeApp('PW Only App', 'password_only');
    const pwClient = new OtpAuthClient({ baseUrl, appKey: pwApp.apiKey, fetchImpl });
    const pwCfg = await pwClient.getAuthConfig();
    assert.equal(pwCfg.authMode, 'password_only');
    assert.equal(pwCfg.allowPassword, true);
    assert.equal(pwCfg.allowOtp, false);

    const pwSu = await pwClient.signUp({ email: 'pw@example.com', password: 'Password123' });
    assert.equal(pwSu.otpRequired, false);
    assert.ok(pwSu.accessToken);

    pwClient.clearDeviceTrust();
    const pwSi = await pwClient.signIn({ email: 'pw@example.com', password: 'Password123' });
    assert.equal(pwSi.otpRequired, false);
    assert.ok(pwSi.accessToken);

    await assert.rejects(
      () => pwClient.requestOtp({ identifier: 'pw@example.com', channel: 'email' }),
      (err) => err.code === 'AUTH_METHOD_DISABLED'
    );

    // 2. otp_only: Email OTP works; password signup & signin are blocked
    const otpApp = await makeApp('OTP Only App', 'otp_only');
    const otpClient = new OtpAuthClient({ baseUrl, appKey: otpApp.apiKey, fetchImpl });
    const otpCfg = await otpClient.getAuthConfig();
    assert.equal(otpCfg.authMode, 'otp_only');
    assert.equal(otpCfg.allowPassword, false);
    assert.equal(otpCfg.allowOtp, true);

    const otpReq = await otpClient.requestOtp({ identifier: 'otp@example.com', channel: 'email' });
    const otpVer = await otpClient.verifyOtp({
      identifier: 'otp@example.com',
      channel: 'email',
      otp: otpReq.devOtp,
    });
    assert.ok(otpVer.accessToken);

    await assert.rejects(
      () => otpClient.signIn({ email: 'otp@example.com', password: 'Password123' }),
      (err) => err.code === 'AUTH_METHOD_DISABLED'
    );

    // 3. both: Password + OTP required; passwordless OTP is blocked
    const bothApp = await makeApp('Both App', 'both');
    const bothClient = new OtpAuthClient({ baseUrl, appKey: bothApp.apiKey, fetchImpl });
    await assert.rejects(
      () => bothClient.requestOtp({ identifier: 'both@example.com', channel: 'email' }),
      (err) => err.code === 'AUTH_METHOD_DISABLED'
    );

    // 4. either: BOTH password-only login AND passwordless OTP login succeed independently
    const eitherApp = await makeApp('Either App', 'either');
    const eitherClient = new OtpAuthClient({ baseUrl, appKey: eitherApp.apiKey, fetchImpl });
    const eitherCfg = await eitherClient.getAuthConfig();
    assert.equal(eitherCfg.authMode, 'either');
    assert.equal(eitherCfg.allowPassword, true);
    assert.equal(eitherCfg.allowPasswordlessOtp, true);

    const eSu = await eitherClient.signUp({ email: 'either@example.com', password: 'Password123' });
    await eitherClient.verifySignUp({ email: 'either@example.com', otp: eSu.devOtp });

    // Validate with ONLY password -> succeeds directly (0 OTP)
    eitherClient.clearDeviceTrust();
    const ePw = await eitherClient.signIn({ email: 'either@example.com', password: 'Password123' });
    assert.equal(ePw.otpRequired, false);
    assert.ok(ePw.accessToken);

    // Validate with ONLY OTP -> succeeds directly (no password)
    const eOtpReq = await eitherClient.requestOtp({ identifier: 'either@example.com', channel: 'email' });
    const eOtpVer = await eitherClient.verifyOtp({
      identifier: 'either@example.com',
      channel: 'email',
      otp: eOtpReq.devOtp,
    });
    assert.ok(eOtpVer.accessToken);
  });

  it('Enforces paid SMS activation & credit refill/deduction and resolves all 4 SMS providers (MSG91, Fast2SMS, Twilio, AWS SNS)', async () => {
    // 1. Verify all 4 real SMS providers resolve cleanly
    for (const providerName of ['msg91', 'fast2sms', 'twilio', 'aws_sns']) {
      const srv = createAuthServer({
        dbPath: ':memory:',
        nodeEnv: 'test',
        emailProvider: 'console',
        emailFallbackProvider: '',
        smsProvider: providerName,
      });
      assert.equal(srv.config.providers.sms, providerName);
      srv.db.close();
    }

    // 2. Create a new app (SMS is OFF with 0 credits by default)
    const createRes = await fetchImpl(`${baseUrl}/api/v1/admin/apps`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Admin-Secret': adminSecret },
      body: JSON.stringify({
        name: 'SMS Paid App',
        userPool: 'isolated',
        authMode: 'otp_only',
      }),
    });
    assert.equal(createRes.status, 201);
    const { app, apiKey } = await createRes.json();
    assert.equal(app.smsEnabled, false);
    assert.equal(app.smsCredits, 0);

    const smsClient = new OtpAuthClient({ baseUrl, appKey: apiKey, fetchImpl });

    // 3. Attempting SMS OTP while disabled -> 403 SMS_NOT_ENABLED
    await assert.rejects(
      () => smsClient.requestOtp({ identifier: '+919876500001', channel: 'sms' }),
      (err) => err.status === 403 && err.code === 'SMS_NOT_ENABLED'
    );

    // 4. Admin refills +2 SMS credits (auto-activates SMS)
    const refillRes = await fetchImpl(`${baseUrl}/api/v1/admin/apps/${app.id}/sms-credits`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Admin-Secret': adminSecret },
      body: JSON.stringify({ amount: 2, reason: 'client_paid_pack', activateSms: true }),
    });
    assert.equal(refillRes.status, 200);
    const refillData = await refillRes.json();
    assert.equal(refillData.app.smsEnabled, true);
    assert.equal(refillData.app.smsCredits, 2);

    // 5. 1st and 2nd SMS OTPs succeed and deduct 1 credit each
    const sms1 = await smsClient.requestOtp({ identifier: '+919876500001', channel: 'sms' });
    assert.equal(sms1.sent, true);
    assert.equal(sms1.smsCreditsRemaining, 1);

    const sms2 = await smsClient.requestOtp({ identifier: '+919876500002', channel: 'sms' });
    assert.equal(sms2.sent, true);
    assert.equal(sms2.smsCreditsRemaining, 0);

    // 6. 3rd SMS OTP is blocked with 402 INSUFFICIENT_SMS_CREDITS
    await assert.rejects(
      () => smsClient.requestOtp({ identifier: '+919876500003', channel: 'sms' }),
      (err) => err.status === 402 && err.code === 'INSUFFICIENT_SMS_CREDITS'
    );
  });

  it('Serves drop-in hosted Login Widget at /sdk/auth-widget.js and downloadable bundle at /sdk/splitsynch-auth.js', async () => {
    const res = await fetchImpl(`${baseUrl}/sdk/auth-widget.js`);
    assert.equal(res.status, 200);
    assert.match(res.headers.get('content-type') || '', /application\/javascript/);
    const body = await res.text();
    assert.match(body, /export async function mountAuthWidget/);
    assert.match(body, /getAuthConfig/);

    const dlRes = await fetchImpl(`${baseUrl}/sdk/splitsynch-auth.js?download=1`);
    assert.equal(dlRes.status, 200);
    assert.match(dlRes.headers.get('content-disposition') || '', /attachment; filename="splitsynch-auth\.js"/);
    const bundle = await dlRes.text();
    assert.match(bundle, /export class OtpAuthClient/);
    assert.match(bundle, /export async function mountAuthWidget/);
    assert.match(bundle, /WhatsApp OTP \(Phone\)/);
    assert.doesNotMatch(bundle, /\.\/otp-auth-client\.js/);
  });

  it('Enforces paid WhatsApp activation & credit refill/deduction and resolves Meta WhatsApp provider', async () => {
    // 1. Verify Meta WhatsApp provider resolves cleanly
    const srv = createAuthServer({
      dbPath: ':memory:',
      nodeEnv: 'test',
      emailProvider: 'console',
      emailFallbackProvider: '',
      whatsappProvider: 'meta',
    });
    assert.equal(srv.config.providers.whatsapp, 'meta');
    srv.db.close();

    // 2. Create a new app (WhatsApp is OFF with 0 credits by default)
    const createRes = await fetchImpl(`${baseUrl}/api/v1/admin/apps`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Admin-Secret': adminSecret },
      body: JSON.stringify({
        name: 'WhatsApp Paid App',
        userPool: 'isolated',
        authMode: 'otp_only',
      }),
    });
    assert.equal(createRes.status, 201);
    const { app, apiKey } = await createRes.json();
    assert.equal(app.whatsappEnabled, false);
    assert.equal(app.whatsappCredits, 0);

    const waClient = new OtpAuthClient({ baseUrl, appKey: apiKey, fetchImpl });

    // 3. Attempting WhatsApp OTP while disabled -> 403 WHATSAPP_NOT_ENABLED
    await assert.rejects(
      () => waClient.requestOtp({ identifier: '+919876511111', channel: 'whatsapp' }),
      (err) => err.status === 403 && err.code === 'WHATSAPP_NOT_ENABLED'
    );

    // 4. Admin refills +2 WhatsApp credits (auto-activates WhatsApp)
    const refillRes = await fetchImpl(`${baseUrl}/api/v1/admin/apps/${app.id}/whatsapp-credits`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Admin-Secret': adminSecret },
      body: JSON.stringify({ amount: 2, reason: 'wa_test_pack', activateWhatsapp: true }),
    });
    assert.equal(refillRes.status, 200);
    const refillData = await refillRes.json();
    assert.equal(refillData.app.whatsappEnabled, true);
    assert.equal(refillData.app.whatsappCredits, 2);

    // Confirm /api/v1/auth/config advertises whatsappEnabled: true
    const cfg = await waClient.getAuthConfig();
    assert.equal(cfg.whatsappEnabled, true);
    assert.equal(cfg.whatsappCreditsRemaining, 2);

    // 5. 1st and 2nd WhatsApp OTPs succeed and deduct 1 credit each
    const wa1 = await waClient.requestOtp({ identifier: '+919876511111', channel: 'whatsapp' });
    assert.equal(wa1.sent, true);
    assert.equal(wa1.whatsappCreditsRemaining, 1);

    const wa2 = await waClient.requestOtp({ identifier: '+919876511112', channel: 'whatsapp' });
    assert.equal(wa2.sent, true);
    assert.equal(wa2.whatsappCreditsRemaining, 0);

    // 6. 3rd WhatsApp OTP is blocked with 402 INSUFFICIENT_WHATSAPP_CREDITS
    await assert.rejects(
      () => waClient.requestOtp({ identifier: '+919876511113', channel: 'whatsapp' }),
      (err) => err.status === 402 && err.code === 'INSUFFICIENT_WHATSAPP_CREDITS'
    );
  });
});
