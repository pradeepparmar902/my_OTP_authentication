import {
  generateId,
  generateOtp,
  generateRandomToken,
  hashPassword,
  hmacHash,
  maskEmail,
  safeEqual,
  verifyPassword,
} from '../utils/crypto.js';
import { HttpError } from '../utils/http.js';
import { signJwt, verifyJwt } from '../utils/jwt.js';
import {
  normalizeAllowedOrigins,
  normalizeAuthMode,
  normalizeIdentifier,
  normalizeSingleWebsiteOrigin,
  normalizeUsername,
  validateOtpCode,
  validatePassword,
} from '../utils/validator.js';

export class AuthService {
  constructor({ db, config, providers, rateLimiter }) {
    this.db = db;
    this.config = config;
    this.providers = providers;
    this.rateLimiter = rateLimiter;
  }

  // --- Multi-App Management ---

  seedDemoAppIfNeeded() {
    if (!this.config.seedDemoApp) return null;
    const apiKeyHash = hmacHash(this.config.demoAppApiKey, this.config.otpSecret);
    const existing = this.db.getAppByApiKeyHash(apiKeyHash);
    if (existing) return existing;

    return this.db.createApp({
      id: 'app_demo',
      name: 'Demo App',
      apiKeyHash,
      userPool: 'shared',
      allowedOrigins: ['*'],
    });
  }

  registerApp({
    name,
    ownerName = null,
    ownerEmail = null,
    websiteUrl = null,
    userPool = 'shared',
    allowedOrigins = ['*'],
    description = null,
    dailyOtpLimit = 0,
    authMode = 'both',
    smsEnabled = false,
    smsCredits = 0,
    whatsappEnabled = false,
    whatsappCredits = 0,
  }) {
    if (!name || typeof name !== 'string' || !name.trim()) {
      throw new HttpError(400, 'App name is required', 'INVALID_APP_NAME');
    }

    let normalizedAuthMode;
    try {
      normalizedAuthMode = normalizeAuthMode(authMode, 'both');
    } catch (err) {
      throw new HttpError(400, err.message, 'INVALID_INPUT');
    }

    let normalizedOwnerEmail = null;
    if (ownerEmail && String(ownerEmail).trim()) {
      try {
        normalizedOwnerEmail = normalizeIdentifier(ownerEmail, 'email');
      } catch (err) {
        throw new HttpError(400, err.message, 'INVALID_INPUT');
      }
    }

    let normalizedOrigins;
    try {
      const originInput =
        websiteUrl && (!allowedOrigins || (Array.isArray(allowedOrigins) && allowedOrigins.length === 1 && allowedOrigins[0] === '*'))
          ? websiteUrl
          : allowedOrigins;
      normalizedOrigins = normalizeAllowedOrigins(originInput, { allowWildcard: true });
    } catch (err) {
      throw new HttpError(400, err.message, 'INVALID_ORIGIN');
    }

    const primaryWebsite =
      websiteUrl && String(websiteUrl).trim()
        ? normalizedOrigins[0]
        : normalizedOrigins[0] === '*'
          ? null
          : normalizedOrigins[0];

    const id = generateId('app');
    const resolvedPool = userPool === 'isolated' ? id : String(userPool || 'shared').trim();
    const apiKey = `otp_live_${generateRandomToken(24)}`;
    const apiKeyHash = hmacHash(apiKey, this.config.otpSecret);

    const app = this.db.createApp({
      id,
      name: name.trim(),
      apiKeyHash,
      userPool: resolvedPool,
      allowedOrigins: normalizedOrigins,
      ownerName: ownerName ? String(ownerName).trim() : null,
      ownerEmail: normalizedOwnerEmail,
      websiteUrl: primaryWebsite,
      description: description ? String(description).trim() : null,
      status: 'active',
      dailyOtpLimit: Number.isFinite(Number(dailyOtpLimit)) ? Math.max(0, Math.floor(Number(dailyOtpLimit))) : 0,
      authMode: normalizedAuthMode,
      smsEnabled: Boolean(smsEnabled),
      smsCredits: Number.isFinite(Number(smsCredits)) ? Math.max(0, Math.floor(Number(smsCredits))) : 0,
      whatsappEnabled: Boolean(whatsappEnabled),
      whatsappCredits: Number.isFinite(Number(whatsappCredits))
        ? Math.max(0, Math.floor(Number(whatsappCredits)))
        : 0,
    });

    // Return the raw API key ONCE on creation
    return { app, apiKey };
  }

  updateApp(
    appId,
    {
      websiteUrl,
      allowedOrigins,
      status,
      description,
      dailyOtpLimit,
      authMode,
      smsEnabled,
      smsCredits,
      whatsappEnabled,
      whatsappCredits,
    }
  ) {
    const existing = this.db.getAppById(appId);
    if (!existing) {
      throw new HttpError(404, 'App not found', 'APP_NOT_FOUND');
    }

    let nextOrigins = existing.allowedOrigins;
    let nextWebsite = existing.websiteUrl;

    if (allowedOrigins !== undefined || websiteUrl !== undefined) {
      try {
        nextOrigins = normalizeAllowedOrigins(
          allowedOrigins !== undefined ? allowedOrigins : websiteUrl,
          { allowWildcard: true }
        );
        nextWebsite = nextOrigins[0] === '*' ? null : nextOrigins[0];
      } catch (err) {
        throw new HttpError(400, err.message, 'INVALID_ORIGIN');
      }
    }

    let nextStatus = existing.status;
    if (status !== undefined) {
      if (status !== 'active' && status !== 'revoked') {
        throw new HttpError(400, 'status must be "active" or "revoked"', 'INVALID_INPUT');
      }
      nextStatus = status;
    }

    let nextDailyLimit = existing.dailyOtpLimit;
    if (dailyOtpLimit !== undefined) {
      const parsedLimit = Number(dailyOtpLimit);
      if (!Number.isFinite(parsedLimit) || parsedLimit < 0) {
        throw new HttpError(400, 'dailyOtpLimit must be 0 (unlimited) or a positive integer', 'INVALID_INPUT');
      }
      nextDailyLimit = Math.floor(parsedLimit);
    }

    let nextAuthMode = existing.authMode || 'both';
    if (authMode !== undefined) {
      try {
        nextAuthMode = normalizeAuthMode(authMode, existing.authMode || 'both');
      } catch (err) {
        throw new HttpError(400, err.message, 'INVALID_INPUT');
      }
    }

    return this.db.updateApp(appId, {
      websiteUrl: nextWebsite,
      allowedOrigins: nextOrigins,
      status: nextStatus,
      description: description !== undefined ? String(description).trim() || null : existing.description,
      dailyOtpLimit: nextDailyLimit,
      authMode: nextAuthMode,
      smsEnabled: smsEnabled !== undefined ? Boolean(smsEnabled) : existing.smsEnabled,
      smsCredits:
        smsCredits !== undefined
          ? Math.max(0, Math.floor(Number(smsCredits) || 0))
          : existing.smsCredits,
      whatsappEnabled:
        whatsappEnabled !== undefined ? Boolean(whatsappEnabled) : existing.whatsappEnabled,
      whatsappCredits:
        whatsappCredits !== undefined
          ? Math.max(0, Math.floor(Number(whatsappCredits) || 0))
          : existing.whatsappCredits,
    });
  }

  refillAppSmsCredits(appId, { amount, reason = 'admin_refill', activateSms = true }) {
    const parsed = Number(amount);
    if (!Number.isFinite(parsed) || !Number.isInteger(parsed) || parsed <= 0) {
      throw new HttpError(400, 'Refill amount must be a positive integer (e.g. 100)', 'INVALID_INPUT');
    }
    const existing = this.db.getAppById(appId);
    if (!existing) {
      throw new HttpError(404, 'App not found', 'APP_NOT_FOUND');
    }
    const app = this.db.refillAppSmsCredits({
      ledgerId: generateId('sms'),
      appId,
      amount: parsed,
      reason: String(reason || 'admin_refill').trim(),
      activateSms: Boolean(activateSms),
    });
    return { app, addedCredits: parsed };
  }

  refillAppWhatsappCredits(appId, { amount, reason = 'admin_refill', activateWhatsapp = true }) {
    const parsed = Number(amount);
    if (!Number.isFinite(parsed) || !Number.isInteger(parsed) || parsed <= 0) {
      throw new HttpError(400, 'Refill amount must be a positive integer (e.g. 100)', 'INVALID_INPUT');
    }
    const existing = this.db.getAppById(appId);
    if (!existing) {
      throw new HttpError(404, 'App not found', 'APP_NOT_FOUND');
    }
    const app = this.db.refillAppWhatsappCredits({
      ledgerId: generateId('wa'),
      appId,
      amount: parsed,
      reason: String(reason || 'admin_refill').trim(),
      activateWhatsapp: Boolean(activateWhatsapp),
    });
    return { app, addedCredits: parsed };
  }

  getAuthConfig(app) {
    const mode = app.authMode || 'both';
    return {
      appId: app.id,
      appName: app.name,
      authMode: mode,
      allowPassword: mode === 'password_only' || mode === 'both' || mode === 'either',
      allowOtp: mode === 'otp_only' || mode === 'both' || mode === 'either',
      allowPasswordlessOtp: mode === 'otp_only' || mode === 'either',
      requireBoth: mode === 'both',
      smsEnabled: Boolean(app.smsEnabled),
      smsCreditsRemaining: Number(app.smsCredits || 0),
      whatsappEnabled: Boolean(app.whatsappEnabled),
      whatsappCreditsRemaining: Number(app.whatsappCredits || 0),
    };
  }

  /**
   * Self-Service App Registration Step 1:
   * App owner submits Name, Email, App Name, Website URL(s) -> receives 6-digit Email OTP.
   */
  async requestAppRegistration({
    name,
    ownerName,
    ownerEmail,
    websiteUrl,
    allowedOrigins,
    userPool = 'isolated',
    authMode = 'both',
    description = '',
    ipAddress,
  }) {
    if (!name || typeof name !== 'string' || !name.trim()) {
      throw new HttpError(400, 'App name is required', 'INVALID_INPUT');
    }
    if (!ownerName || typeof ownerName !== 'string' || !ownerName.trim()) {
      throw new HttpError(400, 'Owner name is required', 'INVALID_INPUT');
    }

    let normalizedEmail;
    let singleOrigin;
    let normalizedAuthMode;
    try {
      normalizedEmail = normalizeIdentifier(ownerEmail, 'email');
      normalizedAuthMode = normalizeAuthMode(authMode, 'both');
      if (Array.isArray(allowedOrigins)) {
        if (allowedOrigins.length !== 1) {
          throw new Error(
            'Only one website address is allowed per app registration. Register a separate app for each website.'
          );
        }
        singleOrigin = normalizeSingleWebsiteOrigin(allowedOrigins[0]);
      } else {
        const originSource =
          websiteUrl !== undefined && String(websiteUrl).trim() !== ''
            ? websiteUrl
            : allowedOrigins;
        singleOrigin = normalizeSingleWebsiteOrigin(originSource);
      }
    } catch (err) {
      throw new HttpError(400, err.message, 'INVALID_INPUT');
    }
    const normalizedOrigins = [singleOrigin];

    const ipLimit = this.rateLimiter.consume(
      `appreg:ip:${ipAddress}`,
      this.config.rateLimitIpMax,
      this.config.rateLimitIpWindowSeconds
    );
    if (!ipLimit.allowed) {
      throw new HttpError(
        429,
        `Too many registration requests. Retry in ${ipLimit.retryAfterSeconds}s.`,
        'RATE_LIMITED',
        { retryAfterSeconds: ipLimit.retryAfterSeconds }
      );
    }

    const emailLimit = this.rateLimiter.consume(
      `appreg:email:${normalizedEmail}`,
      this.config.rateLimitIdentifierMax,
      this.config.rateLimitIdentifierWindowSeconds
    );
    if (!emailLimit.allowed) {
      throw new HttpError(
        429,
        `Too many app registration OTP requests for this email. Retry in ${emailLimit.retryAfterSeconds}s.`,
        'RATE_LIMITED',
        { retryAfterSeconds: emailLimit.retryAfterSeconds }
      );
    }

    const now = Math.floor(Date.now() / 1000);
    const latest = this.db.getLatestPendingAppRegistrationByEmail(normalizedEmail);
    if (latest && now - latest.created_at < this.config.otpResendCooldownSeconds) {
      const wait = this.config.otpResendCooldownSeconds - (now - latest.created_at);
      throw new HttpError(
        429,
        `Please wait ${wait}s before requesting a new code.`,
        'OTP_COOLDOWN',
        { retryAfterSeconds: wait }
      );
    }

    const registrationId = generateId('reg');
    const otp = generateOtp(6);
    const otpHash = hmacHash(
      `appreg:${registrationId}:${normalizedEmail}:${otp}`,
      this.config.otpSecret
    );
    const expiresAt = now + this.config.otpTtlSeconds;

    this.db.invalidatePendingAppRegistrations(normalizedEmail);
    this.db.createPendingAppRegistration({
      id: registrationId,
      name: name.trim(),
      ownerName: ownerName.trim(),
      ownerEmail: normalizedEmail,
      websiteUrl: normalizedOrigins[0],
      allowedOrigins: normalizedOrigins,
      userPool: 'isolated',
      authMode: normalizedAuthMode,
      description: description ? String(description).trim() : null,
      otpHash,
      maxAttempts: this.config.otpMaxAttempts,
      expiresAt,
    });

    const provider = this.providers.email;
    if (!provider) {
      throw new HttpError(500, 'No email provider configured', 'PROVIDER_MISSING');
    }

    let delivery;
    try {
      delivery = await provider.send({
        to: normalizedEmail,
        channel: 'email',
        otp,
        purpose: 'app_register',
        appName: name.trim(),
        ttlSeconds: this.config.otpTtlSeconds,
      });
    } catch (err) {
      console.error(`[OTP-AUTH] App registration email failed via ${provider.name}:`, err.message);
      throw new HttpError(
        502,
        `Failed to deliver verification OTP via ${provider.name}. Check server mail configuration.`,
        'DELIVERY_FAILED'
      );
    }

    const response = {
      registrationId,
      otpRequired: true,
      ownerEmail: normalizedEmail,
      allowedOrigins: normalizedOrigins,
      provider: delivery.provider,
      expiresInSeconds: this.config.otpTtlSeconds,
      cooldownSeconds: this.config.otpResendCooldownSeconds,
    };

    if (this.config.devReturnOtp && !this.config.isProd) {
      response.devOtp = otp;
    }

    return response;
  }

  /**
   * Self-Service App Registration Step 2:
   * Verify emailed OTP -> create website-locked app -> return one-time API key.
   */
  verifyAppRegistration({ registrationId, ownerEmail, otp }) {
    let cleanedOtp;
    try {
      cleanedOtp = validateOtpCode(otp);
    } catch (err) {
      throw new HttpError(400, err.message, 'INVALID_INPUT');
    }

    let record = null;
    if (registrationId) {
      record = this.db.getPendingAppRegistrationById(String(registrationId).trim());
    } else if (ownerEmail) {
      let normalizedEmail;
      try {
        normalizedEmail = normalizeIdentifier(ownerEmail, 'email');
      } catch (err) {
        throw new HttpError(400, err.message, 'INVALID_INPUT');
      }
      record = this.db.getLatestPendingAppRegistrationByEmail(normalizedEmail);
    }

    const now = Math.floor(Date.now() / 1000);
    if (!record || record.consumed_at !== null) {
      throw new HttpError(
        400,
        'No active app registration found. Please submit the form again.',
        'OTP_NOT_FOUND'
      );
    }

    if (record.expires_at <= now) {
      this.db.consumePendingAppRegistration(record.id);
      throw new HttpError(400, 'Verification OTP has expired. Please request a new code.', 'OTP_EXPIRED');
    }

    if (record.attempts >= record.max_attempts) {
      this.db.consumePendingAppRegistration(record.id);
      throw new HttpError(
        429,
        'Maximum verification attempts exceeded. Please request a new code.',
        'OTP_LOCKED'
      );
    }

    const expectedHash = hmacHash(
      `appreg:${record.id}:${record.owner_email}:${cleanedOtp}`,
      this.config.otpSecret
    );
    if (!safeEqual(record.otp_hash, expectedHash)) {
      this.db.incrementPendingAppAttempts(record.id);
      const remainingAttempts = Math.max(0, record.max_attempts - (record.attempts + 1));
      if (remainingAttempts === 0) {
        this.db.consumePendingAppRegistration(record.id);
      }
      throw new HttpError(401, 'Invalid OTP code.', 'INVALID_OTP', { remainingAttempts });
    }

    this.db.consumePendingAppRegistration(record.id);

    const allowedOrigins = JSON.parse(record.allowed_origins || '[]');
    return this.registerApp({
      name: record.name,
      ownerName: record.owner_name,
      ownerEmail: record.owner_email,
      websiteUrl: record.website_url,
      allowedOrigins,
      userPool: record.user_pool,
      authMode: record.auth_mode || 'both',
      description: record.description,
      dailyOtpLimit: this.config.defaultAppDailyOtpLimit,
    });
  }

  listApps() {
    return this.db.listApps();
  }

  getUsageDashboard({ appId = null, email = null } = {}) {
    const providerQuota = (p) => (p === 'brevo' ? 300 : p === 'gmail' || p === 'smtp' ? 500 : 500);
    const primary = this.config.providers.email;
    const fallback = String(this.config.providers.emailFallback || '').trim().toLowerCase();
    const dailyLimit =
      fallback && fallback !== primary
        ? providerQuota(primary) + providerQuota(fallback)
        : providerQuota(primary);
    const providerLabel = fallback && fallback !== primary ? `${primary} -> ${fallback} (fallback)` : primary;

    return {
      provider: providerLabel,
      smsProvider: this.config.providers.sms,
      whatsappProvider: this.config.providers.whatsapp,
      ...this.db.getUsageDashboard({ dailyLimit, appId, email }),
    };
  }

  listUsers(limit = 100) {
    return this.db.listUsers(limit);
  }

  deleteUser(userId) {
    if (!userId || typeof userId !== 'string') {
      throw new HttpError(400, 'User ID is required', 'INVALID_INPUT');
    }
    const deleted = this.db.deleteUserById(userId);
    if (!deleted) {
      throw new HttpError(404, 'User not found', 'USER_NOT_FOUND');
    }
    return { deleted: true, userId };
  }

  resolveAppByApiKey(apiKey) {
    if (!apiKey || typeof apiKey !== 'string') {
      throw new HttpError(401, 'Missing X-App-Key header', 'MISSING_APP_KEY');
    }
    const apiKeyHash = hmacHash(apiKey.trim(), this.config.otpSecret);
    const app = this.db.getAppByApiKeyHash(apiKeyHash);
    if (!app) {
      throw new HttpError(401, 'Invalid app API key', 'INVALID_APP_KEY');
    }
    return app;
  }

  // --- Internal OTP Helpers (shared by passwordless, signup, 2FA signin, password reset) ---

  async _issueAndSendOtp({ app, identifier, channel = 'email', purpose = 'login', ipAddress }) {
    // 0a. Paid SMS / WhatsApp OTP gate: must be activated AND have credits > 0
    if (channel === 'sms') {
      const freshApp = this.db.getAppById(app.id) || app;
      if (!freshApp.smsEnabled) {
        throw new HttpError(
          403,
          `SMS OTP is not activated for app "${freshApp.name}". Contact the administrator to enable & refill SMS credits.`,
          'SMS_NOT_ENABLED'
        );
      }
      if (freshApp.smsCredits <= 0) {
        throw new HttpError(
          402,
          `SMS credit balance is 0 for app "${freshApp.name}". Please refill SMS credits to continue sending SMS OTPs.`,
          'INSUFFICIENT_SMS_CREDITS',
          { smsCreditsRemaining: 0 }
        );
      }
    }

    if (channel === 'whatsapp') {
      const freshApp = this.db.getAppById(app.id) || app;
      if (!freshApp.whatsappEnabled) {
        throw new HttpError(
          403,
          `WhatsApp OTP is not activated for app "${freshApp.name}". Contact the administrator to enable & refill WhatsApp credits.`,
          'WHATSAPP_NOT_ENABLED'
        );
      }
      if (freshApp.whatsappCredits <= 0) {
        throw new HttpError(
          402,
          `WhatsApp credit balance is 0 for app "${freshApp.name}". Please refill WhatsApp credits to continue sending WhatsApp OTPs.`,
          'INSUFFICIENT_WHATSAPP_CREDITS',
          { whatsappCreditsRemaining: 0 }
        );
      }
    }

    // 0b. Per-App daily OTP quota check (0 = unlimited)
    if (app.dailyOtpLimit > 0) {
      const usedToday = this.db.countAppOtpsToday(app.id);
      if (usedToday >= app.dailyOtpLimit) {
        throw new HttpError(
          429,
          `Daily OTP limit (${app.dailyOtpLimit}/day) reached for app "${app.name}". Please try again tomorrow or contact the administrator.`,
          'APP_DAILY_LIMIT_REACHED',
          { dailyOtpLimit: app.dailyOtpLimit, usedToday }
        );
      }
    }

    // 1. Per-IP rate limit
    const ipLimit = this.rateLimiter.consume(
      `otp:ip:${ipAddress}`,
      this.config.rateLimitIpMax,
      this.config.rateLimitIpWindowSeconds
    );
    if (!ipLimit.allowed) {
      throw new HttpError(
        429,
        `Too many requests from this IP. Retry in ${ipLimit.retryAfterSeconds}s.`,
        'RATE_LIMITED',
        { retryAfterSeconds: ipLimit.retryAfterSeconds }
      );
    }

    // 2. Per-identifier rate limit
    const idLimit = this.rateLimiter.consume(
      `otp:id:${app.userPool}:${channel}:${purpose}:${identifier}`,
      this.config.rateLimitIdentifierMax,
      this.config.rateLimitIdentifierWindowSeconds
    );
    if (!idLimit.allowed) {
      throw new HttpError(
        429,
        `Too many OTP requests for this ${channel}. Retry in ${idLimit.retryAfterSeconds}s.`,
        'RATE_LIMITED',
        { retryAfterSeconds: idLimit.retryAfterSeconds }
      );
    }

    // 3. Resend cooldown check
    const now = Math.floor(Date.now() / 1000);
    const latest = this.db.getLatestOtp(app.userPool, identifier, channel, purpose);
    if (latest && now - latest.created_at < this.config.otpResendCooldownSeconds) {
      const wait = this.config.otpResendCooldownSeconds - (now - latest.created_at);
      throw new HttpError(
        429,
        `Please wait ${wait}s before requesting a new code.`,
        'OTP_COOLDOWN',
        { retryAfterSeconds: wait }
      );
    }

    // 4. Generate & store hashed OTP (invalidating previous unused ones for same purpose)
    const otp = generateOtp(6);
    const codeHash = hmacHash(
      `${app.userPool}:${channel}:${purpose}:${identifier}:${otp}`,
      this.config.otpSecret
    );
    const expiresAt = now + this.config.otpTtlSeconds;

    this.db.invalidatePendingOtps(app.userPool, identifier, channel, purpose);
    this.db.createOtp({
      id: generateId('otp'),
      appId: app.id,
      userPool: app.userPool,
      identifier,
      channel,
      purpose,
      codeHash,
      maxAttempts: this.config.otpMaxAttempts,
      expiresAt,
    });

    // 5. Deliver via configured provider
    const provider = this.providers[channel];
    if (!provider) {
      throw new HttpError(500, `No delivery provider configured for ${channel}`, 'PROVIDER_MISSING');
    }

    let delivery;
    try {
      delivery = await provider.send({
        to: identifier,
        channel,
        otp,
        purpose,
        appName: app.name,
        ttlSeconds: this.config.otpTtlSeconds,
      });
    } catch (err) {
      console.error(`[OTP-AUTH] Delivery failed via ${provider.name}:`, err.message);
      throw new HttpError(
        502,
        `Failed to deliver OTP via ${provider.name}. Check server mail configuration.`,
        'DELIVERY_FAILED'
      );
    }

    let smsCreditsRemaining;
    let whatsappCreditsRemaining;
    if (channel === 'sms') {
      const deduction = this.db.deductAppSmsCredit({
        ledgerId: generateId('sms'),
        appId: app.id,
        reason: `sms_otp:${purpose}`,
      });
      smsCreditsRemaining = deduction.remainingCredits;
    } else if (channel === 'whatsapp') {
      const deduction = this.db.deductAppWhatsappCredit({
        ledgerId: generateId('wa'),
        appId: app.id,
        reason: `whatsapp_otp:${purpose}`,
      });
      whatsappCreditsRemaining = deduction.remainingCredits;
    }

    const response = {
      sent: true,
      channel,
      purpose,
      identifier,
      provider: delivery.provider,
      expiresInSeconds: this.config.otpTtlSeconds,
      cooldownSeconds: this.config.otpResendCooldownSeconds,
      ...(smsCreditsRemaining !== undefined ? { smsCreditsRemaining } : {}),
      ...(whatsappCreditsRemaining !== undefined ? { whatsappCreditsRemaining } : {}),
    };

    if (this.config.devReturnOtp && !this.config.isProd) {
      response.devOtp = otp;
    }

    return response;
  }

  _consumeAndValidateOtp({ app, identifier, channel = 'email', purpose = 'login', otp }) {
    let cleanedOtp;
    try {
      cleanedOtp = validateOtpCode(otp);
    } catch (err) {
      throw new HttpError(400, err.message, 'INVALID_INPUT');
    }

    const record = this.db.getLatestOtp(app.userPool, identifier, channel, purpose);
    const now = Math.floor(Date.now() / 1000);

    if (!record || record.consumed_at !== null) {
      throw new HttpError(400, 'No active OTP found. Please request a new code.', 'OTP_NOT_FOUND');
    }

    if (record.expires_at <= now) {
      this.db.consumeOtp(record.id);
      throw new HttpError(400, 'OTP has expired. Please request a new code.', 'OTP_EXPIRED');
    }

    if (record.attempts >= record.max_attempts) {
      this.db.consumeOtp(record.id);
      throw new HttpError(
        429,
        'Maximum verification attempts exceeded. Please request a new code.',
        'OTP_LOCKED'
      );
    }

    const expectedHash = hmacHash(
      `${app.userPool}:${channel}:${purpose}:${identifier}:${cleanedOtp}`,
      this.config.otpSecret
    );

    if (!safeEqual(record.code_hash, expectedHash)) {
      this.db.incrementOtpAttempts(record.id);
      const remainingAttempts = Math.max(0, record.max_attempts - (record.attempts + 1));
      if (remainingAttempts === 0) {
        this.db.consumeOtp(record.id);
      }
      throw new HttpError(401, 'Invalid OTP code.', 'INVALID_OTP', { remainingAttempts });
    }

    // Valid OTP — consume immediately (single-use)
    this.db.consumeOtp(record.id);
  }

  // --- Passwordless OTP Flow ---

  async requestOtp({ app, identifier, channel = 'email', ipAddress }) {
    const mode = app.authMode || 'both';
    if (mode === 'password_only') {
      throw new HttpError(
        403,
        `App "${app.name}" is configured for Password-only sign-in. OTP login is disabled.`,
        'AUTH_METHOD_DISABLED'
      );
    }
    if (mode === 'both') {
      throw new HttpError(
        403,
        `App "${app.name}" requires both Password and OTP. Please sign in with your password first.`,
        'AUTH_METHOD_DISABLED'
      );
    }

    let normalized;
    try {
      normalized = normalizeIdentifier(identifier, channel);
    } catch (err) {
      throw new HttpError(400, err.message, 'INVALID_IDENTIFIER');
    }

    return this._issueAndSendOtp({
      app,
      identifier: normalized,
      channel,
      purpose: 'login',
      ipAddress,
    });
  }

  verifyOtp({ app, identifier, channel = 'email', otp, ipAddress, userAgent }) {
    const mode = app.authMode || 'both';
    if (mode === 'password_only' || mode === 'both') {
      throw new HttpError(
        403,
        `Passwordless OTP login is disabled for app "${app.name}" (mode: ${mode}).`,
        'AUTH_METHOD_DISABLED'
      );
    }

    let normalized;
    try {
      normalized = normalizeIdentifier(identifier, channel);
    } catch (err) {
      throw new HttpError(400, err.message, 'INVALID_INPUT');
    }

    this._consumeAndValidateOtp({
      app,
      identifier: normalized,
      channel,
      purpose: 'login',
      otp,
    });

    const { user, isNewUser } = this.db.upsertVerifiedUser({
      id: generateId('usr'),
      userPool: app.userPool,
      channel,
      identifier: normalized,
    });

    const tokens = this._issueTokens({ user, app, ipAddress, userAgent });

    return {
      isNewUser,
      user,
      ...tokens,
    };
  }

  // --- Email + Password + Email OTP (2-Step Auth) ---

  async signUp({ app, email, password, username, phone, name, ipAddress, userAgent }) {
    const mode = app.authMode || 'both';
    if (mode === 'otp_only') {
      throw new HttpError(
        403,
        `App "${app.name}" uses OTP-only login (no password needed). Please sign in directly with Email OTP.`,
        'AUTH_METHOD_DISABLED'
      );
    }

    let normalizedEmail;
    let normalizedUsername = null;
    let normalizedPhone = null;

    try {
      normalizedEmail = normalizeIdentifier(email, 'email');
      validatePassword(password);
      normalizedUsername = normalizeUsername(username);
      if (phone !== undefined && phone !== null && String(phone).trim() !== '') {
        normalizedPhone = normalizeIdentifier(phone, 'sms');
      }
    } catch (err) {
      throw new HttpError(400, err.message, 'INVALID_INPUT');
    }

    const existingEmailRow = this.db.findUserRowByEmail(app.userPool, normalizedEmail);
    if (existingEmailRow && existingEmailRow.email_verified && existingEmailRow.password_hash) {
      throw new HttpError(
        409,
        'An account with this email already exists. Please sign in.',
        'EMAIL_ALREADY_EXISTS'
      );
    }

    if (normalizedUsername) {
      const existingUsername = this.db.findUserByUsername(app.userPool, normalizedUsername);
      if (existingUsername && existingUsername.id !== existingEmailRow?.id) {
        throw new HttpError(409, 'This username is already taken.', 'USERNAME_ALREADY_EXISTS');
      }
    }

    if (normalizedPhone) {
      const existingPhone = this.db.findUserByIdentifier(app.userPool, 'sms', normalizedPhone);
      if (existingPhone && existingPhone.id !== existingEmailRow?.id) {
        throw new HttpError(
          409,
          'An account with this phone number already exists.',
          'PHONE_ALREADY_EXISTS'
        );
      }
    }

    const passwordHash = hashPassword(password);
    const metadata = name && String(name).trim() ? { name: String(name).trim() } : {};

    let createdUser;
    if (existingEmailRow) {
      // Allow re-attempting unverified signup or adding a password to an OTP-only user
      createdUser = this.db.updateUnverifiedPasswordUser({
        userId: existingEmailRow.id,
        username: normalizedUsername,
        phone: normalizedPhone,
        passwordHash,
        metadata: Object.keys(metadata).length
          ? { ...JSON.parse(existingEmailRow.metadata || '{}'), ...metadata }
          : null,
      });
    } else {
      createdUser = this.db.createPasswordUser({
        id: generateId('usr'),
        userPool: app.userPool,
        email: normalizedEmail,
        username: normalizedUsername,
        phone: normalizedPhone,
        passwordHash,
        metadata,
      });
    }

    // In password_only mode, skip Email OTP completely (0 emails sent) and log in immediately
    if (mode === 'password_only') {
      const user = this.db.markEmailVerifiedAndLogin(createdUser.id);
      const tokens = this._issueTokens({ user, app, ipAddress, userAgent });
      const deviceToken = this._issueTrustedDevice({ user, app, ipAddress, userAgent });
      return {
        otpRequired: false,
        authMode: mode,
        isNewUser: true,
        user,
        ...tokens,
        deviceToken,
      };
    }

    const otpResult = await this._issueAndSendOtp({
      app,
      identifier: normalizedEmail,
      channel: 'email',
      purpose: 'signup',
      ipAddress,
    });

    return {
      otpRequired: true,
      email: normalizedEmail,
      ...otpResult,
    };
  }

  verifySignUp({ app, email, otp, ipAddress, userAgent }) {
    let normalizedEmail;
    try {
      normalizedEmail = normalizeIdentifier(email, 'email');
    } catch (err) {
      throw new HttpError(400, err.message, 'INVALID_INPUT');
    }

    const row = this.db.findUserRowByEmail(app.userPool, normalizedEmail);
    if (!row) {
      throw new HttpError(404, 'Account not found. Please sign up first.', 'USER_NOT_FOUND');
    }

    this._consumeAndValidateOtp({
      app,
      identifier: normalizedEmail,
      channel: 'email',
      purpose: 'signup',
      otp,
    });

    const user = this.db.markEmailVerifiedAndLogin(row.id);
    const tokens = this._issueTokens({ user, app, ipAddress, userAgent });
    const deviceToken = this._issueTrustedDevice({ user, app, ipAddress, userAgent });

    return {
      isNewUser: true,
      user,
      ...tokens,
      deviceToken,
    };
  }

  /**
   * Step 1 of Sign-In: Verify email (or username) + password.
   * - If a valid trusted deviceToken for this device/session is provided -> skip OTP & log in directly!
   * - Otherwise (new device / browser or PC restarted / expired) -> email 6-digit OTP.
   */
  async signIn({ app, email, identifier, password, deviceToken, ipAddress, userAgent }) {
    const mode = app.authMode || 'both';
    if (mode === 'otp_only') {
      throw new HttpError(
        403,
        `App "${app.name}" is configured for OTP-only sign-in. Please sign in using Email OTP.`,
        'AUTH_METHOD_DISABLED'
      );
    }

    const rawLogin = String(email || identifier || '').trim();
    if (!rawLogin || !password) {
      throw new HttpError(400, 'Email (or username) and password are required', 'INVALID_INPUT');
    }

    // Rate-limit password sign-in attempts per IP
    const ipLimit = this.rateLimiter.consume(
      `signin:ip:${ipAddress}`,
      this.config.rateLimitIpMax,
      this.config.rateLimitIpWindowSeconds
    );
    if (!ipLimit.allowed) {
      throw new HttpError(
        429,
        `Too many sign-in attempts. Retry in ${ipLimit.retryAfterSeconds}s.`,
        'RATE_LIMITED',
        { retryAfterSeconds: ipLimit.retryAfterSeconds }
      );
    }

    let userRow = null;
    if (rawLogin.includes('@')) {
      try {
        const normalizedEmail = normalizeIdentifier(rawLogin, 'email');
        userRow = this.db.findUserRowByEmail(app.userPool, normalizedEmail);
      } catch {
        throw new HttpError(401, 'Invalid email or password', 'INVALID_CREDENTIALS');
      }
    } else {
      const normalizedUsername = rawLogin.toLowerCase();
      const user = this.db.findUserByUsername(app.userPool, normalizedUsername);
      if (user) {
        userRow = this.db.getUserRowById(user.id);
      }
    }

    if (!userRow || !userRow.password_hash || !verifyPassword(password, userRow.password_hash)) {
      throw new HttpError(401, 'Invalid email or password', 'INVALID_CREDENTIALS');
    }

    // Password-only or Either mode: password alone completes sign-in immediately (0 OTPs spent)
    if (mode === 'password_only' || mode === 'either') {
      const user = this.db.markEmailVerifiedAndLogin(userRow.id);
      const tokens = this._issueTokens({ user, app, ipAddress, userAgent });
      const newDeviceToken = deviceToken || this._issueTrustedDevice({ user, app, ipAddress, userAgent });
      return {
        otpRequired: false,
        authMode: mode,
        trustedDevice: false,
        user,
        ...tokens,
        deviceToken: newDeviceToken,
      };
    }

    // Both mode — Trusted Device check: skip Email OTP if same verified device/session
    if (deviceToken && this._isValidTrustedDevice({ deviceToken, userId: userRow.id, appId: app.id })) {
      const user = this.db.markEmailVerifiedAndLogin(userRow.id);
      const tokens = this._issueTokens({ user, app, ipAddress, userAgent });
      return {
        otpRequired: false,
        trustedDevice: true,
        user,
        ...tokens,
        deviceToken,
      };
    }

    if (!userRow.email) {
      throw new HttpError(
        400,
        'This account does not have an email address configured for OTP verification.',
        'EMAIL_MISSING'
      );
    }

    const otpResult = await this._issueAndSendOtp({
      app,
      identifier: userRow.email,
      channel: 'email',
      purpose: 'signin_2fa',
      ipAddress,
    });

    return {
      otpRequired: true,
      email: userRow.email,
      maskedEmail: maskEmail(userRow.email),
      ...otpResult,
    };
  }

  /**
   * Step 2 of 2-step Sign-In: Verify the emailed OTP and issue JWT + refresh token + trusted deviceToken.
   */
  verifySignIn({ app, email, otp, ipAddress, userAgent }) {
    let normalizedEmail;
    try {
      normalizedEmail = normalizeIdentifier(email, 'email');
    } catch (err) {
      throw new HttpError(400, err.message, 'INVALID_INPUT');
    }

    const row = this.db.findUserRowByEmail(app.userPool, normalizedEmail);
    if (!row) {
      throw new HttpError(404, 'Account not found.', 'USER_NOT_FOUND');
    }

    this._consumeAndValidateOtp({
      app,
      identifier: normalizedEmail,
      channel: 'email',
      purpose: 'signin_2fa',
      otp,
    });

    const user = this.db.markEmailVerifiedAndLogin(row.id);
    const tokens = this._issueTokens({ user, app, ipAddress, userAgent });
    const deviceToken = this._issueTrustedDevice({ user, app, ipAddress, userAgent });

    return {
      user,
      ...tokens,
      deviceToken,
    };
  }

  _issueTrustedDevice({ user, app, ipAddress, userAgent }) {
    const deviceToken = `dev_${generateRandomToken(32)}`;
    const tokenHash = hmacHash(deviceToken, this.config.jwtSecret);
    const now = Math.floor(Date.now() / 1000);
    this.db.createTrustedDevice({
      id: generateId('dev'),
      userId: user.id,
      appId: app.id,
      tokenHash,
      expiresAt: now + this.config.deviceTrustTtlSeconds,
      userAgent,
      ipAddress,
    });
    return deviceToken;
  }

  _isValidTrustedDevice({ deviceToken, userId, appId }) {
    if (!deviceToken || typeof deviceToken !== 'string') return false;
    const tokenHash = hmacHash(deviceToken.trim(), this.config.jwtSecret);
    const record = this.db.getTrustedDeviceByHash(tokenHash);
    const now = Math.floor(Date.now() / 1000);
    if (
      !record ||
      record.revoked_at !== null ||
      record.expires_at <= now ||
      record.user_id !== userId ||
      record.app_id !== appId
    ) {
      return false;
    }
    this.db.touchTrustedDevice(record.id);
    return true;
  }

  // --- Forgot Password & Reset Password ---

  async forgotPassword({ app, email, ipAddress }) {
    let normalizedEmail;
    try {
      normalizedEmail = normalizeIdentifier(email, 'email');
    } catch (err) {
      throw new HttpError(400, err.message, 'INVALID_IDENTIFIER');
    }

    const row = this.db.findUserRowByEmail(app.userPool, normalizedEmail);
    if (!row) {
      // Do not leak whether an email exists; return generic success response
      return {
        sent: true,
        channel: 'email',
        purpose: 'password_reset',
        identifier: normalizedEmail,
        message: 'If an account exists for this email, a password reset OTP has been sent.',
      };
    }

    const otpResult = await this._issueAndSendOtp({
      app,
      identifier: normalizedEmail,
      channel: 'email',
      purpose: 'password_reset',
      ipAddress,
    });

    return {
      ...otpResult,
      message: 'If an account exists for this email, a password reset OTP has been sent.',
    };
  }

  resetPassword({ app, email, otp, newPassword }) {
    let normalizedEmail;
    try {
      normalizedEmail = normalizeIdentifier(email, 'email');
      validatePassword(newPassword);
    } catch (err) {
      throw new HttpError(400, err.message, 'INVALID_INPUT');
    }

    const row = this.db.findUserRowByEmail(app.userPool, normalizedEmail);
    if (!row) {
      throw new HttpError(400, 'Invalid or expired reset code.', 'OTP_NOT_FOUND');
    }

    this._consumeAndValidateOtp({
      app,
      identifier: normalizedEmail,
      channel: 'email',
      purpose: 'password_reset',
      otp,
    });

    const passwordHash = hashPassword(newPassword);
    this.db.setUserPassword(row.id, passwordHash);
    this.db.markEmailVerifiedAndLogin(row.id);
    // Revoke all existing sessions & trusted devices so stolen tokens cannot persist after password reset
    this.db.revokeAllUserRefreshTokens(row.id);
    this.db.revokeAllUserTrustedDevices(row.id);

    return {
      passwordReset: true,
      message: 'Password updated successfully. Please sign in with your new password.',
    };
  }

  changePassword({ userId, currentPassword, newPassword }) {
    try {
      validatePassword(newPassword);
    } catch (err) {
      throw new HttpError(400, err.message, 'INVALID_INPUT');
    }

    const row = this.db.getUserRowById(userId);
    if (!row) {
      throw new HttpError(404, 'User not found', 'USER_NOT_FOUND');
    }

    if (row.password_hash) {
      if (!currentPassword || !verifyPassword(currentPassword, row.password_hash)) {
        throw new HttpError(401, 'Current password is incorrect', 'INVALID_CREDENTIALS');
      }
    }

    const passwordHash = hashPassword(newPassword);
    const updated = this.db.setUserPassword(row.id, passwordHash);
    this.db.revokeAllUserRefreshTokens(row.id);
    this.db.revokeAllUserTrustedDevices(row.id);

    return {
      passwordChanged: true,
      user: updated,
    };
  }

  // --- Forgot Email (Account Recovery) ---

  async forgotEmail({ app, username, phone, query, ipAddress }) {
    const ipLimit = this.rateLimiter.consume(
      `forgot-email:ip:${ipAddress}`,
      this.config.rateLimitIpMax,
      this.config.rateLimitIpWindowSeconds
    );
    if (!ipLimit.allowed) {
      throw new HttpError(
        429,
        `Too many recovery requests. Retry in ${ipLimit.retryAfterSeconds}s.`,
        'RATE_LIMITED',
        { retryAfterSeconds: ipLimit.retryAfterSeconds }
      );
    }

    let user = null;
    const rawUsername = username || (query && !String(query).trim().startsWith('+') ? query : null);
    const rawPhone = phone || (query && String(query).trim().startsWith('+') ? query : null);

    if (!rawUsername && !rawPhone) {
      throw new HttpError(
        400,
        'Provide your username or phone number (E.164 format) to recover your email.',
        'INVALID_INPUT'
      );
    }

    if (rawUsername) {
      try {
        const normUser = normalizeUsername(rawUsername);
        if (normUser) {
          user = this.db.findUserByUsername(app.userPool, normUser);
        }
      } catch (err) {
        throw new HttpError(400, err.message, 'INVALID_INPUT');
      }
    }

    if (!user && rawPhone) {
      try {
        const normPhone = normalizeIdentifier(rawPhone, 'sms');
        user = this.db.findUserByIdentifier(app.userPool, 'sms', normPhone);
      } catch (err) {
        throw new HttpError(400, err.message, 'INVALID_INPUT');
      }
    }

    if (!user || !user.email) {
      return {
        found: false,
        message: 'No account with an email address was found for that username or phone number.',
      };
    }

    const maskedEmail = maskEmail(user.email);
    let reminderSent = false;
    const emailProvider = this.providers.email;
    if (emailProvider) {
      try {
        await emailProvider.send({
          to: user.email,
          channel: 'email',
          appName: app.name,
          purpose: 'email_reminder',
          customSubject: `Your ${app.name} account email reminder`,
          customHtml: `
            <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; max-width: 480px; margin: 0 auto; padding: 24px;">
              <h2 style="margin: 0 0 12px; color: #111827;">Account Email Reminder</h2>
              <p style="color: #4b5563; line-height: 1.5;">You requested a reminder for your <strong>${app.name}</strong> login email.</p>
              <p style="color: #111827; font-size: 16px; font-weight: 600;">${user.email}</p>
              <p style="color: #6b7280; font-size: 13px;">If you did not request this reminder, you can safely ignore this email.</p>
            </div>
          `.trim(),
        });
        reminderSent = true;
      } catch {
        // Still return masked hint even if reminder delivery fails
      }
    }

    return {
      found: true,
      maskedEmail,
      reminderSent,
      message: `Account found! Your sign-in email is ${maskedEmail}. A reminder has also been sent to your inbox.`,
    };
  }

  // --- Sessions & Tokens ---

  _issueTokens({ user, app, ipAddress, userAgent }) {
    const accessToken = signJwt(
      {
        sub: user.id,
        appId: app.id,
        pool: user.userPool,
        email: user.email,
        phone: user.phone,
      },
      this.config.jwtSecret,
      this.config.accessTokenTtlSeconds
    );

    const refreshToken = `rt_${generateRandomToken(36)}`;
    const tokenHash = hmacHash(refreshToken, this.config.jwtSecret);
    const now = Math.floor(Date.now() / 1000);

    this.db.createRefreshToken({
      id: generateId('ses'),
      userId: user.id,
      appId: app.id,
      tokenHash,
      expiresAt: now + this.config.refreshTokenTtlSeconds,
      userAgent,
      ipAddress,
    });

    return {
      tokenType: 'Bearer',
      accessToken,
      expiresIn: this.config.accessTokenTtlSeconds,
      refreshToken,
      refreshExpiresIn: this.config.refreshTokenTtlSeconds,
    };
  }

  refreshSession({ app, refreshToken, ipAddress, userAgent }) {
    if (!refreshToken || typeof refreshToken !== 'string') {
      throw new HttpError(400, 'refreshToken is required', 'MISSING_REFRESH_TOKEN');
    }

    const tokenHash = hmacHash(refreshToken, this.config.jwtSecret);
    const session = this.db.getRefreshTokenByHash(tokenHash);
    const now = Math.floor(Date.now() / 1000);

    if (!session || session.revoked_at !== null || session.expires_at <= now) {
      throw new HttpError(401, 'Invalid or expired refresh token', 'INVALID_REFRESH_TOKEN');
    }

    if (session.app_id !== app.id) {
      throw new HttpError(403, 'Refresh token does not belong to this app', 'APP_MISMATCH');
    }

    const user = this.db.getUserById(session.user_id);
    if (!user) {
      throw new HttpError(401, 'User no longer exists', 'USER_NOT_FOUND');
    }

    // Rotate refresh token (revoke old, issue new pair)
    this.db.revokeRefreshToken(session.id);
    const tokens = this._issueTokens({ user, app, ipAddress, userAgent });

    return { user, ...tokens };
  }

  logout({ refreshToken, userId, allDevices = false }) {
    if (allDevices && userId) {
      this.db.revokeAllUserRefreshTokens(userId);
      this.db.revokeAllUserTrustedDevices(userId);
      return { loggedOut: true, allDevices: true };
    }

    if (refreshToken && typeof refreshToken === 'string') {
      const tokenHash = hmacHash(refreshToken, this.config.jwtSecret);
      const session = this.db.getRefreshTokenByHash(tokenHash);
      if (session && session.revoked_at === null) {
        this.db.revokeRefreshToken(session.id);
      }
    }

    return { loggedOut: true, allDevices: false };
  }

  verifyAccessToken(token) {
    try {
      const payload = verifyJwt(token, this.config.jwtSecret);
      const user = this.db.getUserById(payload.sub);
      if (!user) {
        throw new HttpError(401, 'User not found', 'USER_NOT_FOUND');
      }
      return { payload, user };
    } catch (err) {
      if (err instanceof HttpError) throw err;
      throw new HttpError(401, err.message, 'INVALID_TOKEN');
    }
  }

  updateUserProfile(userId, metadata) {
    if (!metadata || typeof metadata !== 'object' || Array.isArray(metadata)) {
      throw new HttpError(400, 'metadata must be a JSON object', 'INVALID_METADATA');
    }
    const existing = this.db.getUserById(userId);
    if (!existing) {
      throw new HttpError(404, 'User not found', 'USER_NOT_FOUND');
    }
    return this.db.updateUserMetadata(userId, { ...existing.metadata, ...metadata });
  }
}
