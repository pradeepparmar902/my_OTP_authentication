import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

export class AuthDatabase {
  constructor(dbPath) {
    if (dbPath !== ':memory:') {
      const dir = path.dirname(path.resolve(dbPath));
      fs.mkdirSync(dir, { recursive: true });
    }
    this.db = new DatabaseSync(dbPath);
    this.db.exec('PRAGMA journal_mode = WAL;');
    this.db.exec('PRAGMA foreign_keys = ON;');
    this.migrate();
  }

  migrate() {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS apps (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        api_key_hash TEXT NOT NULL UNIQUE,
        user_pool TEXT NOT NULL DEFAULT 'shared',
        allowed_origins TEXT NOT NULL DEFAULT '["*"]',
        owner_name TEXT,
        owner_email TEXT,
        website_url TEXT,
        description TEXT,
        status TEXT NOT NULL DEFAULT 'active',
        daily_otp_limit INTEGER NOT NULL DEFAULT 0,
        auth_mode TEXT NOT NULL DEFAULT 'both',
        sms_enabled INTEGER NOT NULL DEFAULT 0,
        sms_credits INTEGER NOT NULL DEFAULT 0,
        whatsapp_enabled INTEGER NOT NULL DEFAULT 0,
        whatsapp_credits INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS sms_credit_ledger (
        id TEXT PRIMARY KEY,
        app_id TEXT NOT NULL,
        delta INTEGER NOT NULL,
        balance_after INTEGER NOT NULL,
        reason TEXT,
        created_at INTEGER NOT NULL,
        FOREIGN KEY (app_id) REFERENCES apps(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS whatsapp_credit_ledger (
        id TEXT PRIMARY KEY,
        app_id TEXT NOT NULL,
        delta INTEGER NOT NULL,
        balance_after INTEGER NOT NULL,
        reason TEXT,
        created_at INTEGER NOT NULL,
        FOREIGN KEY (app_id) REFERENCES apps(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS trusted_devices (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        app_id TEXT NOT NULL,
        token_hash TEXT NOT NULL UNIQUE,
        user_agent TEXT,
        ip_address TEXT,
        expires_at INTEGER NOT NULL,
        revoked_at INTEGER,
        created_at INTEGER NOT NULL,
        last_used_at INTEGER,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
        FOREIGN KEY (app_id) REFERENCES apps(id) ON DELETE CASCADE
      );

      CREATE INDEX IF NOT EXISTS idx_trusted_devices_user
        ON trusted_devices(user_id, app_id, revoked_at);

      CREATE TABLE IF NOT EXISTS pending_app_registrations (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        owner_name TEXT NOT NULL,
        owner_email TEXT NOT NULL,
        website_url TEXT NOT NULL,
        allowed_origins TEXT NOT NULL,
        user_pool TEXT NOT NULL DEFAULT 'isolated',
        auth_mode TEXT NOT NULL DEFAULT 'both',
        description TEXT,
        otp_hash TEXT NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0,
        max_attempts INTEGER NOT NULL DEFAULT 5,
        expires_at INTEGER NOT NULL,
        consumed_at INTEGER,
        created_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        user_pool TEXT NOT NULL,
        email TEXT,
        phone TEXT,
        username TEXT,
        password_hash TEXT,
        password_updated_at INTEGER,
        email_verified INTEGER NOT NULL DEFAULT 0,
        phone_verified INTEGER NOT NULL DEFAULT 0,
        metadata TEXT NOT NULL DEFAULT '{}',
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        last_login_at INTEGER,
        UNIQUE(user_pool, email),
        UNIQUE(user_pool, phone)
      );

      CREATE TABLE IF NOT EXISTS otp_codes (
        id TEXT PRIMARY KEY,
        app_id TEXT NOT NULL,
        user_pool TEXT NOT NULL,
        identifier TEXT NOT NULL,
        channel TEXT NOT NULL,
        purpose TEXT NOT NULL DEFAULT 'login',
        code_hash TEXT NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0,
        max_attempts INTEGER NOT NULL DEFAULT 5,
        expires_at INTEGER NOT NULL,
        consumed_at INTEGER,
        created_at INTEGER NOT NULL,
        FOREIGN KEY (app_id) REFERENCES apps(id) ON DELETE CASCADE
      );

      CREATE INDEX IF NOT EXISTS idx_otp_lookup
        ON otp_codes(user_pool, identifier, channel, created_at DESC);

      CREATE TABLE IF NOT EXISTS refresh_tokens (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        app_id TEXT NOT NULL,
        token_hash TEXT NOT NULL UNIQUE,
        expires_at INTEGER NOT NULL,
        revoked_at INTEGER,
        created_at INTEGER NOT NULL,
        user_agent TEXT,
        ip_address TEXT,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
        FOREIGN KEY (app_id) REFERENCES apps(id) ON DELETE CASCADE
      );

      CREATE INDEX IF NOT EXISTS idx_refresh_user
        ON refresh_tokens(user_id, revoked_at);
    `);

    // Safe additive migrations for existing SQLite databases
    this._ensureColumn('apps', 'owner_name', 'TEXT');
    this._ensureColumn('apps', 'owner_email', 'TEXT');
    this._ensureColumn('apps', 'website_url', 'TEXT');
    this._ensureColumn('apps', 'description', 'TEXT');
    this._ensureColumn('apps', 'status', "TEXT NOT NULL DEFAULT 'active'");
    this._ensureColumn('apps', 'daily_otp_limit', 'INTEGER NOT NULL DEFAULT 0');
    this._ensureColumn('apps', 'auth_mode', "TEXT NOT NULL DEFAULT 'both'");
    this._ensureColumn('apps', 'sms_enabled', 'INTEGER NOT NULL DEFAULT 0');
    this._ensureColumn('apps', 'sms_credits', 'INTEGER NOT NULL DEFAULT 0');
    this._ensureColumn('apps', 'whatsapp_enabled', 'INTEGER NOT NULL DEFAULT 0');
    this._ensureColumn('apps', 'whatsapp_credits', 'INTEGER NOT NULL DEFAULT 0');
    this._ensureColumn('pending_app_registrations', 'auth_mode', "TEXT NOT NULL DEFAULT 'both'");
    this._ensureColumn('users', 'username', 'TEXT');
    this._ensureColumn('users', 'password_hash', 'TEXT');
    this._ensureColumn('users', 'password_updated_at', 'INTEGER');
    this._ensureColumn('otp_codes', 'purpose', "TEXT NOT NULL DEFAULT 'login'");

    this.db.exec(`
      CREATE UNIQUE INDEX IF NOT EXISTS idx_users_pool_username
        ON users(user_pool, username) WHERE username IS NOT NULL;
      CREATE INDEX IF NOT EXISTS idx_otp_purpose_lookup
        ON otp_codes(user_pool, identifier, channel, purpose, created_at DESC);
    `);
  }

  _ensureColumn(table, column, definition) {
    const cols = this.db.prepare(`PRAGMA table_info(${table})`).all();
    if (!cols.some((c) => c.name === column)) {
      this.db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`);
    }
  }

  close() {
    this.db.close();
  }

  // --- Apps ---

  createApp({
    id,
    name,
    apiKeyHash,
    userPool = 'shared',
    allowedOrigins = ['*'],
    ownerName = null,
    ownerEmail = null,
    websiteUrl = null,
    description = null,
    status = 'active',
    dailyOtpLimit = 0,
    authMode = 'both',
    smsEnabled = false,
    smsCredits = 0,
    whatsappEnabled = false,
    whatsappCredits = 0,
  }) {
    const now = Math.floor(Date.now() / 1000);
    const stmt = this.db.prepare(`
      INSERT INTO apps (id, name, api_key_hash, user_pool, allowed_origins, owner_name, owner_email, website_url, description, status, daily_otp_limit, auth_mode, sms_enabled, sms_credits, whatsapp_enabled, whatsapp_credits, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    stmt.run(
      id,
      name,
      apiKeyHash,
      userPool,
      JSON.stringify(allowedOrigins),
      ownerName,
      ownerEmail,
      websiteUrl,
      description,
      status,
      Number.isFinite(dailyOtpLimit) ? Math.max(0, Math.floor(dailyOtpLimit)) : 0,
      authMode || 'both',
      smsEnabled ? 1 : 0,
      Number.isFinite(smsCredits) ? Math.max(0, Math.floor(smsCredits)) : 0,
      whatsappEnabled ? 1 : 0,
      Number.isFinite(whatsappCredits) ? Math.max(0, Math.floor(whatsappCredits)) : 0,
      now
    );
    return this.getAppById(id);
  }

  updateApp(
    id,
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
    const current = this.getAppById(id);
    if (!current) return null;
    this.db
      .prepare(
        `UPDATE apps
         SET website_url = ?, allowed_origins = ?, status = ?, description = ?, daily_otp_limit = ?, auth_mode = ?, sms_enabled = ?, sms_credits = ?, whatsapp_enabled = ?, whatsapp_credits = ?
         WHERE id = ?`
      )
      .run(
        websiteUrl !== undefined ? websiteUrl : current.websiteUrl,
        JSON.stringify(allowedOrigins !== undefined ? allowedOrigins : current.allowedOrigins),
        status !== undefined ? status : current.status,
        description !== undefined ? description : current.description,
        dailyOtpLimit !== undefined
          ? Math.max(0, Math.floor(Number(dailyOtpLimit) || 0))
          : current.dailyOtpLimit,
        authMode !== undefined ? authMode : current.authMode,
        smsEnabled !== undefined ? (smsEnabled ? 1 : 0) : current.smsEnabled ? 1 : 0,
        smsCredits !== undefined
          ? Math.max(0, Math.floor(Number(smsCredits) || 0))
          : current.smsCredits,
        whatsappEnabled !== undefined
          ? whatsappEnabled
            ? 1
            : 0
          : current.whatsappEnabled
            ? 1
            : 0,
        whatsappCredits !== undefined
          ? Math.max(0, Math.floor(Number(whatsappCredits) || 0))
          : current.whatsappCredits,
        id
      );
    return this.getAppById(id);
  }

  refillAppSmsCredits({ ledgerId, appId, amount, reason = 'admin_refill', activateSms = true }) {
    const current = this.getAppById(appId);
    if (!current) return null;
    const now = Math.floor(Date.now() / 1000);
    const nextBalance = current.smsCredits + amount;
    const nextEnabled = activateSms ? 1 : current.smsEnabled ? 1 : 0;

    this.db
      .prepare('UPDATE apps SET sms_credits = ?, sms_enabled = ? WHERE id = ?')
      .run(nextBalance, nextEnabled, appId);

    this.db
      .prepare(
        `INSERT INTO sms_credit_ledger (id, app_id, delta, balance_after, reason, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`
      )
      .run(ledgerId, appId, amount, nextBalance, reason, now);

    return this.getAppById(appId);
  }

  deductAppSmsCredit({ ledgerId, appId, reason = 'sms_otp' }) {
    const result = this.db
      .prepare(
        `UPDATE apps
         SET sms_credits = sms_credits - 1
         WHERE id = ? AND sms_enabled = 1 AND sms_credits > 0`
      )
      .run(appId);

    if (result.changes === 0) {
      return { ok: false, remainingCredits: this.getAppById(appId)?.smsCredits || 0 };
    }

    const updated = this.getAppById(appId);
    const now = Math.floor(Date.now() / 1000);
    this.db
      .prepare(
        `INSERT INTO sms_credit_ledger (id, app_id, delta, balance_after, reason, created_at)
         VALUES (?, ?, -1, ?, ?, ?)`
      )
      .run(ledgerId, appId, updated.smsCredits, reason, now);

    return { ok: true, remainingCredits: updated.smsCredits };
  }

  refillAppWhatsappCredits({
    ledgerId,
    appId,
    amount,
    reason = 'admin_refill',
    activateWhatsapp = true,
  }) {
    const current = this.getAppById(appId);
    if (!current) return null;
    const now = Math.floor(Date.now() / 1000);
    const nextBalance = current.whatsappCredits + amount;
    const nextEnabled = activateWhatsapp ? 1 : current.whatsappEnabled ? 1 : 0;

    this.db
      .prepare('UPDATE apps SET whatsapp_credits = ?, whatsapp_enabled = ? WHERE id = ?')
      .run(nextBalance, nextEnabled, appId);

    this.db
      .prepare(
        `INSERT INTO whatsapp_credit_ledger (id, app_id, delta, balance_after, reason, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`
      )
      .run(ledgerId, appId, amount, nextBalance, reason, now);

    return this.getAppById(appId);
  }

  deductAppWhatsappCredit({ ledgerId, appId, reason = 'whatsapp_otp' }) {
    const result = this.db
      .prepare(
        `UPDATE apps
         SET whatsapp_credits = whatsapp_credits - 1
         WHERE id = ? AND whatsapp_enabled = 1 AND whatsapp_credits > 0`
      )
      .run(appId);

    if (result.changes === 0) {
      return { ok: false, remainingCredits: this.getAppById(appId)?.whatsappCredits || 0 };
    }

    const updated = this.getAppById(appId);
    const now = Math.floor(Date.now() / 1000);
    this.db
      .prepare(
        `INSERT INTO whatsapp_credit_ledger (id, app_id, delta, balance_after, reason, created_at)
         VALUES (?, ?, -1, ?, ?, ?)`
      )
      .run(ledgerId, appId, updated.whatsappCredits, reason, now);

    return { ok: true, remainingCredits: updated.whatsappCredits };
  }

  getAppById(id) {
    const row = this.db.prepare('SELECT * FROM apps WHERE id = ?').get(id);
    return row ? this._formatApp(row) : null;
  }

  getAppByApiKeyHash(apiKeyHash) {
    const row = this.db
      .prepare('SELECT * FROM apps WHERE api_key_hash = ?')
      .get(apiKeyHash);
    return row ? this._formatApp(row) : null;
  }

  listApps() {
    const rows = this.db.prepare('SELECT * FROM apps ORDER BY created_at DESC').all();
    return rows.map((r) => this._formatApp(r));
  }

  _formatApp(row) {
    return {
      id: row.id,
      name: row.name,
      userPool: row.user_pool,
      allowedOrigins: JSON.parse(row.allowed_origins || '["*"]'),
      ownerName: row.owner_name || null,
      ownerEmail: row.owner_email || null,
      websiteUrl: row.website_url || null,
      description: row.description || null,
      status: row.status || 'active',
      dailyOtpLimit: Number(row.daily_otp_limit || 0),
      authMode: row.auth_mode || 'both',
      smsEnabled: Boolean(row.sms_enabled),
      smsCredits: Number(row.sms_credits || 0),
      whatsappEnabled: Boolean(row.whatsapp_enabled),
      whatsappCredits: Number(row.whatsapp_credits || 0),
      createdAt: row.created_at,
    };
  }

  countAppOtpsToday(appId) {
    const now = new Date();
    const startOfToday = Math.floor(
      new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime() / 1000
    );
    const row = this.db
      .prepare('SELECT COUNT(*) AS cnt FROM otp_codes WHERE app_id = ? AND created_at >= ?')
      .get(appId, startOfToday);
    return Number(row?.cnt || 0);
  }

  // --- Trusted Devices (Skip OTP on same device/session) ---

  createTrustedDevice({ id, userId, appId, tokenHash, expiresAt, userAgent, ipAddress }) {
    const now = Math.floor(Date.now() / 1000);
    this.db
      .prepare(
        `INSERT INTO trusted_devices
         (id, user_id, app_id, token_hash, user_agent, ip_address, expires_at, created_at, last_used_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(id, userId, appId, tokenHash, userAgent || null, ipAddress || null, expiresAt, now, now);
  }

  getTrustedDeviceByHash(tokenHash) {
    return (
      this.db
        .prepare('SELECT * FROM trusted_devices WHERE token_hash = ?')
        .get(tokenHash) || null
    );
  }

  touchTrustedDevice(id) {
    const now = Math.floor(Date.now() / 1000);
    this.db
      .prepare('UPDATE trusted_devices SET last_used_at = ? WHERE id = ?')
      .run(now, id);
  }

  revokeAllUserTrustedDevices(userId) {
    const now = Math.floor(Date.now() / 1000);
    this.db
      .prepare(
        'UPDATE trusted_devices SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL'
      )
      .run(now, userId);
  }

  // --- Pending App Registrations (Self-Service with Email OTP) ---

  invalidatePendingAppRegistrations(ownerEmail) {
    const now = Math.floor(Date.now() / 1000);
    this.db
      .prepare(
        `UPDATE pending_app_registrations
         SET consumed_at = ?
         WHERE owner_email = ? AND consumed_at IS NULL`
      )
      .run(now, ownerEmail);
  }

  createPendingAppRegistration({
    id,
    name,
    ownerName,
    ownerEmail,
    websiteUrl,
    allowedOrigins,
    userPool,
    authMode = 'both',
    description,
    otpHash,
    maxAttempts,
    expiresAt,
  }) {
    const now = Math.floor(Date.now() / 1000);
    this.db
      .prepare(
        `INSERT INTO pending_app_registrations
         (id, name, owner_name, owner_email, website_url, allowed_origins, user_pool, auth_mode, description, otp_hash, attempts, max_attempts, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)`
      )
      .run(
        id,
        name,
        ownerName,
        ownerEmail,
        websiteUrl,
        JSON.stringify(allowedOrigins),
        userPool,
        authMode || 'both',
        description || null,
        otpHash,
        maxAttempts,
        expiresAt,
        now
      );
  }

  getPendingAppRegistrationById(id) {
    return (
      this.db
        .prepare('SELECT * FROM pending_app_registrations WHERE id = ?')
        .get(id) || null
    );
  }

  getLatestPendingAppRegistrationByEmail(ownerEmail) {
    return (
      this.db
        .prepare(
          `SELECT * FROM pending_app_registrations
           WHERE owner_email = ?
           ORDER BY created_at DESC, rowid DESC
           LIMIT 1`
        )
        .get(ownerEmail) || null
    );
  }

  incrementPendingAppAttempts(id) {
    this.db
      .prepare('UPDATE pending_app_registrations SET attempts = attempts + 1 WHERE id = ?')
      .run(id);
  }

  consumePendingAppRegistration(id) {
    const now = Math.floor(Date.now() / 1000);
    this.db
      .prepare('UPDATE pending_app_registrations SET consumed_at = ? WHERE id = ?')
      .run(now, id);
  }

  // --- OTP Codes ---

  invalidatePendingOtps(userPool, identifier, channel, purpose = 'login') {
    const now = Math.floor(Date.now() / 1000);
    this.db
      .prepare(
        `UPDATE otp_codes
         SET consumed_at = ?
         WHERE user_pool = ? AND identifier = ? AND channel = ? AND purpose = ? AND consumed_at IS NULL`
      )
      .run(now, userPool, identifier, channel, purpose);
  }

  createOtp({
    id,
    appId,
    userPool,
    identifier,
    channel,
    purpose = 'login',
    codeHash,
    maxAttempts,
    expiresAt,
  }) {
    const now = Math.floor(Date.now() / 1000);
    this.db
      .prepare(
        `INSERT INTO otp_codes
         (id, app_id, user_pool, identifier, channel, purpose, code_hash, attempts, max_attempts, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)`
      )
      .run(id, appId, userPool, identifier, channel, purpose, codeHash, maxAttempts, expiresAt, now);
  }

  getLatestOtp(userPool, identifier, channel, purpose = 'login') {
    return (
      this.db
        .prepare(
          `SELECT * FROM otp_codes
           WHERE user_pool = ? AND identifier = ? AND channel = ? AND purpose = ?
           ORDER BY created_at DESC, rowid DESC
           LIMIT 1`
        )
        .get(userPool, identifier, channel, purpose) || null
    );
  }

  incrementOtpAttempts(otpId) {
    this.db
      .prepare('UPDATE otp_codes SET attempts = attempts + 1 WHERE id = ?')
      .run(otpId);
  }

  consumeOtp(otpId) {
    const now = Math.floor(Date.now() / 1000);
    this.db
      .prepare('UPDATE otp_codes SET consumed_at = ? WHERE id = ?')
      .run(now, otpId);
  }

  // --- Users ---

  findUserByIdentifier(userPool, channel, identifier) {
    const column = channel === 'email' ? 'email' : 'phone';
    const row = this.db
      .prepare(`SELECT * FROM users WHERE user_pool = ? AND ${column} = ?`)
      .get(userPool, identifier);
    return row ? this._formatUser(row) : null;
  }

  findUserRowByEmail(userPool, email) {
    return (
      this.db
        .prepare('SELECT * FROM users WHERE user_pool = ? AND email = ?')
        .get(userPool, email) || null
    );
  }

  findUserByUsername(userPool, username) {
    const row = this.db
      .prepare('SELECT * FROM users WHERE user_pool = ? AND username = ?')
      .get(userPool, username);
    return row ? this._formatUser(row) : null;
  }

  getUserById(userId) {
    const row = this.db.prepare('SELECT * FROM users WHERE id = ?').get(userId);
    return row ? this._formatUser(row) : null;
  }

  getUserRowById(userId) {
    return this.db.prepare('SELECT * FROM users WHERE id = ?').get(userId) || null;
  }

  createPasswordUser({ id, userPool, email, username = null, phone = null, passwordHash, metadata = {} }) {
    const now = Math.floor(Date.now() / 1000);
    this.db
      .prepare(
        `INSERT INTO users
         (id, user_pool, email, phone, username, password_hash, password_updated_at, email_verified, phone_verified, metadata, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, 0, 0, ?, ?, ?)`
      )
      .run(id, userPool, email, phone, username, passwordHash, now, JSON.stringify(metadata), now, now);
    return this.getUserById(id);
  }

  updateUnverifiedPasswordUser({ userId, username = null, phone = null, passwordHash, metadata }) {
    const now = Math.floor(Date.now() / 1000);
    this.db
      .prepare(
        `UPDATE users
         SET username = COALESCE(?, username),
             phone = COALESCE(?, phone),
             password_hash = ?,
             password_updated_at = ?,
             metadata = COALESCE(?, metadata),
             updated_at = ?
         WHERE id = ?`
      )
      .run(
        username,
        phone,
        passwordHash,
        now,
        metadata ? JSON.stringify(metadata) : null,
        now,
        userId
      );
    return this.getUserById(userId);
  }

  setUserPassword(userId, passwordHash) {
    const now = Math.floor(Date.now() / 1000);
    this.db
      .prepare(
        'UPDATE users SET password_hash = ?, password_updated_at = ?, updated_at = ? WHERE id = ?'
      )
      .run(passwordHash, now, now, userId);
    return this.getUserById(userId);
  }

  markEmailVerifiedAndLogin(userId) {
    const now = Math.floor(Date.now() / 1000);
    this.db
      .prepare(
        'UPDATE users SET email_verified = 1, last_login_at = ?, updated_at = ? WHERE id = ?'
      )
      .run(now, now, userId);
    return this.getUserById(userId);
  }

  upsertVerifiedUser({ id, userPool, channel, identifier }) {
    const now = Math.floor(Date.now() / 1000);
    const existing = this.findUserByIdentifier(userPool, channel, identifier);

    if (existing) {
      if (channel === 'email') {
        this.db
          .prepare(
            'UPDATE users SET email_verified = 1, last_login_at = ?, updated_at = ? WHERE id = ?'
          )
          .run(now, now, existing.id);
      } else {
        this.db
          .prepare(
            'UPDATE users SET phone_verified = 1, last_login_at = ?, updated_at = ? WHERE id = ?'
          )
          .run(now, now, existing.id);
      }
      return { user: this.getUserById(existing.id), isNewUser: false };
    }

    const email = channel === 'email' ? identifier : null;
    const phone = channel === 'email' ? null : identifier;
    const emailVerified = channel === 'email' ? 1 : 0;
    const phoneVerified = channel === 'email' ? 0 : 1;

    this.db
      .prepare(
        `INSERT INTO users
         (id, user_pool, email, phone, email_verified, phone_verified, metadata, created_at, updated_at, last_login_at)
         VALUES (?, ?, ?, ?, ?, ?, '{}', ?, ?, ?)`
      )
      .run(id, userPool, email, phone, emailVerified, phoneVerified, now, now, now);

    return { user: this.getUserById(id), isNewUser: true };
  }

  updateUserMetadata(userId, metadata) {
    const now = Math.floor(Date.now() / 1000);
    this.db
      .prepare('UPDATE users SET metadata = ?, updated_at = ? WHERE id = ?')
      .run(JSON.stringify(metadata), now, userId);
    return this.getUserById(userId);
  }

  listUsers(limit = 100) {
    const rows = this.db
      .prepare('SELECT * FROM users ORDER BY created_at DESC LIMIT ?')
      .all(limit);
    return rows.map((r) => this._formatUser(r));
  }

  deleteUserById(userId) {
    const result = this.db.prepare('DELETE FROM users WHERE id = ?').run(userId);
    return result.changes > 0;
  }

  _formatUser(row) {
    return {
      id: row.id,
      userPool: row.user_pool,
      email: row.email,
      phone: row.phone,
      username: row.username || null,
      hasPassword: Boolean(row.password_hash),
      emailVerified: Boolean(row.email_verified),
      phoneVerified: Boolean(row.phone_verified),
      metadata: JSON.parse(row.metadata || '{}'),
      createdAt: row.created_at,
      updatedAt: row.updated_at,
      lastLoginAt: row.last_login_at,
    };
  }

  // --- Refresh Tokens ---

  createRefreshToken({ id, userId, appId, tokenHash, expiresAt, userAgent, ipAddress }) {
    const now = Math.floor(Date.now() / 1000);
    this.db
      .prepare(
        `INSERT INTO refresh_tokens
         (id, user_id, app_id, token_hash, expires_at, created_at, user_agent, ip_address)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(id, userId, appId, tokenHash, expiresAt, now, userAgent || null, ipAddress || null);
  }

  getRefreshTokenByHash(tokenHash) {
    return (
      this.db
        .prepare('SELECT * FROM refresh_tokens WHERE token_hash = ?')
        .get(tokenHash) || null
    );
  }

  revokeRefreshToken(id) {
    const now = Math.floor(Date.now() / 1000);
    this.db
      .prepare('UPDATE refresh_tokens SET revoked_at = ? WHERE id = ?')
      .run(now, id);
  }

  revokeAllUserRefreshTokens(userId) {
    const now = Math.floor(Date.now() / 1000);
    this.db
      .prepare(
        'UPDATE refresh_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL'
      )
      .run(now, userId);
  }

  // --- Usage & Control Dashboard ---

  getUsageDashboard({ dailyLimit = 500, appId = null, email = null, limit = 100 } = {}) {
    const now = new Date();
    const startOfToday = Math.floor(
      new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime() / 1000
    );
    const sevenDaysAgo = Math.floor(Date.now() / 1000) - 7 * 86400;

    const emailOtpsTodayRow = this.db
      .prepare(
        `SELECT COUNT(*) AS cnt FROM otp_codes WHERE channel = 'email' AND created_at >= ?`
      )
      .get(startOfToday);
    const smsOtpsTodayRow = this.db
      .prepare(
        `SELECT COUNT(*) AS cnt FROM otp_codes WHERE channel = 'sms' AND created_at >= ?`
      )
      .get(startOfToday);
    const whatsappOtpsTodayRow = this.db
      .prepare(
        `SELECT COUNT(*) AS cnt FROM otp_codes WHERE channel = 'whatsapp' AND created_at >= ?`
      )
      .get(startOfToday);
    const appRegOtpsTodayRow = this.db
      .prepare(`SELECT COUNT(*) AS cnt FROM pending_app_registrations WHERE created_at >= ?`)
      .get(startOfToday);
    const emailsToday = (emailOtpsTodayRow?.cnt || 0) + (appRegOtpsTodayRow?.cnt || 0);
    const smsToday = Number(smsOtpsTodayRow?.cnt || 0);
    const whatsappToday = Number(whatsappOtpsTodayRow?.cnt || 0);

    const totalOtpsRow = this.db.prepare('SELECT COUNT(*) AS cnt FROM otp_codes').get();
    const totalUsersRow = this.db.prepare('SELECT COUNT(*) AS cnt FROM users').get();
    const appsCountRow = this.db
      .prepare(
        `SELECT COUNT(*) AS total,
                SUM(CASE WHEN COALESCE(status, 'active') = 'active' THEN 1 ELSE 0 END) AS active
         FROM apps`
      )
      .get();

    const byApp = this.db
      .prepare(
        `SELECT
           a.id AS appId,
           a.name AS appName,
           a.website_url AS websiteUrl,
           a.allowed_origins AS allowedOrigins,
           a.owner_name AS ownerName,
           a.owner_email AS ownerEmail,
           COALESCE(a.status, 'active') AS status,
           COALESCE(a.daily_otp_limit, 0) AS dailyOtpLimit,
           COALESCE(a.auth_mode, 'both') AS authMode,
           COALESCE(a.sms_enabled, 0) AS smsEnabled,
           COALESCE(a.sms_credits, 0) AS smsCredits,
           COALESCE(a.whatsapp_enabled, 0) AS whatsappEnabled,
           COALESCE(a.whatsapp_credits, 0) AS whatsappCredits,
           COUNT(o.id) AS otpsAllTime,
           SUM(CASE WHEN o.created_at >= ? THEN 1 ELSE 0 END) AS otpsToday,
           SUM(CASE WHEN o.channel = 'sms' AND o.created_at >= ? THEN 1 ELSE 0 END) AS smsToday,
           SUM(CASE WHEN o.channel = 'whatsapp' AND o.created_at >= ? THEN 1 ELSE 0 END) AS whatsappToday,
           SUM(CASE WHEN o.created_at >= ? THEN 1 ELSE 0 END) AS otpsLast7Days,
           COUNT(DISTINCT o.identifier) AS uniqueEmails,
           MAX(o.created_at) AS lastActivityAt
         FROM apps a
         LEFT JOIN otp_codes o ON o.app_id = a.id
         GROUP BY a.id
         ORDER BY otpsToday DESC, otpsAllTime DESC, a.created_at DESC`
      )
      .all(startOfToday, startOfToday, startOfToday, sevenDaysAgo)
      .map((r) => {
        const origins = JSON.parse(r.allowedOrigins || '["*"]');
        return {
          appId: r.appId,
          appName: r.appName,
          website: r.websiteUrl || origins[0] || '*',
          ownerName: r.ownerName || null,
          ownerEmail: r.ownerEmail || null,
          status: r.status,
          dailyOtpLimit: Number(r.dailyOtpLimit || 0),
          authMode: r.authMode || 'both',
          smsEnabled: Boolean(r.smsEnabled),
          smsCredits: Number(r.smsCredits || 0),
          whatsappEnabled: Boolean(r.whatsappEnabled),
          whatsappCredits: Number(r.whatsappCredits || 0),
          otpsToday: Number(r.otpsToday || 0),
          smsToday: Number(r.smsToday || 0),
          whatsappToday: Number(r.whatsappToday || 0),
          otpsLast7Days: Number(r.otpsLast7Days || 0),
          otpsAllTime: Number(r.otpsAllTime || 0),
          uniqueEmails: Number(r.uniqueEmails || 0),
          lastActivityAt: r.lastActivityAt || null,
        };
      });

    const whereClauses = [];
    const filterParams = [];
    if (appId) {
      whereClauses.push('o.app_id = ?');
      filterParams.push(appId);
    }
    if (email) {
      whereClauses.push('LOWER(o.identifier) LIKE ?');
      filterParams.push(`%${String(email).trim().toLowerCase()}%`);
    }
    const whereSql = whereClauses.length ? `WHERE ${whereClauses.join(' AND ')}` : '';

    const byEmail = this.db
      .prepare(
        `SELECT
           o.identifier AS email,
           o.app_id AS appId,
           a.name AS appName,
           a.website_url AS websiteUrl,
           a.allowed_origins AS allowedOrigins,
           o.channel AS channel,
           COUNT(o.id) AS otpsAllTime,
           SUM(CASE WHEN o.created_at >= ? THEN 1 ELSE 0 END) AS otpsToday,
           MAX(o.created_at) AS lastRequestedAt
         FROM otp_codes o
         LEFT JOIN apps a ON a.id = o.app_id
         ${whereSql}
         GROUP BY o.app_id, o.identifier, o.channel
         ORDER BY otpsToday DESC, otpsAllTime DESC, lastRequestedAt DESC
         LIMIT ?`
      )
      .all(startOfToday, ...filterParams, limit)
      .map((r) => {
        const origins = JSON.parse(r.allowedOrigins || '["*"]');
        return {
          email: r.email,
          appId: r.appId,
          appName: r.appName || r.appId,
          website: r.websiteUrl || origins[0] || '*',
          channel: r.channel,
          otpsToday: Number(r.otpsToday || 0),
          otpsAllTime: Number(r.otpsAllTime || 0),
          lastRequestedAt: r.lastRequestedAt,
        };
      });

    const recent = this.db
      .prepare(
        `SELECT
           o.id,
           o.app_id AS appId,
           a.name AS appName,
           a.website_url AS websiteUrl,
           a.allowed_origins AS allowedOrigins,
           o.identifier AS email,
           o.channel,
           o.purpose,
           o.attempts,
           o.consumed_at AS consumedAt,
           o.expires_at AS expiresAt,
           o.created_at AS createdAt
         FROM otp_codes o
         LEFT JOIN apps a ON a.id = o.app_id
         ${whereSql}
         ORDER BY o.created_at DESC, o.rowid DESC
         LIMIT 50`
      )
      .all(...filterParams)
      .map((r) => {
        const origins = JSON.parse(r.allowedOrigins || '["*"]');
        return {
          id: r.id,
          appId: r.appId,
          appName: r.appName || r.appId,
          website: r.websiteUrl || origins[0] || '*',
          email: r.email,
          channel: r.channel,
          purpose: r.purpose,
          attempts: r.attempts,
          consumed: r.consumedAt !== null,
          createdAt: r.createdAt,
        };
      });

    return {
      summary: {
        emailsToday,
        smsToday,
        whatsappToday,
        dailyLimit,
        remainingToday: Math.max(0, dailyLimit - emailsToday),
        usagePercent: Math.min(100, Math.round((emailsToday / dailyLimit) * 100)),
        totalOtpsAllTime: Number(totalOtpsRow?.cnt || 0),
        totalApps: Number(appsCountRow?.total || 0),
        activeApps: Number(appsCountRow?.active || 0),
        totalUsers: Number(totalUsersRow?.cnt || 0),
      },
      byApp,
      byEmail,
      recent,
    };
  }
}
