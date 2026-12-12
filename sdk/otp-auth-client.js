/**
 * Reusable zero-dependency client SDK for the self-hosted OTP Auth Server.
 * Works in Browser (React, Next.js, Vue, Vanilla JS), React Native, and Node 18+.
 *
 * Usage:
 *   const auth = new OtpAuthClient({
 *     baseUrl: 'https://auth.yourdomain.com',
 *     appKey: 'otp_live_...',
 *   });
 *   await auth.requestOtp({ identifier: 'user@example.com', channel: 'email' });
 *   const session = await auth.verifyOtp({ identifier: 'user@example.com', channel: 'email', otp: '123456' });
 */

const DEFAULT_STORAGE_KEY = 'otp_auth_session';

function createMemoryStorage() {
  const map = new Map();
  return {
    getItem: (k) => (map.has(k) ? map.get(k) : null),
    setItem: (k, v) => map.set(k, String(v)),
    removeItem: (k) => map.delete(k),
  };
}

export class OtpAuthClient {
  constructor({
    baseUrl,
    appKey,
    storage,
    deviceStorage,
    storageKey = DEFAULT_STORAGE_KEY,
    fetchImpl,
  } = {}) {
    if (!baseUrl) throw new Error('OtpAuthClient requires baseUrl');
    if (!appKey) throw new Error('OtpAuthClient requires appKey');

    this.baseUrl = baseUrl.replace(/\/+$/, '');
    this.appKey = appKey;
    this.storageKey = storageKey;
    this.deviceStorageKey = `${storageKey}_device_token`;
    this.fetch = fetchImpl || globalThis.fetch.bind(globalThis);
    this.storage =
      storage ||
      (typeof window !== 'undefined' && window.localStorage
        ? window.localStorage
        : createMemoryStorage());
    // Uses sessionStorage in browsers by default so browser/PC restart requires a fresh OTP
    this.deviceStorage =
      deviceStorage ||
      (typeof window !== 'undefined' && window.sessionStorage
        ? window.sessionStorage
        : createMemoryStorage());
  }

  getDeviceToken() {
    try {
      return this.deviceStorage.getItem(this.deviceStorageKey) || null;
    } catch {
      return null;
    }
  }

  setDeviceToken(token) {
    if (!token) {
      this.deviceStorage.removeItem(this.deviceStorageKey);
      return;
    }
    this.deviceStorage.setItem(this.deviceStorageKey, String(token));
  }

  clearDeviceTrust() {
    this.setDeviceToken(null);
  }

  getSession() {
    try {
      const raw = this.storage.getItem(this.storageKey);
      return raw ? JSON.parse(raw) : null;
    } catch {
      return null;
    }
  }

  setSession(session) {
    if (!session) {
      this.storage.removeItem(this.storageKey);
      return;
    }
    this.storage.setItem(this.storageKey, JSON.stringify(session));
  }

  getAccessToken() {
    return this.getSession()?.accessToken || null;
  }

  async _request(path, { method = 'GET', body, auth = false } = {}) {
    const headers = {
      'Content-Type': 'application/json',
      'X-App-Key': this.appKey,
    };

    if (auth) {
      const token = this.getAccessToken();
      if (token) headers.Authorization = `Bearer ${token}`;
    }

    const res = await this.fetch(`${this.baseUrl}${path}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });

    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(data.error || `Request failed (${res.status})`);
      err.status = res.status;
      err.code = data.code;
      err.details = data.details;
      throw err;
    }
    return data;
  }

  /** Fetch this app's configured authMode: password_only | otp_only | both | either */
  getAuthConfig() {
    return this._request('/api/v1/auth/config', { method: 'GET' });
  }

  /** Step 1: Request a 6-digit OTP via email, sms, or whatsapp (passwordless) */
  requestOtp({ identifier, channel = 'email' }) {
    return this._request('/api/v1/auth/otp/request', {
      method: 'POST',
      body: { identifier, channel },
    });
  }

  /** Step 2: Verify passwordless OTP and automatically save access + refresh tokens */
  async verifyOtp({ identifier, channel = 'email', otp }) {
    const session = await this._request('/api/v1/auth/otp/verify', {
      method: 'POST',
      body: { identifier, channel, otp },
    });
    this.setSession({
      accessToken: session.accessToken,
      refreshToken: session.refreshToken,
      user: session.user,
    });
    return session;
  }

  /** Sign-Up Step 1: Create account with email + password. Auto-saves session in password_only mode. */
  async signUp({ email, password, username, phone, name }) {
    const res = await this._request('/api/v1/auth/signup', {
      method: 'POST',
      body: { email, password, username, phone, name },
    });
    if (res.otpRequired === false && res.accessToken) {
      this.setSession({
        accessToken: res.accessToken,
        refreshToken: res.refreshToken,
        user: res.user,
      });
      if (res.deviceToken) this.setDeviceToken(res.deviceToken);
    }
    return res;
  }

  /** Sign-Up Step 2: Verify emailed OTP to activate account, store session & trust this device */
  async verifySignUp({ email, otp }) {
    const session = await this._request('/api/v1/auth/signup/verify', {
      method: 'POST',
      body: { email, otp },
    });
    this.setSession({
      accessToken: session.accessToken,
      refreshToken: session.refreshToken,
      user: session.user,
    });
    if (session.deviceToken) this.setDeviceToken(session.deviceToken);
    return session;
  }

  /**
   * Sign-In Step 1: Verify email (or username) + password.
   * Automatically sends the stored trusted deviceToken:
   * - If same verified device/session -> returns { otpRequired: false, trustedDevice: true, user, accessToken, refreshToken }
   * - If new device or after browser/PC restart -> emails 6-digit OTP and returns { otpRequired: true, ... }
   */
  async signIn({ email, identifier, password, deviceToken }) {
    const tokenToSend = deviceToken !== undefined ? deviceToken : this.getDeviceToken();
    const res = await this._request('/api/v1/auth/signin', {
      method: 'POST',
      body: { email, identifier, password, deviceToken: tokenToSend || undefined },
    });
    if (res.otpRequired === false && res.accessToken) {
      this.setSession({
        accessToken: res.accessToken,
        refreshToken: res.refreshToken,
        user: res.user,
      });
      if (res.deviceToken) this.setDeviceToken(res.deviceToken);
    }
    return res;
  }

  /** Sign-In Step 2: Enter emailed OTP to complete sign-in, store session & trust this device */
  async verifySignIn({ email, otp }) {
    const session = await this._request('/api/v1/auth/signin/verify', {
      method: 'POST',
      body: { email, otp },
    });
    this.setSession({
      accessToken: session.accessToken,
      refreshToken: session.refreshToken,
      user: session.user,
    });
    if (session.deviceToken) this.setDeviceToken(session.deviceToken);
    return session;
  }

  /** Forgot Password Step 1: Send password reset OTP to email */
  forgotPassword({ email }) {
    return this._request('/api/v1/auth/password/forgot', {
      method: 'POST',
      body: { email },
    });
  }

  /** Forgot Password Step 2: Verify reset OTP and set new password */
  resetPassword({ email, otp, newPassword }) {
    return this._request('/api/v1/auth/password/reset', {
      method: 'POST',
      body: { email, otp, newPassword },
    });
  }

  /** Change password for currently authenticated user */
  changePassword({ currentPassword, newPassword }) {
    return this._request('/api/v1/auth/password/change', {
      method: 'POST',
      auth: true,
      body: { currentPassword, newPassword },
    });
  }

  /** Forgot Email: Recover masked email hint + inbox reminder using username or phone */
  forgotEmail({ username, phone, query }) {
    return this._request('/api/v1/auth/email/forgot', {
      method: 'POST',
      body: { username, phone, query },
    });
  }

  /** Rotate refresh token and obtain a fresh access token */
  async refreshSession() {
    const current = this.getSession();
    if (!current?.refreshToken) {
      throw new Error('No refresh token available');
    }
    const updated = await this._request('/api/v1/auth/token/refresh', {
      method: 'POST',
      body: { refreshToken: current.refreshToken },
    });
    this.setSession({
      accessToken: updated.accessToken,
      refreshToken: updated.refreshToken,
      user: updated.user,
    });
    return updated;
  }

  /** Fetch authenticated user profile */
  getProfile() {
    return this._request('/api/v1/auth/me', { method: 'GET', auth: true });
  }

  /** Update custom user metadata (e.g. { name: "Pradeep", role: "pro" }) */
  updateProfile(metadata) {
    return this._request('/api/v1/auth/me', {
      method: 'PUT',
      auth: true,
      body: { metadata },
    });
  }

  /** Helper for calling your own app APIs with automatic token refresh on 401 */
  async fetchWithAuth(url, options = {}) {
    const makeCall = (token) =>
      this.fetch(url, {
        ...options,
        headers: {
          ...(options.headers || {}),
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        },
      });

    let res = await makeCall(this.getAccessToken());
    if (res.status === 401 && this.getSession()?.refreshToken) {
      try {
        const refreshed = await this.refreshSession();
        res = await makeCall(refreshed.accessToken);
      } catch {
        this.setSession(null);
      }
    }
    return res;
  }

  /** Revoke current session (or all devices) and clear local storage */
  async logout({ allDevices = false } = {}) {
    const current = this.getSession();
    try {
      await this._request('/api/v1/auth/logout', {
        method: 'POST',
        auth: true,
        body: { refreshToken: current?.refreshToken, allDevices },
      });
    } finally {
      this.setSession(null);
      if (allDevices) this.clearDeviceTrust();
    }
  }
}

export default OtpAuthClient;
