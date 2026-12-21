import { OtpAuthClient } from './otp-auth-client.js';

export { OtpAuthClient };

const STYLES = `
  :host {
    display: block;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    color: var(--aw-text);
  }
  * { box-sizing: border-box; }
  .aw-card {
    max-width: 400px;
    width: 100%;
    margin: 0 auto;
    padding: 24px;
    border-radius: 14px;
    background: var(--aw-bg);
    border: 1px solid var(--aw-border);
    box-shadow: 0 12px 32px rgba(15, 23, 42, 0.14);
  }
  .aw-title { margin: 0 0 4px; font-size: 20px; font-weight: 700; color: var(--aw-text); }
  .aw-sub { margin: 0 0 16px; font-size: 13px; color: var(--aw-muted); }
  .aw-badge {
    display: inline-block;
    font-size: 11px;
    font-weight: 600;
    padding: 2px 8px;
    border-radius: 999px;
    background: var(--aw-accent-soft);
    color: var(--aw-accent);
    margin-left: 6px;
    vertical-align: middle;
  }
  .aw-label { display: block; font-size: 12.5px; color: var(--aw-muted); margin: 10px 0 4px; }
  .aw-input, .aw-select {
    width: 100%;
    padding: 10px 12px;
    border-radius: 8px;
    border: 1px solid var(--aw-border);
    background: var(--aw-input-bg);
    color: var(--aw-text);
    font-size: 14px;
  }
  .aw-input:focus, .aw-select:focus { outline: none; border-color: var(--aw-accent); }
  .aw-btn {
    width: 100%;
    margin-top: 14px;
    padding: 11px 14px;
    border: none;
    border-radius: 8px;
    background: var(--aw-accent);
    color: #fff;
    font-size: 14px;
    font-weight: 600;
    cursor: pointer;
  }
  .aw-btn:hover { opacity: 0.92; }
  .aw-btn:disabled { opacity: 0.6; cursor: not-allowed; }
  .aw-btn.secondary {
    background: var(--aw-secondary-bg);
    color: var(--aw-text);
    border: 1px solid var(--aw-border);
  }
  .aw-links {
    display: flex;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 8px;
    margin-top: 14px;
    font-size: 12.5px;
  }
  .aw-link {
    background: none;
    border: none;
    padding: 0;
    color: var(--aw-accent);
    cursor: pointer;
    font-size: 12.5px;
    font-weight: 500;
  }
  .aw-link:hover { text-decoration: underline; }
  .aw-divider {
    text-align: center;
    font-size: 12px;
    color: var(--aw-muted);
    margin: 16px 0 8px;
    border-top: 1px solid var(--aw-border);
    padding-top: 12px;
  }
  .aw-otp-box {
    margin-top: 14px;
    padding: 12px;
    border-radius: 10px;
    background: var(--aw-accent-soft);
    border: 1px dashed var(--aw-accent);
  }
  .aw-banner {
    margin-top: 12px;
    padding: 10px 12px;
    border-radius: 8px;
    font-size: 12.5px;
    line-height: 1.4;
  }
  .aw-banner.ok { background: rgba(34, 197, 94, 0.14); border: 1px solid #22c55e; color: var(--aw-text); }
  .aw-banner.err { background: rgba(239, 68, 68, 0.14); border: 1px solid #ef4444; color: var(--aw-text); }
  .aw-hidden { display: none !important; }
`;

const THEMES = {
  light: `
    :host {
      --aw-bg: #ffffff;
      --aw-input-bg: #f8fafc;
      --aw-secondary-bg: #f1f5f9;
      --aw-border: #cbd5e1;
      --aw-text: #0f172a;
      --aw-muted: #64748b;
      --aw-accent: #4f46e5;
      --aw-accent-soft: rgba(79, 70, 229, 0.08);
    }
  `,
  dark: `
    :host {
      --aw-bg: #1e293b;
      --aw-input-bg: #0f172a;
      --aw-secondary-bg: #334155;
      --aw-border: #334155;
      --aw-text: #f8fafc;
      --aw-muted: #94a3b8;
      --aw-accent: #38bdf8;
      --aw-accent-soft: rgba(56, 189, 248, 0.12);
    }
    .aw-btn { color: #0f172a; }
    .aw-btn.secondary { color: #f8fafc; }
  `,
};

const MODE_LABELS = {
  password_only: 'Password',
  otp_only: 'OTP Only',
  both: 'Password + OTP',
  either: 'Password or OTP',
};

/**
 * Mounts a complete, self-adapting Sign-In / Sign-Up / Forgot Password / Forgot Email widget.
 * Automatically reads the app's configured authMode from GET /api/v1/auth/config.
 */
export async function mountAuthWidget({
  container,
  baseUrl,
  appKey,
  title,
  theme = 'light',
  onSuccess,
  onError,
} = {}) {
  const host = typeof container === 'string' ? document.querySelector(container) : container;
  if (!host) throw new Error('mountAuthWidget: container element not found');

  const client = new OtpAuthClient({ baseUrl, appKey });
  const shadow = host.shadowRoot || host.attachShadow({ mode: 'open' });

  let config = {
    appName: title || 'Sign In',
    authMode: 'both',
    allowPassword: true,
    allowOtp: true,
    allowPasswordlessOtp: false,
    requireBoth: true,
    smsEnabled: false,
    whatsappEnabled: false,
  };

  let view = 'signin'; // signin | signup | forgot_pw | forgot_email
  let pendingEmail = '';
  let pendingChannel = 'email';
  let step = 1; // 1 = credentials/identifier, 2 = otp input
  let banner = null; // { ok, text }

  const setBanner = (text, ok = true) => {
    banner = text ? { ok, text } : null;
    render();
  };

  const handleSuccess = (session) => {
    setBanner(`Signed in as ${session.user?.email || session.user?.phone}!`, true);
    if (typeof onSuccess === 'function') onSuccess(session, client);
  };

  const handleError = (err) => {
    setBanner(err.message || 'Authentication failed', false);
    if (typeof onError === 'function') onError(err);
  };

  function render() {
    const mode = config.authMode || 'both';
    const heading = title || config.appName || 'Welcome';
    const themeCss = THEMES[theme === 'dark' ? 'dark' : 'light'];

    const hasPhoneChannels = config.smsEnabled || config.whatsappEnabled;
    if (
      (pendingChannel === 'sms' && !config.smsEnabled) ||
      (pendingChannel === 'whatsapp' && !config.whatsappEnabled)
    ) {
      pendingChannel = 'email';
    }
    const isPhoneChannel = pendingChannel === 'sms' || pendingChannel === 'whatsapp';

    const channelSelectorHtml = hasPhoneChannels
      ? `
        <label class="aw-label" for="awChannel">OTP Channel</label>
        <select id="awChannel" class="aw-select">
          <option value="email"${pendingChannel === 'email' ? ' selected' : ''}>Email OTP</option>
          ${config.smsEnabled ? `<option value="sms"${pendingChannel === 'sms' ? ' selected' : ''}>SMS OTP (Phone)</option>` : ''}
          ${config.whatsappEnabled ? `<option value="whatsapp"${pendingChannel === 'whatsapp' ? ' selected' : ''}>WhatsApp OTP (Phone)</option>` : ''}
        </select>
      `
      : '';

    let bodyHtml = '';

    if (view === 'signin') {
      const showPassword = mode === 'password_only' || mode === 'both' || mode === 'either';
      const showDirectOtp = mode === 'otp_only' || mode === 'either';

      const pwBtnLabel = mode === 'both' ? 'Continue (Verify & Send OTP)' : 'Sign In';

      bodyHtml = `
        <h2 class="aw-title">${heading} <span class="aw-badge">${MODE_LABELS[mode] || mode}</span></h2>
        <p class="aw-sub">Sign in to your account</p>

        ${
          showPassword
            ? `
          <div id="awPwBlock">
            <label class="aw-label" for="awEmail">Email or Username</label>
            <input id="awEmail" class="aw-input" value="${pendingEmail}" placeholder="you@example.com or username" />

            <label class="aw-label" for="awPassword">Password</label>
            <input id="awPassword" class="aw-input" type="password" placeholder="Enter your password" />

            <button id="awBtnSignIn" class="aw-btn">${pwBtnLabel}</button>

            ${
              step === 2 && mode === 'both'
                ? `
              <div class="aw-otp-box">
                <label class="aw-label" for="awOtp">Enter 6-Digit Email OTP</label>
                <input id="awOtp" class="aw-input" maxlength="6" placeholder="123456" />
                <button id="awBtnVerifySignIn" class="aw-btn">Verify OTP &amp; Sign In</button>
              </div>
            `
                : ''
            }
          </div>
        `
            : ''
        }

        ${mode === 'either' ? '<div class="aw-divider">OR sign in with OTP only</div>' : ''}

        ${
          showDirectOtp
            ? `
          <div id="awOtpOnlyBlock">
            ${channelSelectorHtml}
            <label class="aw-label" for="awOtpIdentifier">${isPhoneChannel ? 'Phone Number (+91...)' : 'Email Address'}</label>
            <input id="awOtpIdentifier" class="aw-input" value="${pendingEmail}" placeholder="${isPhoneChannel ? '+919876543210' : 'you@example.com'}" />
            <button id="awBtnReqOtp" class="aw-btn${mode === 'either' ? ' secondary' : ''}">Send 6-Digit OTP</button>

            ${
              step === 2 && (mode === 'otp_only' || mode === 'either')
                ? `
              <div class="aw-otp-box">
                <label class="aw-label" for="awDirectOtp">Enter 6-Digit OTP</label>
                <input id="awDirectOtp" class="aw-input" maxlength="6" placeholder="123456" />
                <button id="awBtnVerifyDirectOtp" class="aw-btn">Verify OTP &amp; Sign In</button>
              </div>
            `
                : ''
            }
          </div>
        `
            : ''
        }

        <div class="aw-links">
          ${mode !== 'otp_only' ? '<button class="aw-link" data-nav="signup">Need an account? Sign Up</button>' : ''}
          ${mode !== 'otp_only' ? '<button class="aw-link" data-nav="forgot_pw">Forgot Password?</button>' : ''}
          <button class="aw-link" data-nav="forgot_email">Forgot Email?</button>
        </div>
      `;
    } else if (view === 'signup') {
      bodyHtml = `
        <h2 class="aw-title">Create Account</h2>
        <p class="aw-sub">${heading}</p>

        <label class="aw-label" for="awSuEmail">Email Address *</label>
        <input id="awSuEmail" class="aw-input" type="email" value="${pendingEmail}" placeholder="you@example.com" />

        <label class="aw-label" for="awSuPassword">Password * (8+ chars, letters + numbers)</label>
        <input id="awSuPassword" class="aw-input" type="password" placeholder="Create a strong password" />

        <label class="aw-label" for="awSuUsername">Username (optional — for Forgot Email)</label>
        <input id="awSuUsername" class="aw-input" placeholder="e.g. john_doe" />

        <label class="aw-label" for="awSuName">Full Name (optional)</label>
        <input id="awSuName" class="aw-input" placeholder="Your Name" />

        <button id="awBtnSignUp" class="aw-btn">${mode === 'password_only' ? 'Create Account' : 'Create Account & Send Email OTP'}</button>

        ${
          step === 2
            ? `
          <div class="aw-otp-box">
            <label class="aw-label" for="awSuOtp">Enter 6-Digit Verification OTP</label>
            <input id="awSuOtp" class="aw-input" maxlength="6" placeholder="123456" />
            <button id="awBtnVerifySignUp" class="aw-btn">Verify Email &amp; Complete Sign Up</button>
          </div>
        `
            : ''
        }

        <div class="aw-links">
          <button class="aw-link" data-nav="signin">Already have an account? Sign In</button>
        </div>
      `;
    } else if (view === 'forgot_pw') {
      bodyHtml = `
        <h2 class="aw-title">Reset Password</h2>
        <p class="aw-sub">We'll email you a 6-digit reset code</p>

        <label class="aw-label" for="awFpEmail">Registered Email</label>
        <input id="awFpEmail" class="aw-input" type="email" value="${pendingEmail}" placeholder="you@example.com" />

        <button id="awBtnForgotPw" class="aw-btn">Send Reset OTP</button>

        ${
          step === 2
            ? `
          <div class="aw-otp-box">
            <label class="aw-label" for="awFpOtp">6-Digit Reset OTP</label>
            <input id="awFpOtp" class="aw-input" maxlength="6" placeholder="123456" />
            <label class="aw-label" for="awFpNewPw">New Password (8+ chars, letters + numbers)</label>
            <input id="awFpNewPw" class="aw-input" type="password" placeholder="New password" />
            <button id="awBtnResetPw" class="aw-btn">Update Password</button>
          </div>
        `
            : ''
        }

        <div class="aw-links">
          <button class="aw-link" data-nav="signin">Back to Sign In</button>
        </div>
      `;
    } else if (view === 'forgot_email') {
      bodyHtml = `
        <h2 class="aw-title">Recover Email</h2>
        <p class="aw-sub">Enter your username or phone number (+91...)</p>

        <label class="aw-label" for="awFeQuery">Username or Phone</label>
        <input id="awFeQuery" class="aw-input" placeholder="username or +919876543210" />

        <button id="awBtnForgotEmail" class="aw-btn">Find My Email</button>

        <div class="aw-links">
          <button class="aw-link" data-nav="signin">Back to Sign In</button>
        </div>
      `;
    }

    shadow.innerHTML = `
      <style>${themeCss}${STYLES}</style>
      <div class="aw-card">
        ${bodyHtml}
        ${banner ? `<div class="aw-banner ${banner.ok ? 'ok' : 'err'}">${banner.text}</div>` : ''}
      </div>
    `;

    bindEvents();
  }

  function bindEvents() {
    const q = (sel) => shadow.querySelector(sel);

    shadow.querySelectorAll('[data-nav]').forEach((btn) => {
      btn.addEventListener('click', () => {
        view = btn.dataset.nav;
        step = 1;
        banner = null;
        render();
      });
    });

    const chanEl = q('#awChannel');
    if (chanEl) {
      chanEl.addEventListener('change', () => {
        pendingChannel = chanEl.value;
        render();
      });
    }

    const btnSignIn = q('#awBtnSignIn');
    if (btnSignIn) {
      btnSignIn.addEventListener('click', async () => {
        btnSignIn.disabled = true;
        try {
          const identifier = q('#awEmail').value.trim();
          const password = q('#awPassword').value;
          const res = await client.signIn({ identifier, password });
          if (res.otpRequired === false && res.accessToken) {
            handleSuccess(res);
            return;
          }
          pendingEmail = res.email;
          step = 2;
          setBanner(`OTP sent to ${res.maskedEmail || res.email}. Enter the 6-digit code below.`, true);
        } catch (err) {
          handleError(err);
        } finally {
          btnSignIn.disabled = false;
        }
      });
    }

    const btnVerifySignIn = q('#awBtnVerifySignIn');
    if (btnVerifySignIn) {
      btnVerifySignIn.addEventListener('click', async () => {
        btnVerifySignIn.disabled = true;
        try {
          const otp = q('#awOtp').value.trim();
          const session = await client.verifySignIn({ email: pendingEmail, otp });
          handleSuccess(session);
        } catch (err) {
          handleError(err);
        } finally {
          btnVerifySignIn.disabled = false;
        }
      });
    }

    const btnReqOtp = q('#awBtnReqOtp');
    if (btnReqOtp) {
      btnReqOtp.addEventListener('click', async () => {
        btnReqOtp.disabled = true;
        try {
          const identifier = q('#awOtpIdentifier').value.trim();
          const res = await client.requestOtp({ identifier, channel: pendingChannel });
          pendingEmail = res.identifier;
          step = 2;
          const destLabel =
            res.channel === 'whatsapp' ? 'WhatsApp' : res.channel === 'sms' ? 'phone' : 'email';
          setBanner(`6-digit OTP sent via ${res.channel}. Check your ${destLabel}!`, true);
        } catch (err) {
          handleError(err);
        } finally {
          btnReqOtp.disabled = false;
        }
      });
    }

    const btnVerifyDirectOtp = q('#awBtnVerifyDirectOtp');
    if (btnVerifyDirectOtp) {
      btnVerifyDirectOtp.addEventListener('click', async () => {
        btnVerifyDirectOtp.disabled = true;
        try {
          const otp = q('#awDirectOtp').value.trim();
          const session = await client.verifyOtp({
            identifier: pendingEmail,
            channel: pendingChannel,
            otp,
          });
          handleSuccess(session);
        } catch (err) {
          handleError(err);
        } finally {
          btnVerifyDirectOtp.disabled = false;
        }
      });
    }

    const btnSignUp = q('#awBtnSignUp');
    if (btnSignUp) {
      btnSignUp.addEventListener('click', async () => {
        btnSignUp.disabled = true;
        try {
          const email = q('#awSuEmail').value.trim();
          const password = q('#awSuPassword').value;
          const username = q('#awSuUsername').value.trim() || undefined;
          const name = q('#awSuName').value.trim() || undefined;
          const res = await client.signUp({ email, password, username, name });
          if (res.otpRequired === false && res.accessToken) {
            handleSuccess(res);
            return;
          }
          pendingEmail = res.email;
          step = 2;
          setBanner(`Verification OTP sent to ${res.email}. Enter it below to finish.`, true);
        } catch (err) {
          handleError(err);
        } finally {
          btnSignUp.disabled = false;
        }
      });
    }

    const btnVerifySignUp = q('#awBtnVerifySignUp');
    if (btnVerifySignUp) {
      btnVerifySignUp.addEventListener('click', async () => {
        btnVerifySignUp.disabled = true;
        try {
          const otp = q('#awSuOtp').value.trim();
          const session = await client.verifySignUp({ email: pendingEmail, otp });
          handleSuccess(session);
        } catch (err) {
          handleError(err);
        } finally {
          btnVerifySignUp.disabled = false;
        }
      });
    }

    const btnForgotPw = q('#awBtnForgotPw');
    if (btnForgotPw) {
      btnForgotPw.addEventListener('click', async () => {
        btnForgotPw.disabled = true;
        try {
          const email = q('#awFpEmail').value.trim();
          const res = await client.forgotPassword({ email });
          pendingEmail = email;
          step = 2;
          setBanner(res.message || 'Reset OTP sent to your email.', true);
        } catch (err) {
          handleError(err);
        } finally {
          btnForgotPw.disabled = false;
        }
      });
    }

    const btnResetPw = q('#awBtnResetPw');
    if (btnResetPw) {
      btnResetPw.addEventListener('click', async () => {
        btnResetPw.disabled = true;
        try {
          const otp = q('#awFpOtp').value.trim();
          const newPassword = q('#awFpNewPw').value;
          const res = await client.resetPassword({ email: pendingEmail, otp, newPassword });
          view = 'signin';
          step = 1;
          setBanner(res.message || 'Password updated! Please sign in.', true);
        } catch (err) {
          handleError(err);
        } finally {
          btnResetPw.disabled = false;
        }
      });
    }

    const btnForgotEmail = q('#awBtnForgotEmail');
    if (btnForgotEmail) {
      btnForgotEmail.addEventListener('click', async () => {
        btnForgotEmail.disabled = true;
        try {
          const query = q('#awFeQuery').value.trim();
          const res = await client.forgotEmail({ query });
          setBanner(res.message, Boolean(res.found));
        } catch (err) {
          handleError(err);
        } finally {
          btnForgotEmail.disabled = false;
        }
      });
    }
  }

  // Load live authMode from the Auth Server, then render
  try {
    config = await client.getAuthConfig();
  } catch (err) {
    banner = { ok: false, text: `Could not load auth config: ${err.message}` };
  }
  render();

  return {
    client,
    reloadConfig: async () => {
      config = await client.getAuthConfig();
      step = 1;
      render();
    },
  };
}

export default mountAuthWidget;
