import fs from 'node:fs';
import path from 'node:path';

/**
 * Minimal zero-dependency .env loader.
 * Does not override environment variables already set in process.env.
 */
function loadDotEnv(envPath = path.resolve(process.cwd(), '.env')) {
  if (!fs.existsSync(envPath)) return;
  const content = fs.readFileSync(envPath, 'utf8');
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const eqIndex = line.indexOf('=');
    if (eqIndex === -1) continue;
    const key = line.slice(0, eqIndex).trim();
    let value = line.slice(eqIndex + 1).trim();
    if (
      (value.startsWith('"') && value.endsWith('"')) ||
      (value.startsWith("'") && value.endsWith("'"))
    ) {
      value = value.slice(1, -1);
    }
    if (key && process.env[key] === undefined) {
      process.env[key] = value;
    }
  }
}

loadDotEnv();

function intEnv(name, fallback) {
  const parsed = Number.parseInt(process.env[name] ?? '', 10);
  return Number.isFinite(parsed) ? parsed : fallback;
}

function boolEnv(name, fallback) {
  const val = process.env[name];
  if (val === undefined) return fallback;
  return val.toLowerCase() === 'true' || val === '1';
}

export function createConfig(overrides = {}) {
  const nodeEnv = overrides.nodeEnv ?? process.env.NODE_ENV ?? 'development';
  const isProd = nodeEnv === 'production';

  const config = {
    nodeEnv,
    isProd,
    port: overrides.port ?? intEnv('PORT', 4100),
    host: overrides.host ?? process.env.HOST ?? '0.0.0.0',
    dbPath: overrides.dbPath ?? process.env.DB_PATH ?? './data/auth.sqlite',

    jwtSecret:
      overrides.jwtSecret ??
      process.env.JWT_SECRET ??
      'dev_jwt_secret_change_me_in_production',
    otpSecret:
      overrides.otpSecret ??
      process.env.OTP_SECRET ??
      'dev_otp_secret_change_me_in_production',
    adminSecret:
      overrides.adminSecret ??
      process.env.ADMIN_SECRET ??
      'dev_admin_secret_change_me',

    accessTokenTtlSeconds:
      overrides.accessTokenTtlSeconds ?? intEnv('ACCESS_TOKEN_TTL_SECONDS', 900),
    refreshTokenTtlSeconds:
      overrides.refreshTokenTtlSeconds ?? intEnv('REFRESH_TOKEN_TTL_SECONDS', 2592000),
    otpTtlSeconds: overrides.otpTtlSeconds ?? intEnv('OTP_TTL_SECONDS', 300),
    otpMaxAttempts: overrides.otpMaxAttempts ?? intEnv('OTP_MAX_ATTEMPTS', 5),
    otpResendCooldownSeconds:
      overrides.otpResendCooldownSeconds ?? intEnv('OTP_RESEND_COOLDOWN_SECONDS', 30),
    defaultAppDailyOtpLimit:
      overrides.defaultAppDailyOtpLimit ?? intEnv('DEFAULT_APP_DAILY_OTP_LIMIT', 50),
    deviceTrustTtlSeconds:
      overrides.deviceTrustTtlSeconds ?? intEnv('DEVICE_TRUST_TTL_SECONDS', 2592000),

    rateLimitIpMax: overrides.rateLimitIpMax ?? intEnv('RATE_LIMIT_IP_MAX', 60),
    rateLimitIpWindowSeconds:
      overrides.rateLimitIpWindowSeconds ?? intEnv('RATE_LIMIT_IP_WINDOW_SECONDS', 900),
    rateLimitIdentifierMax:
      overrides.rateLimitIdentifierMax ?? intEnv('RATE_LIMIT_IDENTIFIER_MAX', 5),
    rateLimitIdentifierWindowSeconds:
      overrides.rateLimitIdentifierWindowSeconds ??
      intEnv('RATE_LIMIT_IDENTIFIER_WINDOW_SECONDS', 600),

    devReturnOtp:
      overrides.devReturnOtp ?? (isProd ? false : boolEnv('DEV_RETURN_OTP', true)),

    seedDemoApp: overrides.seedDemoApp ?? boolEnv('SEED_DEMO_APP', !isProd),
    demoAppApiKey:
      overrides.demoAppApiKey ?? process.env.DEMO_APP_API_KEY ?? 'demo_app_key_change_me',

    providers: {
      email: overrides.emailProvider ?? process.env.EMAIL_PROVIDER ?? 'console',
      emailFallback:
        overrides.emailFallbackProvider ?? process.env.EMAIL_FALLBACK_PROVIDER ?? '',
      sms: overrides.smsProvider ?? process.env.SMS_PROVIDER ?? 'console',
      whatsapp: overrides.whatsappProvider ?? process.env.WHATSAPP_PROVIDER ?? 'console',
    },

    providerConfig: {
      smtpHost: overrides.smtpHost ?? process.env.SMTP_HOST ?? 'smtp.gmail.com',
      smtpPort: overrides.smtpPort ?? intEnv('SMTP_PORT', 465),
      smtpSecure: overrides.smtpSecure ?? boolEnv('SMTP_SECURE', true),
      smtpUser: overrides.smtpUser ?? process.env.SMTP_USER ?? '',
      smtpPass: overrides.smtpPass ?? process.env.SMTP_PASS ?? '',
      smtpFrom: overrides.smtpFrom ?? process.env.SMTP_FROM ?? '',
      resendApiKey: process.env.RESEND_API_KEY ?? '',
      emailFrom: process.env.EMAIL_FROM ?? 'Auth <no-reply@example.com>',
      brevoApiKey: process.env.BREVO_API_KEY ?? '',
      brevoSenderEmail: process.env.BREVO_SENDER_EMAIL ?? 'no-reply@example.com',
      brevoSenderName: process.env.BREVO_SENDER_NAME ?? 'Auth',
      mailgunApiKey: process.env.MAILGUN_API_KEY ?? '',
      mailgunDomain: process.env.MAILGUN_DOMAIN ?? '',
      msg91AuthKey: process.env.MSG91_AUTH_KEY ?? '',
      msg91TemplateId: process.env.MSG91_TEMPLATE_ID ?? '',
      twilioAccountSid: process.env.TWILIO_ACCOUNT_SID ?? '',
      twilioAuthToken: process.env.TWILIO_AUTH_TOKEN ?? '',
      twilioFromNumber: process.env.TWILIO_FROM_NUMBER ?? '',
      fast2smsApiKey: process.env.FAST2SMS_API_KEY ?? '',
      awsAccessKeyId: process.env.AWS_ACCESS_KEY_ID ?? '',
      awsSecretAccessKey: process.env.AWS_SECRET_ACCESS_KEY ?? '',
      awsRegion: process.env.AWS_REGION ?? 'ap-south-1',
      awsSnsSenderId: process.env.AWS_SNS_SENDER_ID ?? '',
      whatsappAccessToken: process.env.WHATSAPP_ACCESS_TOKEN ?? '',
      whatsappPhoneNumberId: process.env.WHATSAPP_PHONE_NUMBER_ID ?? '',
      whatsappTemplateName: process.env.WHATSAPP_TEMPLATE_NAME ?? 'otp_verification',
      whatsappTemplateLang: process.env.WHATSAPP_TEMPLATE_LANG ?? 'en_US',
    },
  };

  if (isProd) {
    if (
      config.jwtSecret.includes('change_me') ||
      config.otpSecret.includes('change_me') ||
      config.adminSecret.includes('change_me')
    ) {
      throw new Error(
        'Refusing to start in production with default secrets. Set JWT_SECRET, OTP_SECRET, and ADMIN_SECRET.'
      );
    }
  }

  return config;
}
