import { createConsoleProvider } from './console.js';
import {
  createBrevoProvider,
  createMailgunProvider,
  createResendProvider,
  createSmtpProvider,
} from './email.js';
import {
  createAwsSnsProvider,
  createFast2SmsProvider,
  createMsg91Provider,
  createTwilioProvider,
} from './sms.js';
import { createMetaWhatsAppProvider } from './whatsapp.js';

export function createProviders(config) {
  const consoleProvider = createConsoleProvider();
  const pc = config.providerConfig;

  const emailMap = {
    console: () => consoleProvider,
    gmail: () => createSmtpProvider(pc, 'gmail'),
    smtp: () => createSmtpProvider(pc, 'smtp'),
    resend: () => createResendProvider(pc),
    brevo: () => createBrevoProvider(pc),
    mailgun: () => createMailgunProvider(pc),
  };

  const smsMap = {
    console: () => consoleProvider,
    msg91: () => createMsg91Provider(pc),
    twilio: () => createTwilioProvider(pc),
    fast2sms: () => createFast2SmsProvider(pc),
    aws_sns: () => createAwsSnsProvider(pc),
  };

  const whatsappMap = {
    console: () => consoleProvider,
    meta: () => createMetaWhatsAppProvider(pc),
  };

  const resolve = (map, selected, channel) => {
    const factory = map[selected];
    if (!factory) {
      throw new Error(`Unknown ${channel} provider: "${selected}"`);
    }
    return factory();
  };

  const primaryEmail = resolve(emailMap, config.providers.email, 'email');
  const fallbackName = String(config.providers.emailFallback || '').trim().toLowerCase();

  let emailProvider = primaryEmail;
  if (fallbackName && fallbackName !== config.providers.email) {
    const fallbackEmail = resolve(emailMap, fallbackName, 'email fallback');
    emailProvider = {
      name: `${primaryEmail.name}+${fallbackEmail.name}`,
      async send(payload) {
        try {
          return await primaryEmail.send(payload);
        } catch (primaryErr) {
          console.warn(
            `[OTP-AUTH] Primary email provider "${primaryEmail.name}" failed (${primaryErr.message}); falling back to "${fallbackEmail.name}".`
          );
          const result = await fallbackEmail.send(payload);
          return { ...result, fallbackUsed: true };
        }
      },
    };
  }

  return {
    email: emailProvider,
    sms: resolve(smsMap, config.providers.sms, 'sms'),
    whatsapp: resolve(whatsappMap, config.providers.whatsapp, 'whatsapp'),
  };
}
