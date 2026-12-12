import net from 'node:net';
import tls from 'node:tls';

/**
 * Zero-dependency Email OTP providers:
 * - Gmail / SMTP (free with Gmail App Password, ~500 emails/day, no domain needed)
 * - Brevo  (https://brevo.com)  — 300 emails/day free, no domain needed
 * - Resend (https://resend.com) — 3,000 emails/mo free
 * - Mailgun (https://mailgun.com)
 */

const PURPOSE_COPY = {
  login: {
    subjectPrefix: 'verification code',
    heading: 'Sign-in verification code',
    intro: 'Use the code below to complete your sign-in.',
  },
  signup: {
    subjectPrefix: 'email verification code',
    heading: 'Verify your email address',
    intro: 'Use the code below to verify your email and finish creating your account.',
  },
  signin_2fa: {
    subjectPrefix: 'sign-in OTP code',
    heading: 'Complete your sign-in',
    intro: 'Your password was verified. Enter the 6-digit code below to finish signing in.',
  },
  password_reset: {
    subjectPrefix: 'password reset code',
    heading: 'Reset your password',
    intro: 'Use the code below to reset your password. If you did not request a reset, ignore this email.',
  },
  app_register: {
    subjectPrefix: 'app registration verification code',
    heading: 'Verify your email to generate your API key',
    intro: 'Use the code below to verify your email and create your website-restricted app API key.',
  },
};

function buildEmailContent({ otp, appName, ttlSeconds, purpose = 'login', customSubject, customHtml }) {
  if (customSubject && customHtml) {
    return { subject: customSubject, html: customHtml };
  }

  const copy = PURPOSE_COPY[purpose] || PURPOSE_COPY.login;
  const minutes = Math.ceil((ttlSeconds || 300) / 60);
  const subject = `${otp} is your ${appName} ${copy.subjectPrefix}`;
  const html = `
    <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; max-width: 480px; margin: 0 auto; padding: 24px;">
      <h2 style="margin: 0 0 12px; color: #111827;">${copy.heading}</h2>
      <p style="color: #4b5563; line-height: 1.5;">${copy.intro} It expires in <strong>${minutes} minutes</strong>.</p>
      <div style="font-size: 32px; font-weight: 700; letter-spacing: 8px; padding: 16px 24px; background: #f3f4f6; border-radius: 8px; text-align: center; margin: 20px 0; color: #111827;">
        ${otp}
      </div>
      <p style="color: #6b7280; font-size: 13px;">If you did not request this code, you can safely ignore this email.</p>
    </div>
  `.trim();

  return { subject, html };
}

function extractEmailAddress(fromHeader) {
  const match = String(fromHeader || '').match(/<([^>]+)>/);
  return (match ? match[1] : String(fromHeader || '')).trim();
}

/**
 * Minimal RFC 5321 SMTP client using Node's built-in net & tls modules.
 * Supports implicit TLS (port 465) and STARTTLS (port 587).
 */
async function sendViaSmtp({ host, port, secure, user, pass, from, to, subject, html, timeoutMs = 15000 }) {
  const fromAddr = extractEmailAddress(from);
  let socket;

  const connectPlain = () =>
    new Promise((resolve, reject) => {
      const s = net.connect({ host, port }, () => resolve(s));
      s.once('error', reject);
    });

  const connectTls = () =>
    new Promise((resolve, reject) => {
      const s = tls.connect({ host, port, servername: host }, () => resolve(s));
      s.once('error', reject);
    });

  const upgradeToTls = (plainSocket) =>
    new Promise((resolve, reject) => {
      const s = tls.connect({ socket: plainSocket, servername: host }, () => resolve(s));
      s.once('error', reject);
    });

  let buffer = '';
  let pendingResolve = null;
  let pendingReject = null;

  const attachListeners = (sock) => {
    buffer = '';
    sock.setEncoding('utf8');
    sock.setTimeout(timeoutMs, () => {
      const err = new Error(`SMTP timeout after ${timeoutMs}ms`);
      if (pendingReject) {
        const rej = pendingReject;
        pendingResolve = null;
        pendingReject = null;
        rej(err);
      }
      sock.destroy();
    });
    sock.on('data', (chunk) => {
      buffer += chunk;
      // SMTP response ends with a line matching /^\d{3} .*\r?\n$/
      const lines = buffer.split(/\r?\n/);
      // Keep incomplete trailing fragment in buffer
      const incomplete = lines.pop();
      const completeLines = [];
      for (const line of lines) {
        if (line.length) completeLines.push(line);
      }
      const last = completeLines[completeLines.length - 1];
      if (last && /^\d{3} /.test(last) && pendingResolve) {
        const res = pendingResolve;
        pendingResolve = null;
        pendingReject = null;
        buffer = incomplete || '';
        res({
          code: Number.parseInt(last.slice(0, 3), 10),
          message: completeLines.join('\n'),
        });
      }
    });
    sock.on('error', (err) => {
      if (pendingReject) {
        const rej = pendingReject;
        pendingResolve = null;
        pendingReject = null;
        rej(err);
      }
    });
  };

  const readResponse = () =>
    new Promise((resolve, reject) => {
      pendingResolve = resolve;
      pendingReject = reject;
    });

  const sendCommand = async (cmd, expectedCodes, label) => {
    const respPromise = readResponse();
    socket.write(`${cmd}\r\n`);
    const resp = await respPromise;
    if (!expectedCodes.includes(resp.code)) {
      const safeLabel = label || cmd.split(' ')[0];
      throw new Error(`SMTP error on "${safeLabel}" (${resp.code})`);
    }
    return resp;
  };

  try {
    socket = secure ? await connectTls() : await connectPlain();
    attachListeners(socket);

    const greeting = await readResponse();
    if (greeting.code !== 220) {
      throw new Error(`SMTP greeting failed: ${greeting.message}`);
    }

    await sendCommand('EHLO localhost', [250]);

    if (!secure) {
      await sendCommand('STARTTLS', [220]);
      socket.removeAllListeners('data');
      socket.removeAllListeners('error');
      socket.removeAllListeners('timeout');
      socket = await upgradeToTls(socket);
      attachListeners(socket);
      await sendCommand('EHLO localhost', [250]);
    }

    if (user && pass) {
      await sendCommand('AUTH LOGIN', [334], 'AUTH LOGIN');
      await sendCommand(Buffer.from(user, 'utf8').toString('base64'), [334], 'AUTH USER');
      await sendCommand(Buffer.from(pass, 'utf8').toString('base64'), [235], 'AUTH PASS');
    }

    await sendCommand(`MAIL FROM:<${fromAddr}>`, [250]);
    await sendCommand(`RCPT TO:<${to}>`, [250, 251]);
    await sendCommand('DATA', [354]);

    const safeBody = html.replace(/\r?\n/g, '\r\n').replace(/^\./gm, '..');
    const encodedSubject = `=?UTF-8?B?${Buffer.from(subject, 'utf8').toString('base64')}?=`;
    const message = [
      `From: ${from}`,
      `To: <${to}>`,
      `Subject: ${encodedSubject}`,
      `Date: ${new Date().toUTCString()}`,
      'MIME-Version: 1.0',
      'Content-Type: text/html; charset=UTF-8',
      '',
      safeBody,
      '.',
    ].join('\r\n');

    await sendCommand(message, [250], 'DATA_BODY');
    try {
      await sendCommand('QUIT', [221]);
    } catch {
      // Ignore QUIT errors after successful delivery
    }
  } finally {
    if (socket && !socket.destroyed) {
      socket.end();
    }
  }
}

export function createSmtpProvider(
  { smtpHost, smtpPort, smtpSecure, smtpUser, smtpPass, smtpFrom, emailFrom },
  providerName = 'smtp'
) {
  return {
    name: providerName,
    async send({ to, otp, appName, ttlSeconds, purpose, customSubject, customHtml }) {
      const host = smtpHost || (providerName === 'gmail' ? 'smtp.gmail.com' : '');
      const port = smtpPort || (smtpSecure === false ? 587 : 465);
      const secure = smtpSecure !== undefined ? smtpSecure : port === 465;

      if (!host || !smtpUser || !smtpPass) {
        throw new Error(
          'SMTP_HOST, SMTP_USER, and SMTP_PASS (Gmail App Password) must be configured'
        );
      }

      const from = smtpFrom || `${appName} <${smtpUser}>` || emailFrom;
      const { subject, html } = buildEmailContent({
        otp,
        appName,
        ttlSeconds,
        purpose,
        customSubject,
        customHtml,
      });

      await sendViaSmtp({ host, port, secure, user: smtpUser, pass: smtpPass, from, to, subject, html });
      return { delivered: true, provider: providerName };
    },
  };
}

export function createResendProvider({ resendApiKey, emailFrom }) {
  return {
    name: 'resend',
    async send({ to, otp, appName, ttlSeconds, purpose, customSubject, customHtml }) {
      if (!resendApiKey) throw new Error('RESEND_API_KEY is not configured');
      const { subject, html } = buildEmailContent({
        otp,
        appName,
        ttlSeconds,
        purpose,
        customSubject,
        customHtml,
      });
      const res = await fetch('https://api.resend.com/emails', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${resendApiKey}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          from: emailFrom,
          to: [to],
          subject,
          html,
        }),
      });
      if (!res.ok) {
        const text = await res.text();
        throw new Error(`Resend API error (${res.status}): ${text}`);
      }
      return { delivered: true, provider: 'resend' };
    },
  };
}

export function createBrevoProvider({ brevoApiKey, brevoSenderEmail, brevoSenderName }) {
  return {
    name: 'brevo',
    async send({ to, otp, appName, ttlSeconds, purpose, customSubject, customHtml }) {
      if (!brevoApiKey) throw new Error('BREVO_API_KEY is not configured');
      const { subject, html } = buildEmailContent({
        otp,
        appName,
        ttlSeconds,
        purpose,
        customSubject,
        customHtml,
      });
      const res = await fetch('https://api.brevo.com/v3/smtp/email', {
        method: 'POST',
        headers: {
          'api-key': brevoApiKey,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          sender: { name: brevoSenderName || appName, email: brevoSenderEmail },
          to: [{ email: to }],
          subject,
          htmlContent: html,
        }),
      });
      if (!res.ok) {
        const text = await res.text();
        throw new Error(`Brevo API error (${res.status}): ${text}`);
      }
      return { delivered: true, provider: 'brevo' };
    },
  };
}

export function createMailgunProvider({ mailgunApiKey, mailgunDomain, emailFrom }) {
  return {
    name: 'mailgun',
    async send({ to, otp, appName, ttlSeconds, purpose, customSubject, customHtml }) {
      if (!mailgunApiKey || !mailgunDomain) {
        throw new Error('MAILGUN_API_KEY and MAILGUN_DOMAIN must be configured');
      }
      const { subject, html } = buildEmailContent({
        otp,
        appName,
        ttlSeconds,
        purpose,
        customSubject,
        customHtml,
      });
      const form = new URLSearchParams({
        from: emailFrom,
        to,
        subject,
        html,
      });
      const auth = Buffer.from(`api:${mailgunApiKey}`).toString('base64');
      const res = await fetch(`https://api.mailgun.net/v3/${mailgunDomain}/messages`, {
        method: 'POST',
        headers: {
          Authorization: `Basic ${auth}`,
          'Content-Type': 'application/x-www-form-urlencoded',
        },
        body: form.toString(),
      });
      if (!res.ok) {
        const text = await res.text();
        throw new Error(`Mailgun API error (${res.status}): ${text}`);
      }
      return { delivered: true, provider: 'mailgun' };
    },
  };
}
