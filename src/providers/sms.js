import crypto from 'node:crypto';

/**
 * Zero-dependency HTTP SMS OTP providers:
 * - MSG91    (India & global, very cost-effective for OTP)
 * - Fast2SMS (India)
 * - Twilio   (Global)
 * - AWS SNS  (Global — zero-dependency SigV4 signed Publish API)
 */

export function createMsg91Provider({ msg91AuthKey, msg91TemplateId }) {
  return {
    name: 'msg91',
    async send({ to, otp }) {
      if (!msg91AuthKey || !msg91TemplateId) {
        throw new Error('MSG91_AUTH_KEY and MSG91_TEMPLATE_ID must be configured');
      }
      // MSG91 expects phone without leading '+'
      const mobile = to.replace(/^\+/, '');
      const url = new URL('https://control.msg91.com/api/v5/otp');
      url.searchParams.set('template_id', msg91TemplateId);
      url.searchParams.set('mobile', mobile);
      url.searchParams.set('otp', otp);

      const res = await fetch(url, {
        method: 'POST',
        headers: {
          authkey: msg91AuthKey,
          'Content-Type': 'application/json',
        },
      });
      if (!res.ok) {
        const text = await res.text();
        throw new Error(`MSG91 API error (${res.status}): ${text}`);
      }
      return { delivered: true, provider: 'msg91' };
    },
  };
}

export function createTwilioProvider({
  twilioAccountSid,
  twilioAuthToken,
  twilioFromNumber,
}) {
  return {
    name: 'twilio',
    async send({ to, otp, appName, ttlSeconds }) {
      if (!twilioAccountSid || !twilioAuthToken || !twilioFromNumber) {
        throw new Error(
          'TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN, and TWILIO_FROM_NUMBER must be configured'
        );
      }
      const minutes = Math.ceil(ttlSeconds / 60);
      const form = new URLSearchParams({
        To: to,
        From: twilioFromNumber,
        Body: `Your ${appName} verification code is ${otp}. It expires in ${minutes} minutes.`,
      });
      const auth = Buffer.from(`${twilioAccountSid}:${twilioAuthToken}`).toString('base64');
      const res = await fetch(
        `https://api.twilio.com/2010-04-01/Accounts/${twilioAccountSid}/Messages.json`,
        {
          method: 'POST',
          headers: {
            Authorization: `Basic ${auth}`,
            'Content-Type': 'application/x-www-form-urlencoded',
          },
          body: form.toString(),
        }
      );
      if (!res.ok) {
        const text = await res.text();
        throw new Error(`Twilio API error (${res.status}): ${text}`);
      }
      return { delivered: true, provider: 'twilio' };
    },
  };
}

export function createFast2SmsProvider({ fast2smsApiKey }) {
  return {
    name: 'fast2sms',
    async send({ to, otp }) {
      if (!fast2smsApiKey) {
        throw new Error('FAST2SMS_API_KEY is not configured');
      }
      // Fast2SMS expects 10-digit Indian mobile number
      const numbers = to.replace(/^\+91/, '').replace(/^\+/, '');
      const res = await fetch('https://www.fast2sms.com/dev/bulkV2', {
        method: 'POST',
        headers: {
          authorization: fast2smsApiKey,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          route: 'otp',
          variables_values: otp,
          numbers,
        }),
      });
      if (!res.ok) {
        const text = await res.text();
        throw new Error(`Fast2SMS API error (${res.status}): ${text}`);
      }
      return { delivered: true, provider: 'fast2sms' };
    },
  };
}

function sha256Hex(data) {
  return crypto.createHash('sha256').update(data, 'utf8').digest('hex');
}

function hmacBuf(key, data) {
  return crypto.createHmac('sha256', key).update(data, 'utf8').digest();
}

/**
 * Zero-dependency AWS SNS SMS provider using AWS Signature Version 4 (SigV4).
 */
export function createAwsSnsProvider({
  awsAccessKeyId,
  awsSecretAccessKey,
  awsRegion = 'ap-south-1',
  awsSnsSenderId = '',
}) {
  return {
    name: 'aws_sns',
    async send({ to, otp, appName, ttlSeconds }) {
      if (!awsAccessKeyId || !awsSecretAccessKey || !awsRegion) {
        throw new Error('AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, and AWS_REGION must be configured');
      }

      const minutes = Math.ceil((ttlSeconds || 300) / 60);
      const message = `Your ${appName} verification code is ${otp}. It expires in ${minutes} minutes.`;
      const host = `sns.${awsRegion}.amazonaws.com`;
      const endpoint = `https://${host}/`;

      const params = new URLSearchParams({
        Action: 'Publish',
        Version: '2010-03-31',
        PhoneNumber: to,
        Message: message,
        'MessageAttributes.entry.1.Name': 'AWS.SNS.SMS.SMSType',
        'MessageAttributes.entry.1.Value.DataType': 'String',
        'MessageAttributes.entry.1.Value.StringValue': 'Transactional',
      });

      if (awsSnsSenderId) {
        params.set('MessageAttributes.entry.2.Name', 'AWS.SNS.SMS.SenderID');
        params.set('MessageAttributes.entry.2.Value.DataType', 'String');
        params.set('MessageAttributes.entry.2.Value.StringValue', awsSnsSenderId);
      }

      const body = params.toString();
      const now = new Date();
      const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, '');
      const dateStamp = amzDate.slice(0, 8);
      const contentType = 'application/x-www-form-urlencoded; charset=utf-8';

      const canonicalHeaders =
        `content-type:${contentType}\n` +
        `host:${host}\n` +
        `x-amz-date:${amzDate}\n`;
      const signedHeaders = 'content-type;host;x-amz-date';
      const canonicalRequest = [
        'POST',
        '/',
        '',
        canonicalHeaders,
        signedHeaders,
        sha256Hex(body),
      ].join('\n');

      const credentialScope = `${dateStamp}/${awsRegion}/sns/aws4_request`;
      const stringToSign = [
        'AWS4-HMAC-SHA256',
        amzDate,
        credentialScope,
        sha256Hex(canonicalRequest),
      ].join('\n');

      const kDate = hmacBuf(`AWS4${awsSecretAccessKey}`, dateStamp);
      const kRegion = hmacBuf(kDate, awsRegion);
      const kService = hmacBuf(kRegion, 'sns');
      const kSigning = hmacBuf(kService, 'aws4_request');
      const signature = crypto
        .createHmac('sha256', kSigning)
        .update(stringToSign, 'utf8')
        .digest('hex');

      const authorization =
        `AWS4-HMAC-SHA256 Credential=${awsAccessKeyId}/${credentialScope}, ` +
        `SignedHeaders=${signedHeaders}, Signature=${signature}`;

      const res = await fetch(endpoint, {
        method: 'POST',
        headers: {
          'Content-Type': contentType,
          'X-Amz-Date': amzDate,
          Authorization: authorization,
        },
        body,
      });

      if (!res.ok) {
        const text = await res.text();
        throw new Error(`AWS SNS API error (${res.status}): ${text.slice(0, 200)}`);
      }

      return { delivered: true, provider: 'aws_sns' };
    },
  };
}
