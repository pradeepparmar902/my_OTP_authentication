/**
 * Meta WhatsApp Cloud API OTP provider.
 * Uses an approved Authentication template with a single OTP parameter.
 */
export function createMetaWhatsAppProvider({
  whatsappAccessToken,
  whatsappPhoneNumberId,
  whatsappTemplateName,
  whatsappTemplateLang = 'en_US',
}) {
  return {
    name: 'meta',
    async send({ to, otp, appName, expiresInSeconds }) {
      if (!whatsappAccessToken || !whatsappPhoneNumberId) {
        throw new Error(
          'WHATSAPP_ACCESS_TOKEN and WHATSAPP_PHONE_NUMBER_ID must be configured'
        );
      }
      const phone = to.replace(/^\+/, '');
      const templateName = whatsappTemplateName || 'otp_verification';
      const languageCode = whatsappTemplateLang || 'en_US';
      const mins = Math.max(1, Math.round((expiresInSeconds || 300) / 60));

      let payload;
      if (templateName === 'text') {
        // Free-form text mode (works inside Meta's 24-hour customer session window — great for free Test Account)
        payload = {
          messaging_product: 'whatsapp',
          to: phone,
          type: 'text',
          text: {
            body: `Your ${appName || 'App'} verification code is ${otp}. Valid for ${mins} minutes. Do not share this code.`,
          },
        };
      } else {
        // Meta's built-in "hello_world" template has no body parameters; OTP auth templates take 1 parameter
        const templatePayload =
          templateName === 'hello_world'
            ? { name: 'hello_world', language: { code: languageCode } }
            : {
                name: templateName,
                language: { code: languageCode },
                components: [
                  {
                    type: 'body',
                    parameters: [{ type: 'text', text: otp }],
                  },
                  {
                    type: 'button',
                    sub_type: 'url',
                    index: '0',
                    parameters: [{ type: 'text', text: otp }],
                  },
                ],
              };
        payload = {
          messaging_product: 'whatsapp',
          to: phone,
          type: 'template',
          template: templatePayload,
        };
      }

      const res = await fetch(
        `https://graph.facebook.com/v20.0/${whatsappPhoneNumberId}/messages`,
        {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${whatsappAccessToken}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify(payload),
        }
      );
      if (!res.ok) {
        const text = await res.text();
        throw new Error(`WhatsApp Cloud API error (${res.status}): ${text}`);
      }
      return { delivered: true, provider: 'meta' };
    },
  };
}
