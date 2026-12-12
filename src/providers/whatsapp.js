/**
 * Meta WhatsApp Cloud API OTP provider.
 * Uses an approved Authentication template with a single OTP parameter.
 */
export function createMetaWhatsAppProvider({
  whatsappAccessToken,
  whatsappPhoneNumberId,
  whatsappTemplateName,
}) {
  return {
    name: 'meta',
    async send({ to, otp }) {
      if (!whatsappAccessToken || !whatsappPhoneNumberId) {
        throw new Error(
          'WHATSAPP_ACCESS_TOKEN and WHATSAPP_PHONE_NUMBER_ID must be configured'
        );
      }
      const phone = to.replace(/^\+/, '');
      const res = await fetch(
        `https://graph.facebook.com/v20.0/${whatsappPhoneNumberId}/messages`,
        {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${whatsappAccessToken}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            messaging_product: 'whatsapp',
            to: phone,
            type: 'template',
            template: {
              name: whatsappTemplateName || 'otp_verification',
              language: { code: 'en' },
              components: [
                {
                  type: 'body',
                  parameters: [{ type: 'text', text: otp }],
                },
              ],
            },
          }),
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
