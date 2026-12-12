/**
 * Development / Console OTP provider.
 * Prints the OTP to stdout so you can test locally without any paid SMS/Email account.
 */
export function createConsoleProvider() {
  return {
    name: 'console',
    async send({ to, channel, otp, appName, ttlSeconds, purpose = 'login', customSubject }) {
      if (customSubject && !otp) {
        console.log(
          `\n[OTP-AUTH:${channel.toUpperCase()}] App="${appName}" To="${to}" Subject="${customSubject}"\n`
        );
        return { delivered: true, provider: 'console' };
      }
      const minutes = Math.ceil((ttlSeconds || 300) / 60);
      console.log(
        `\n[OTP-AUTH:${channel.toUpperCase()}:${purpose.toUpperCase()}] App="${appName}" To="${to}" Code="${otp}" (expires in ${minutes}m)\n`
      );
      return { delivered: true, provider: 'console' };
    },
  };
}
