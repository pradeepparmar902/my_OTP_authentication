import { createAuthServer } from './app.js';

export { createAuthServer };

// Always call listen() directly so managed Node hosts (e.g. Hostinger lsnode) work properly.
const instance = createAuthServer();
instance.start().then(({ port }) => {
  console.log(`OTP Auth Server running at http://localhost:${port}`);
  console.log(`Interactive Demo UI:   http://localhost:${port}/`);
  console.log(
    `Providers:             email=${instance.config.providers.email}, sms=${instance.config.providers.sms}, whatsapp=${instance.config.providers.whatsapp}`
  );
  if (instance.config.seedDemoApp) {
    console.log(`Demo App API Key:      ${instance.config.demoAppApiKey}`);
  }
});
