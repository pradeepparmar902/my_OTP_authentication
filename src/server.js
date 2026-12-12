import http from 'node:http';
import { pathToFileURL } from 'node:url';
import { createConfig } from './config.js';
import { AuthDatabase } from './db/database.js';
import { RateLimiter } from './middleware/rateLimiter.js';
import { createProviders } from './providers/index.js';
import { createRequestHandler } from './routes/router.js';
import { AuthService } from './services/authService.js';

export function createAuthServer(configOverrides = {}) {
  const config = createConfig(configOverrides);
  const db = new AuthDatabase(config.dbPath);
  const rateLimiter = new RateLimiter();
  const providers = createProviders(config);
  const authService = new AuthService({ db, config, providers, rateLimiter });

  authService.seedDemoAppIfNeeded();

  const handler = createRequestHandler({ authService, config });
  const server = http.createServer(handler);

  return {
    server,
    handler,
    config,
    db,
    authService,
    rateLimiter,
    start() {
      return new Promise((resolve) => {
        server.listen(config.port, config.host, () => {
          const address = server.address();
          resolve({
            port: typeof address === 'object' ? address.port : config.port,
            host: config.host,
          });
        });
      });
    },
    stop() {
      return new Promise((resolve) => {
        server.close(() => {
          db.close();
          resolve();
        });
      });
    },
  };
}

// Start directly when executed via `node src/server.js`
const isDirectRun =
  process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;

if (isDirectRun) {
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
}
