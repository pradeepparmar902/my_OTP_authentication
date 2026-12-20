import http from 'node:http';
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
        const onListening = () => {
          const address = server.address();
          resolve({
            port: typeof address === 'object' && address ? address.port : config.port,
            host: config.host,
          });
        };
        if (config.host && config.host !== '0.0.0.0') {
          server.listen(config.port, config.host, onListening);
        } else {
          server.listen(config.port, onListening);
        }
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
