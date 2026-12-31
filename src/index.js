import 'dotenv/config';
import { createApp } from './app.js';
import { isProductionMissingPassword } from './auth.js';
import { sanitizeForLog } from './redact.js';
import { initWhatsApp, shutdownWhatsApp } from './whatsapp.js';

const PORT = Number(process.env.PORT || 3000);

if (isProductionMissingPassword()) {
  console.error('[FATAL] NODE_ENV=production requires ADMIN_PASSWORD (>= 12 characters). Refusing to start.');
  process.exit(1);
}

const app = createApp();

const server = app.listen(PORT, () => {
  console.log(
    `OpenWA-OTP running on port ${PORT} (env: ${process.env.NODE_ENV || 'development'}, webUI: ${process.env.DISABLE_WEB_UI === 'true' ? 'disabled' : 'enabled'})`
  );
  initWhatsApp().catch((err) => console.error('WhatsApp startup failed:', sanitizeForLog(err)));
});

let shuttingDown = false;
function gracefulShutdown(signal) {
  if (shuttingDown) return;
  shuttingDown = true;
  console.log(`Received ${signal}; shutting down gracefully...`);
  shutdownWhatsApp();
  server.close(() => {
    process.exit(0);
  });
  setTimeout(() => process.exit(0), 5000).unref();
}

process.on('SIGTERM', () => gracefulShutdown('SIGTERM'));
process.on('SIGINT', () => gracefulShutdown('SIGINT'));
