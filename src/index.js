import 'dotenv/config';
import { createApp } from './app.js';
import { isProductionMissingPassword } from './auth.js';
import { sanitizeForLog } from './redact.js';
import { initWhatsApp } from './whatsapp.js';

const PORT = Number(process.env.PORT || 3000);

if (isProductionMissingPassword()) {
  console.warn('[SECURITY WARNING] NODE_ENV=production but ADMIN_PASSWORD is not set.');
}

const app = createApp();

app.listen(PORT, () => {
  console.log(`OpenWA-OTP running on port ${PORT} (env: ${process.env.NODE_ENV || 'development'})`);
  initWhatsApp().catch((err) => console.error('WhatsApp startup failed:', sanitizeForLog(err)));
});
