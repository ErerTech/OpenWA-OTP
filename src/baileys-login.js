import path from 'node:path';
import makeWASocket, {
  DisconnectReason,
  fetchLatestBaileysVersion,
} from '@whiskeysockets/baileys';
import pino from 'pino';
import { useAtomicFileAuthState } from './atomic-auth-state.js';
import { getAuthRootDir } from './store.js';

const phoneNumber = (process.argv[2] || '').replace(/\D/g, '');
if (!phoneNumber) {
  console.error('Usage: node src/baileys-login.js <phone_with_country_code>');
  process.exit(1);
}

let pairingRequested = false;

async function start() {
  const authDir = path.join(getAuthRootDir(), 'cli_default');
  const { state, saveCreds } = await useAtomicFileAuthState(authDir);
  const { version } = await fetchLatestBaileysVersion();

  const sock = makeWASocket({
    version,
    auth: state,
    logger: pino({ level: 'silent' }),
    printQRInTerminal: false,
    browser: ['Ubuntu', 'Chrome', '20.0.04'],
  });

  sock.ev.on('creds.update', () => {
    saveCreds().catch(() => {});
  });

  sock.ev.on('connection.update', async (update) => {
    const { connection, lastDisconnect } = update;

    if (connection === 'open') {
      console.log('WHATSAPP_CONNECTED');
    }

    if (connection === 'close') {
      const code = lastDisconnect?.error?.output?.statusCode;
      const shouldReconnect = code !== DisconnectReason.loggedOut;
      console.log('CONNECTION_CLOSED code:', code, 'reconnect:', shouldReconnect);
      if (shouldReconnect) {
        setTimeout(() => start(), 2000);
      }
    }
  });

  if (!sock.authState.creds.registered && !pairingRequested) {
    pairingRequested = true;
    setTimeout(async () => {
      try {
        const code = await sock.requestPairingCode(phoneNumber);
        const formatted = code?.match(/.{1,4}/g)?.join('-') || code;
        console.log(`PAIRING_CODE: ${formatted}`);
      } catch (err) {
        console.error('PAIRING_ERROR:', err?.message || err);
        process.exit(1);
      }
    }, 3000);
  }
}

start();
