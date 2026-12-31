import path from 'node:path';
import makeWASocket, {
  DisconnectReason,
  fetchLatestBaileysVersion,
} from '@whiskeysockets/baileys';
import pino from 'pino';
import { useAtomicFileAuthState } from './atomic-auth-state.js';
import { getAuthRootDir } from './store.js';
import { sanitizeForLog } from './redact.js';

const phoneNumber = (process.argv[2] || '').replace(/\D/g, '');
if (!phoneNumber || phoneNumber.length < 10 || phoneNumber.length > 15) {
  console.error('Usage: node src/baileys-login.js <phone_with_country_code>');
  process.exit(1);
}

const MAX_RETRIES = 5;
let pairingRequested = false;
let retries = 0;
let activeSock = null;
let reconnectTimer = null;

function cleanupSocket() {
  if (reconnectTimer) {
    clearTimeout(reconnectTimer);
    reconnectTimer = null;
  }
  if (activeSock) {
    try {
      activeSock.ev?.removeAllListeners?.();
      activeSock.end?.(undefined);
    } catch {
      // ignore close errors
    }
    activeSock = null;
  }
}

async function start() {
  cleanupSocket();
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
  activeSock = sock;

  sock.ev.on('creds.update', () => {
    saveCreds().catch(() => {});
  });

  sock.ev.on('connection.update', async (update) => {
    const { connection, lastDisconnect } = update;

    if (connection === 'open') {
      console.log('WHATSAPP_CONNECTED');
      retries = 0;
    }

    if (connection === 'close') {
      const code = lastDisconnect?.error?.output?.statusCode;
      const shouldReconnect = code !== DisconnectReason.loggedOut && retries < MAX_RETRIES;
      console.log('CONNECTION_CLOSED code:', code, 'reconnect:', shouldReconnect);
      cleanupSocket();
      if (shouldReconnect) {
        retries += 1;
        const backoffMs = Math.min(2000 * 2 ** (retries - 1), 30_000);
        reconnectTimer = setTimeout(() => {
          start().catch((err) => {
            console.error('RECONNECT_ERROR:', sanitizeForLog(err));
            process.exit(1);
          });
        }, backoffMs);
      } else {
        process.exit(code === DisconnectReason.loggedOut ? 0 : 1);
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
        console.error('PAIRING_ERROR:', sanitizeForLog(err));
        cleanupSocket();
        process.exit(1);
      }
    }, 3000);
  }
}

process.on('SIGINT', () => {
  cleanupSocket();
  process.exit(0);
});
process.on('SIGTERM', () => {
  cleanupSocket();
  process.exit(0);
});

start().catch((err) => {
  console.error('STARTUP_ERROR:', sanitizeForLog(err));
  process.exit(1);
});
