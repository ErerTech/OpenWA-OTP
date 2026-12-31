import { test, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const TMP_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'openwa-otp-test-'));
process.env.OPENWA_DATA_DIR = TMP_DIR;
process.env.NODE_ENV = 'test';
process.env.OTP_PEPPER = 'test-pepper-secret-for-unit-tests-123456';
process.env.JWT_SECRET = 'test-jwt-secret-for-unit-tests-123456';

const { createApp } = await import('../src/app.js');
const {
  resetStoreForTests,
  createApp: createStoreApp,
  updateSettings,
  getSenderById,
  listLogs,
  getDbPath,
  LEGACY_DEFAULT_TEMPLATE,
} = await import('../src/store.js');
const {
  resetOtpStateForTests,
  saveOtp,
  verifyOtp,
  hashOtp,
  renderOtpMessage,
} = await import('../src/otp.js');
const { maskPhone, sanitizeForLog } = await import('../src/redact.js');
const {
  configureWhatsAppForTests,
  registerMockSenderForTests,
  resetWhatsAppForTests,
} = await import('../src/whatsapp.js');
const {
  useAtomicFileAuthState,
  writeAtomicJsonFile,
  readAtomicJsonFile,
} = await import('../src/atomic-auth-state.js');

let server;
let baseUrl;
let appRecord;
let apiKey;

before(async () => {
  const expressApp = createApp();
  await new Promise((resolve) => {
    server = expressApp.listen(0, '127.0.0.1', resolve);
  });
  const addr = server.address();
  baseUrl = `http://127.0.0.1:${addr.port}`;
});

after(async () => {
  if (server) {
    await new Promise((resolve) => server.close(resolve));
  }
  fs.rmSync(TMP_DIR, { recursive: true, force: true });
});

beforeEach(() => {
  resetWhatsAppForTests();
  const dataPath = path.join(TMP_DIR, 'db.json');
  const bakPath = path.join(TMP_DIR, 'db.json.bak');
  fs.rmSync(dataPath, { force: true });
  fs.rmSync(bakPath, { force: true });
  resetStoreForTests(TMP_DIR);
  resetOtpStateForTests();
  updateSettings({
    minDelayMs: 0,
    maxDelayMs: 0,
    recipientCooldownSeconds: 60,
    maxOtpsPerPhonePerHour: 5,
    maxPerHour: 25,
    dailyCap: 150,
    circuitBreakerThreshold: 3,
    cooldownMinutes: 15,
    spintaxEnabled: true,
    composingPresence: false,
  });
  configureWhatsAppForTests({
    provider: 'baileys',
    presenceMinMs: 0,
    presenceMaxMs: 0,
    alertWebhookUrl: '',
    metaConfig: {
      apiVersion: 'v21.0',
      phoneNumberId: '',
      accessToken: '',
      templateName: 'otp_verification',
      templateLang: 'en_US',
    },
  });
  const created = createStoreApp({ name: 'EthBids', slug: 'ethbids' });
  appRecord = created.app;
  apiKey = created.apiKey;
});

async function postJson(urlPath, body, headers = {}) {
  const res = await fetch(`${baseUrl}${urlPath}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...headers },
    body: JSON.stringify(body),
  });
  const json = await res.json().catch(() => ({}));
  return { status: res.status, headers: res.headers, json };
}

test('not_on_whatsapp returns 404, skips sendMessage, does not penalize sender, and does not fall back to Meta', async () => {
  let sendMessageCalled = false;
  let metaFetchCalled = false;

  configureWhatsAppForTests({
    provider: 'hybrid',
    metaConfig: {
      apiVersion: 'v21.0',
      phoneNumberId: '12345',
      accessToken: 'meta-token',
      templateName: 'otp_verification',
      templateLang: 'en_US',
    },
    fetchImpl: async () => {
      metaFetchCalled = true;
      return new Response(JSON.stringify({ messages: [{ id: 'meta-1' }] }), { status: 200 });
    },
  });

  registerMockSenderForTests({
    id: 'sender_a',
    label: 'Sender A',
    phone: '+251911111111',
    sock: {
      onWhatsApp: async () => [{ exists: false }],
      sendMessage: async () => {
        sendMessageCalled = true;
        return { key: { id: 'msg-1' } };
      },
    },
  });

  const res = await postJson(
    '/api/v1/apps/ethbids/send-otp',
    { phone: '251911223344' },
    { 'x-api-key': apiKey }
  );

  assert.equal(res.status, 404);
  assert.equal(res.json.ok, false);
  assert.equal(res.json.error, 'not_on_whatsapp');
  assert.equal(sendMessageCalled, false);
  assert.equal(metaFetchCalled, false);

  const sender = getSenderById('sender_a');
  assert.equal(sender.status, 'active');
  assert.equal(sender.consecutiveFailures, 0);
  assert.equal(sender.counters.totalFailed, 0);
});

test('sender circuit breaker trips on 401/loggedOut, fails over to healthy LRU sender, and fires ALERT_WEBHOOK_URL', async () => {
  const alerts = [];
  let senderBSent = false;

  configureWhatsAppForTests({
    provider: 'baileys',
    alertWebhookUrl: 'https://alerts.example.test/webhook',
    fetchImpl: async (_url, opts) => {
      alerts.push(JSON.parse(opts.body));
      return new Response('{}', { status: 200 });
    },
  });

  registerMockSenderForTests({
    id: 'sender_1',
    label: 'Primary SIM',
    phone: '+251911000001',
    sock: {
      onWhatsApp: async () => [{ exists: true }],
      sendMessage: async () => {
        const err = new Error('loggedOut 401');
        err.output = { statusCode: 401 };
        throw err;
      },
    },
  });

  registerMockSenderForTests({
    id: 'sender_2',
    label: 'Backup SIM',
    phone: '+251911000002',
    sock: {
      onWhatsApp: async () => [{ exists: true }],
      sendMessage: async () => {
        senderBSent = true;
        return { key: { id: 'msg-backup' } };
      },
    },
  });

  const res = await postJson(
    '/api/v1/apps/ethbids/send-otp',
    { phone: '251922334455' },
    { 'x-api-key': apiKey }
  );

  assert.equal(res.status, 200);
  assert.equal(res.json.ok, true);
  assert.equal(res.json.messageId, 'msg-backup');
  assert.equal(senderBSent, true);

  const s1 = getSenderById('sender_1');
  assert.equal(s1.status, 'unhealthy');
  assert.equal(alerts.length, 1);
  assert.equal(alerts[0].event, 'sender_circuit_open');
  assert.equal(alerts[0].senderId, 'sender_1');
  assert.equal(alerts[0].status, 'unhealthy');
});

test('consecutive transient failures reaching threshold open the circuit breaker and fire alert webhook', async () => {
  const alerts = [];
  updateSettings({ recipientCooldownSeconds: 0, circuitBreakerThreshold: 3, cooldownMinutes: 15 });

  configureWhatsAppForTests({
    provider: 'baileys',
    alertWebhookUrl: 'https://alerts.example.test/webhook',
    fetchImpl: async (_url, opts) => {
      alerts.push(JSON.parse(opts.body));
      return new Response('{}', { status: 200 });
    },
  });

  const failingSock = {
    onWhatsApp: async () => [{ exists: true }],
    sendMessage: async () => {
      throw new Error('temporary network drop');
    },
  };

  // Attempts 1, 2, 3
  for (let attempt = 1; attempt <= 3; attempt += 1) {
    registerMockSenderForTests({
      id: 'sender_flaky',
      label: 'Flaky SIM',
      phone: '+251911000099',
      sock: failingSock,
    });
    // Preserve consecutive failure count across re-enables for attempts 2 and 3
    if (attempt > 1) {
      const s = getSenderById('sender_flaky');
      s.consecutiveFailures = attempt - 1;
      s.status = 'active';
      s.cooldownUntil = null;
    }

    const res = await postJson(
      '/api/v1/apps/ethbids/send-otp',
      { phone: '251933445566' },
      { 'x-api-key': apiKey }
    );
    assert.equal(res.status, 502);
  }

  const sender = getSenderById('sender_flaky');
  assert.equal(sender.status, 'unhealthy');
  assert.equal(sender.consecutiveFailures, 3);
  assert.equal(alerts.length, 1);
  assert.equal(alerts[0].consecutiveFailures, 3);
});

test('hybrid mode automatically fails over to Meta Cloud API when no Baileys sender is ready or hourly cap is reached', async () => {
  const metaCalls = [];

  configureWhatsAppForTests({
    provider: 'hybrid',
    metaConfig: {
      apiVersion: 'v21.0',
      phoneNumberId: '999888',
      accessToken: 'meta-secret-token',
      templateName: 'otp_verification',
      templateLang: 'en_US',
    },
    fetchImpl: async (url, opts) => {
      metaCalls.push({ url: String(url), body: JSON.parse(opts.body) });
      return new Response(JSON.stringify({ messages: [{ id: 'wamid.hybrid.1' }] }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    },
  });

  // Case 1: 0 Baileys senders connected
  const res1 = await postJson(
    '/api/v1/apps/ethbids/send-otp',
    { phone: '251944556677' },
    { 'x-api-key': apiKey }
  );
  assert.equal(res1.status, 200);
  assert.equal(res1.json.messageId, 'wamid.hybrid.1');
  assert.equal(metaCalls.length, 1);

  // Case 2: Baileys sender hits SENDER_MAX_PER_HOUR (maxPerHour = 1)
  updateSettings({ maxPerHour: 1, recipientCooldownSeconds: 0 });
  let baileysSent = 0;
  registerMockSenderForTests({
    id: 'sender_cap',
    label: 'Capped SIM',
    sock: {
      onWhatsApp: async () => [{ exists: true }],
      sendMessage: async () => {
        baileysSent += 1;
        return { key: { id: 'baileys-1' } };
      },
    },
  });

  const res2 = await postJson(
    '/api/v1/apps/ethbids/send-otp',
    { phone: '251955667788' },
    { 'x-api-key': apiKey }
  );
  assert.equal(res2.status, 200);
  assert.equal(res2.json.messageId, 'baileys-1');
  assert.equal(baileysSent, 1);

  // Next send must see sender_cap at hourly cap (1/1) and fall back to Meta
  const res3 = await postJson(
    '/api/v1/apps/ethbids/send-otp',
    { phone: '251966778899' },
    { 'x-api-key': apiKey }
  );
  assert.equal(res3.status, 200);
  assert.equal(res3.json.messageId, 'wamid.hybrid.1');
  assert.equal(baileysSent, 1);
  assert.equal(metaCalls.length, 2);
});

test('Idempotency-Key replays cached 200 without re-sending or triggering cooldown, and rejects phone mismatch with 409', async () => {
  let sendCount = 0;
  registerMockSenderForTests({
    id: 'sender_idem',
    label: 'Idem SIM',
    sock: {
      onWhatsApp: async () => [{ exists: true }],
      sendMessage: async () => {
        sendCount += 1;
        return { key: { id: `msg-${sendCount}` } };
      },
    },
  });

  const first = await postJson(
    '/api/v1/apps/ethbids/send-otp',
    { phone: '251911223344' },
    { 'x-api-key': apiKey, 'Idempotency-Key': 'req-abc-123' }
  );
  assert.equal(first.status, 200);
  assert.equal(first.json.ok, true);
  assert.equal(sendCount, 1);

  const replay = await postJson(
    '/api/v1/apps/ethbids/send-otp',
    { phone: '251911223344' },
    { 'x-api-key': apiKey, 'Idempotency-Key': 'req-abc-123' }
  );
  assert.equal(replay.status, 200);
  assert.equal(replay.json.idempotentReplay, true);
  assert.equal(replay.json.messageId, first.json.messageId);
  assert.equal(sendCount, 1);

  const conflict = await postJson(
    '/api/v1/apps/ethbids/send-otp',
    { phone: '251999887766' },
    { 'x-api-key': apiKey, 'Idempotency-Key': 'req-abc-123' }
  );
  assert.equal(conflict.status, 409);
  assert.equal(conflict.json.error, 'idempotency_key_conflict');
});

test('60s cooldown and hourly per-phone limit return 429 with Retry-After header', async () => {
  registerMockSenderForTests({
    id: 'sender_rl',
    label: 'RateLimit SIM',
    sock: {
      onWhatsApp: async () => [{ exists: true }],
      sendMessage: async () => ({ key: { id: 'msg-rl' } }),
    },
  });

  const r1 = await postJson(
    '/api/v1/apps/ethbids/send-otp',
    { phone: '251977889900' },
    { 'x-api-key': apiKey }
  );
  assert.equal(r1.status, 200);

  const r2 = await postJson(
    '/api/v1/apps/ethbids/send-otp',
    { phone: '251977889900' },
    { 'x-api-key': apiKey }
  );
  assert.equal(r2.status, 429);
  assert.equal(r2.json.reason, 'cooldown');
  assert.ok(Number(r2.headers.get('retry-after')) >= 1);

  // Now disable short cooldown and test MAX_OTPS_PER_PHONE_PER_HOUR = 2
  updateSettings({ recipientCooldownSeconds: 0, maxOtpsPerPhonePerHour: 2 });
  const r3 = await postJson(
    '/api/v1/apps/ethbids/send-otp',
    { phone: '251977889900' },
    { 'x-api-key': apiKey }
  );
  assert.equal(r3.status, 200);

  const r4 = await postJson(
    '/api/v1/apps/ethbids/send-otp',
    { phone: '251977889900' },
    { 'x-api-key': apiKey }
  );
  assert.equal(r4.status, 429);
  assert.equal(r4.json.reason, 'hourly_limit');
  assert.ok(Number(r4.headers.get('retry-after')) >= 1);
});

test('OTP is stored hashed only, expires after TTL, burns on success, and locks out after MAX_VERIFY_ATTEMPTS', () => {
  const phone = '251912345678';
  const rawOtp = '482915';

  saveOtp(appRecord.id, phone, rawOtp, 300);

  // Verify raw OTP never appears on disk
  const rawDb = fs.readFileSync(getDbPath(), 'utf8');
  assert.equal(rawDb.includes(rawOtp), false);
  assert.equal(rawDb.includes(hashOtp(appRecord.id, phone, rawOtp)), true);

  // Success burns OTP immediately (replay fails)
  assert.equal(verifyOtp(appRecord.id, phone, rawOtp, 5).ok, true);
  assert.equal(verifyOtp(appRecord.id, phone, rawOtp, 5).ok, false);

  // Expiration test
  saveOtp(appRecord.id, phone, rawOtp, -1);
  const expired = verifyOtp(appRecord.id, phone, rawOtp, 5);
  assert.equal(expired.ok, false);
  assert.equal(expired.status, 400);
  assert.match(expired.error, /expired/i);

  // Attempt lockout test (5 wrong attempts burn the OTP)
  saveOtp(appRecord.id, phone, rawOtp, 300);
  for (let i = 1; i <= 4; i += 1) {
    const bad = verifyOtp(appRecord.id, phone, '000000', 5);
    assert.equal(bad.ok, false);
    assert.equal(bad.status, 400);
    assert.equal(bad.attemptsLeft, 5 - i);
  }
  const fifth = verifyOtp(appRecord.id, phone, '000000', 5);
  assert.equal(fifth.ok, false);
  assert.equal(fifth.status, 429);
  assert.equal(fifth.attemptsLeft, 0);

  // Even the real code is now burned
  const afterLockout = verifyOtp(appRecord.id, phone, rawOtp, 5);
  assert.equal(afterLockout.ok, false);
  assert.equal(afterLockout.status, 400);
});

test('GET /health/ready returns 503 when no delivery path is ready and 200 when ready', async () => {
  const notReadyRes = await fetch(`${baseUrl}/health/ready`);
  assert.equal(notReadyRes.status, 503);
  const notReadyJson = await notReadyRes.json();
  assert.deepEqual(notReadyJson, {
    ok: false,
    provider: 'baileys',
    connectedSenders: 0,
    totalSenders: 0,
    queueDepth: 0,
    metaConfigured: false,
  });

  registerMockSenderForTests({
    id: 'sender_ready',
    label: 'Ready SIM',
    sock: { onWhatsApp: async () => [{ exists: true }], sendMessage: async () => ({ key: { id: 'ok' } }) },
  });

  const readyRes = await fetch(`${baseUrl}/health/ready`);
  assert.equal(readyRes.status, 200);
  const readyJson = await readyRes.json();
  assert.deepEqual(readyJson, {
    ok: true,
    provider: 'baileys',
    connectedSenders: 1,
    totalSenders: 1,
    queueDepth: 0,
    metaConfigured: false,
  });
});

test('maskPhone, sanitizeForLog, logs, and responses never leak secrets, OTPs, or unmasked phone numbers', async () => {
  assert.equal(maskPhone('+251911223344'), '+251****344');
  assert.equal(maskPhone('919876543210'), '+91****210');

  const scrubbed = sanitizeForLog(`Failed with key ${apiKey} for 251911223344 Bearer secret_tok_123`);
  assert.equal(scrubbed.includes(apiKey), false);
  assert.equal(scrubbed.includes('251911223344'), false);
  assert.equal(scrubbed.includes('secret_tok_123'), false);
  assert.equal(scrubbed.includes('wa_live_[REDACTED]'), true);
  assert.equal(scrubbed.includes('+251****344'), true);

  let sentText = '';
  registerMockSenderForTests({
    id: 'sender_mask',
    label: 'Mask SIM',
    phone: '+251911223344',
    sock: {
      onWhatsApp: async () => [{ exists: true }],
      sendMessage: async (_jid, msg) => {
        sentText = msg.text;
        return { key: { id: 'msg-mask' } };
      },
    },
  });

  const res = await postJson(
    '/api/v1/apps/ethbids/send-otp',
    { phone: '251911223344' },
    { 'x-api-key': apiKey }
  );
  assert.equal(res.status, 200);
  assert.equal(res.json.message.includes('251911223344'), false);
  assert.equal(res.json.message.includes('+251****344'), true);

  // Confirm rendered Baileys variant preserves app name and unspaced bold code
  const rendered = renderOtpMessage({
    appName: 'EthBids',
    otp: '123456',
    ttlSeconds: 300,
    boldOtp: true,
    spintaxEnabled: true,
  });
  assert.equal(rendered.includes('EthBids'), true);
  assert.equal(rendered.includes('*123456*'), true);
  assert.equal(sentText.includes('EthBids'), true);
  assert.match(sentText, /\*\d{6}\*/);

  const logsStr = JSON.stringify(listLogs(20));
  assert.equal(logsStr.includes(apiKey), false);
  assert.equal(logsStr.includes('251911223344'), false);
});

test('send-otp renders bilingual EN and AM templates with unspaced bold code even for legacy app config', async () => {
  const sentMessages = [];
  registerMockSenderForTests({
    id: 'sender_lang',
    label: 'Lang SIM',
    phone: '+251911223344',
    sock: {
      onWhatsApp: async () => [{ exists: true }],
      sendMessage: async (_jid, msg) => {
        sentMessages.push(msg.text);
        return { key: { id: `msg-lang-${sentMessages.length}` } };
      },
    },
  });

  // Simulate legacy DB app saved with old spaced_grouped style and legacy default template
  const renderedLegacyEn = renderOtpMessage({
    template: LEGACY_DEFAULT_TEMPLATE,
    appName: 'EthBids',
    otp: '842877',
    ttlSeconds: 300,
    otpStyle: 'spaced_grouped',
    boldOtp: true,
    spintaxEnabled: true,
    lang: 'en',
  });
  assert.equal(renderedLegacyEn.includes('*842877*'), true);
  assert.equal(renderedLegacyEn.includes('8 4 2'), false);
  assert.equal(renderedLegacyEn.includes('EthBids'), true);

  const renderedLegacyAm = renderOtpMessage({
    template: LEGACY_DEFAULT_TEMPLATE,
    appName: 'EthBids',
    otp: '842877',
    ttlSeconds: 300,
    otpStyle: 'spaced_grouped',
    boldOtp: true,
    spintaxEnabled: true,
    lang: 'am',
  });
  assert.equal(renderedLegacyAm.includes('*842877*'), true);
  assert.equal(renderedLegacyAm.includes('8 4 2'), false);
  assert.equal(renderedLegacyAm.includes('የEthBids'), true);
  assert.equal(renderedLegacyAm.includes('ደቂቃ'), true);

  // HTTP default (omitted lang) -> English with unspaced bold 6-digit code
  const enRes = await postJson(
    '/api/v1/apps/ethbids/send-otp',
    { phone: '251911223344' },
    { 'x-api-key': apiKey }
  );
  assert.equal(enRes.status, 200);
  const enText = sentMessages.at(-1);
  assert.equal(enText.includes('EthBids'), true);
  assert.equal(enText.includes('የEthBids'), false);
  assert.match(enText, /\*\d{6}\*/);

  // HTTP explicit lang: 'am' -> Amharic with unspaced bold 6-digit code
  const amRes = await postJson(
    '/api/v1/apps/ethbids/send-otp',
    { phone: '251922334455', lang: 'am' },
    { 'x-api-key': apiKey }
  );
  assert.equal(amRes.status, 200);
  const amText = sentMessages.at(-1);
  assert.equal(amText.includes('የEthBids'), true);
  assert.equal(amText.includes('ደቂቃ'), true);
  assert.match(amText, /\*\d{6}\*/);

  // HTTP explicit lang: 'en' -> English with unspaced bold 6-digit code
  const explicitEnRes = await postJson(
    '/api/v1/apps/ethbids/send-otp',
    { phone: '251933445566', lang: 'en' },
    { 'x-api-key': apiKey }
  );
  assert.equal(explicitEnRes.status, 200);
  const explicitEnText = sentMessages.at(-1);
  assert.equal(explicitEnText.includes('EthBids'), true);
  assert.equal(explicitEnText.includes('የEthBids'), false);
  assert.match(explicitEnText, /\*\d{6}\*/);
});

test('atomic auth state persists creds and recovers cleanly from .bak when primary creds.json is corrupted', async () => {
  const sessionDir = path.join(TMP_DIR, 'auth_recovery_test');
  const { state, saveCreds } = await useAtomicFileAuthState(sessionDir);
  state.creds.me = { id: '251911223344:1@s.whatsapp.net', name: 'EthBids Test' };
  await saveCreds();
  // Second write creates valid .bak copy
  await saveCreds();

  const credsPath = path.join(sessionDir, 'creds.json');
  assert.equal(fs.existsSync(`${credsPath}.bak`), true);

  // Corrupt primary creds.json
  fs.writeFileSync(credsPath, '{truncated-json', 'utf8');

  const recovered = await useAtomicFileAuthState(sessionDir);
  assert.equal(recovered.state.creds.me?.id, '251911223344:1@s.whatsapp.net');

  // Verify direct atomic helper round-trips Buffers properly
  const keyFile = path.join(sessionDir, 'buf-test.json');
  const payload = { secret: Buffer.from('hello-baileys') };
  await writeAtomicJsonFile(keyFile, payload);
  const readBack = await readAtomicJsonFile(keyFile);
  assert.equal(Buffer.isBuffer(readBack.secret), true);
  assert.equal(readBack.secret.toString('utf8'), 'hello-baileys');
});

test('admin routes strictly fail closed: 503 when ADMIN_PASSWORD unset, 401 without JWT, 200 with valid login JWT', async () => {
  const prevPass = process.env.ADMIN_PASSWORD;
  try {
    delete process.env.ADMIN_PASSWORD;
    const noPassRes = await fetch(`${baseUrl}/api/admin/overview`);
    assert.equal(noPassRes.status, 503);

    const statusUnset = await (await fetch(`${baseUrl}/api/admin/auth/status`)).json();
    assert.equal(statusUnset.required, true);
    assert.equal(statusUnset.authenticated, false);
    assert.equal(statusUnset.productionMissingPassword, true);

    const loginUnset = await postJson('/api/admin/auth/login', { password: 'anything' });
    assert.equal(loginUnset.status, 503);

    process.env.ADMIN_PASSWORD = 'StrongTestPassword#2026';
    const noJwtRes = await fetch(`${baseUrl}/api/admin/overview`);
    assert.equal(noJwtRes.status, 401);

    const badCookieRes = await fetch(`${baseUrl}/api/admin/overview`, {
      headers: { Cookie: 'openwa_session=%E0%A4%A; broken=%ZZ' },
    });
    assert.equal(badCookieRes.status, 401);

    const loginOk = await postJson('/api/admin/auth/login', {
      password: 'StrongTestPassword#2026',
    });
    assert.equal(loginOk.status, 200);
    assert.equal(loginOk.json.authenticated, true);
    assert.ok(loginOk.json.token);

    const authedRes = await fetch(`${baseUrl}/api/admin/overview`, {
      headers: { Authorization: `Bearer ${loginOk.json.token}` },
    });
    assert.equal(authedRes.status, 200);
  } finally {
    if (prevPass === undefined) delete process.env.ADMIN_PASSWORD;
    else process.env.ADMIN_PASSWORD = prevPass;
  }
});

test('concurrent send-otp requests for the same phone only send once (atomic reservation blocks race)', async () => {
  let sendCount = 0;
  registerMockSenderForTests({
    id: 'sender_race',
    label: 'Race SIM',
    sock: {
      onWhatsApp: async () => [{ exists: true }],
      sendMessage: async () => {
        await new Promise((r) => setTimeout(r, 80));
        sendCount += 1;
        return { key: { id: `race-${sendCount}` } };
      },
    },
  });

  const [r1, r2, r3] = await Promise.all([
    postJson('/api/v1/apps/ethbids/send-otp', { phone: '251988776655' }, { 'x-api-key': apiKey }),
    postJson('/api/v1/apps/ethbids/send-otp', { phone: '00251988776655' }, { 'x-api-key': apiKey }),
    postJson('/api/v1/apps/ethbids/send-otp', { phone: '+251988776655' }, { 'x-api-key': apiKey }),
  ]);

  const statuses = [r1.status, r2.status, r3.status].sort();
  assert.deepEqual(statuses, [200, 429, 429]);
  assert.equal(sendCount, 1);
});

test('atomic auth state rejects path traversal filenames and normalizePhone handles 00-prefix without mangling', async () => {
  const { normalizePhone } = await import('../src/otp.js');
  const { fixFileName, assertWithinDir } = await import('../src/atomic-auth-state.js');

  assert.equal(normalizePhone('00251911223344'), '251911223344');
  assert.equal(normalizePhone('+251911223344'), '251911223344');
  assert.equal(normalizePhone('0911223344'), '0911223344');

  const safe = fixFileName('..\\..\\etc\\passwd');
  assert.equal(safe.includes('..'), false);
  assert.equal(safe.includes('\\'), false);
  assert.equal(safe.includes('/'), false);

  assert.throws(() => assertWithinDir(TMP_DIR, path.join(TMP_DIR, '..', 'outside.json')));
});

test('DISABLE_WEB_UI=true returns 404 for root path while keeping health endpoints active', async () => {
  const prevDisable = process.env.DISABLE_WEB_UI;
  process.env.DISABLE_WEB_UI = 'true';
  const apiOnlyApp = createApp();
  const apiOnlyServer = await new Promise((resolve) => {
    const s = apiOnlyApp.listen(0, '127.0.0.1', () => resolve(s));
  });
  try {
    const port = apiOnlyServer.address().port;
    const rootRes = await fetch(`http://127.0.0.1:${port}/`);
    assert.equal(rootRes.status, 404);
    const healthRes = await fetch(`http://127.0.0.1:${port}/health`);
    assert.equal(healthRes.status, 200);
  } finally {
    await new Promise((resolve) => apiOnlyServer.close(resolve));
    if (prevDisable === undefined) delete process.env.DISABLE_WEB_UI;
    else process.env.DISABLE_WEB_UI = prevDisable;
  }
});
