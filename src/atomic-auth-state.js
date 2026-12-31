import crypto from 'node:crypto';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import { BufferJSON, initAuthCreds, proto } from '@whiskeysockets/baileys';

// Per-file serialization queue so concurrent creds.update / keys.set calls never interleave
const fileQueues = new Map();

function enqueueFileOp(filePath, fn) {
  const key = path.resolve(filePath);
  const prev = fileQueues.get(key) || Promise.resolve();
  const next = prev.then(fn, fn);
  fileQueues.set(
    key,
    next.finally(() => {
      if (fileQueues.get(key) === next) {
        fileQueues.delete(key);
      }
    })
  );
  return next;
}

export function fixFileName(file) {
  const cleaned = String(file || '')
    .replace(/\0/g, '')
    .replace(/\\/g, '__')
    .replace(/\//g, '__')
    .replace(/:/g, '-')
    .replace(/\.\.+/g, '_')
    .replace(/[^\w.-]/g, '_')
    .trim();
  if (!cleaned || cleaned === '.' || cleaned === '..') {
    throw new Error('Invalid auth state file name.');
  }
  return cleaned;
}

export function assertWithinDir(folder, filePath) {
  const resolvedFolder = path.resolve(folder);
  const resolvedTarget = path.resolve(filePath);
  if (!resolvedTarget.startsWith(resolvedFolder + path.sep)) {
    throw new Error('Path traversal attempt blocked in auth state.');
  }
  return resolvedTarget;
}

export function writeAtomicJsonFileSync(filePath, value, { mode = 0o600 } = {}) {
  const dir = path.dirname(filePath);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }
  const serialized = JSON.stringify(value, BufferJSON.replacer);
  const tmpPath = `${filePath}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`;
  const bakPath = `${filePath}.bak`;

  const fd = fs.openSync(tmpPath, 'w', mode);
  try {
    fs.writeFileSync(fd, serialized, 'utf8');
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }

  // Backup current file only if it is valid JSON so we never overwrite a good backup with corruption
  if (fs.existsSync(filePath)) {
    try {
      const existing = fs.readFileSync(filePath, 'utf8');
      JSON.parse(existing, BufferJSON.reviver);
      fs.copyFileSync(filePath, bakPath);
    } catch {
      // keep previous .bak intact if primary is corrupted
    }
  }

  fs.renameSync(tmpPath, filePath);
}

export async function writeAtomicJsonFile(filePath, value, { mode = 0o600 } = {}) {
  return enqueueFileOp(filePath, async () => {
    const dir = path.dirname(filePath);
    await fsp.mkdir(dir, { recursive: true });

    const serialized = JSON.stringify(value, BufferJSON.replacer);
    const tmpPath = `${filePath}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`;
    const bakPath = `${filePath}.bak`;

    const fh = await fsp.open(tmpPath, 'w', mode);
    try {
      await fh.writeFile(serialized, 'utf8');
      await fh.sync();
    } finally {
      await fh.close();
    }

    // Preserve last valid primary file as .bak
    try {
      const existing = await fsp.readFile(filePath, 'utf8');
      JSON.parse(existing, BufferJSON.reviver);
      await fsp.copyFile(filePath, bakPath);
    } catch {
      // missing or corrupted primary; do not clobber an existing valid .bak
    }

    await fsp.rename(tmpPath, filePath);
  });
}

export async function readAtomicJsonFile(filePath) {
  const bakPath = `${filePath}.bak`;

  const tryRead = async (candidate) => {
    const raw = await fsp.readFile(candidate, 'utf8');
    return JSON.parse(raw, BufferJSON.reviver);
  };

  try {
    return await tryRead(filePath);
  } catch (err) {
    if (err?.code !== 'ENOENT' && !(err instanceof SyntaxError)) {
      throw err;
    }
    // Fall back to backup file when primary is missing or corrupted
    try {
      const recovered = await tryRead(bakPath);
      // Restore primary atomically so subsequent reads are clean
      await writeAtomicJsonFile(filePath, recovered);
      return recovered;
    } catch (bakErr) {
      if (bakErr?.code === 'ENOENT' || bakErr instanceof SyntaxError) {
        return null;
      }
      throw bakErr;
    }
  }
}

export async function removeAtomicJsonFile(filePath) {
  return enqueueFileOp(filePath, async () => {
    const bakPath = `${filePath}.bak`;
    await fsp.unlink(filePath).catch(() => {});
    await fsp.unlink(bakPath).catch(() => {});
  });
}

/**
 * Crash-safe atomic file-backed Baileys auth state.
 * Drop-in replacement for useMultiFileAuthState(folder).
 */
export async function useAtomicFileAuthState(folder) {
  await fsp.mkdir(folder, { recursive: true });

  const writeData = async (data, file) => {
    const filePath = assertWithinDir(folder, path.join(folder, fixFileName(file)));
    await writeAtomicJsonFile(filePath, data);
  };

  const readData = async (file) => {
    const filePath = assertWithinDir(folder, path.join(folder, fixFileName(file)));
    return readAtomicJsonFile(filePath);
  };

  const removeData = async (file) => {
    const filePath = assertWithinDir(folder, path.join(folder, fixFileName(file)));
    await removeAtomicJsonFile(filePath);
  };

  const creds = (await readData('creds.json')) || initAuthCreds();

  return {
    state: {
      creds,
      keys: {
        get: async (type, ids) => {
          const data = {};
          await Promise.all(
            ids.map(async (id) => {
              let value = await readData(`${type}-${id}.json`);
              if (type === 'app-state-sync-key' && value && proto?.Message?.AppStateSyncKeyData) {
                value = proto.Message.AppStateSyncKeyData.fromObject(value);
              }
              data[id] = value;
            })
          );
          return data;
        },
        set: async (data) => {
          const tasks = [];
          for (const category in data) {
            for (const id in data[category]) {
              const value = data[category][id];
              const file = `${category}-${id}.json`;
              tasks.push(value ? writeData(value, file) : removeData(file));
            }
          }
          await Promise.all(tasks);
        },
      },
    },
    saveCreds: async () => {
      await writeData(creds, 'creds.json');
    },
  };
}
