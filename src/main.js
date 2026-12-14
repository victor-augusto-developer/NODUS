import crypto from 'node:crypto';
import { openDatabase } from './database/connection.js';
import { migrate } from './database/migrate.js';
import { createApp } from './api/app.js';
import { config } from './config/index.js';
import { platform } from './platforms/index.js';

const db = migrate(openDatabase());
const app = await createApp(db);

const monitorInterval = setInterval(async () => {
  try {
    const overview = await platform.systemOverview();
    const processes = await platform.discoverProcesses();
    const snapshotId = crypto.randomUUID();
    db.prepare('INSERT INTO monitoring_snapshots (id,cpu,memory,process_count,uptime_seconds,created_at) VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP)')
      .run(snapshotId, JSON.stringify({ cpuCount: overview.cpuCount, cpuIdlePercent: overview.cpuIdlePercent ?? null }), JSON.stringify(overview.memory ?? {}), processes.length, overview.uptimeSeconds ?? null);
    app.events.emit('system.cpu', { cpuCount: overview.cpuCount, cpuIdlePercent: overview.cpuIdlePercent ?? null });
    app.events.emit('system.memory', overview.memory ?? {});
  } catch (error) {
    db.prepare('INSERT INTO logs (id,level,source,message,created_at) VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)')
      .run(crypto.randomUUID(), 'error', 'monitor', error.message);
  }
}, config.monitorIntervalMs);

monitorInterval.unref();

const shutdown = async (signal) => {
  clearInterval(monitorInterval);
  await app.close();
  db.close();
  console.log(`NODUS stopped (${signal})`);
};

process.once('SIGINT', () => shutdown('SIGINT'));
process.once('SIGTERM', () => shutdown('SIGTERM'));

await app.listen({ host: config.host, port: config.port });
console.log(`NODUS listening on http://${config.host}:${config.port}`);
