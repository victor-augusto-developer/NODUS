export const config = {
  host: process.env.NODUS_HOST ?? '127.0.0.1',
  port: Number(process.env.NODUS_PORT ?? 3000),
  dbPath: process.env.NODUS_DB_PATH ?? './data/nodus.db',
  monitorIntervalMs: Number(process.env.NODUS_MONITOR_INTERVAL_MS ?? 5000),
  metricRetentionDays: Number(process.env.NODUS_METRIC_RETENTION_DAYS ?? 30),
};
