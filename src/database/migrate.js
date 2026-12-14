import { openDatabase } from './connection.js';
import { migrations } from './migrations.js';

export function migrate(db) {
  db.exec(`CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  )`);
  const applied = new Set(db.prepare('SELECT version FROM schema_migrations').all().map((row) => row.version));
  const apply = db.transaction(() => {
    for (const migration of migrations) {
      if (applied.has(migration.version)) continue;
      db.exec(migration.sql);
      db.prepare('INSERT INTO schema_migrations (version, name) VALUES (?, ?)').run(migration.version, migration.name);
    }
  });
  apply();
  return db;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const db = migrate(openDatabase());
  console.log('NODUS migrations applied');
  db.close();
}
