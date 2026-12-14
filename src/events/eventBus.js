import { randomUUID } from 'node:crypto';

export function createEventStore(db) {
  const listeners = new Set();

  function emit(type, payload = {}, actor = null, source = 'nodus') {
    const id = randomUUID();
    const category = type.split('.')[0];
    db.prepare(`
      INSERT INTO events (id, category, type, source, actor_type, actor_id, payload, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
    `).run(
      id,
      category,
      type,
      source,
      actor?.type ?? null,
      actor?.id ?? null,
      JSON.stringify(payload),
    );
    const event = { id, type, source, actor, payload, timestamp: new Date().toISOString() };
    for (const listener of listeners) listener(event);
    return event;
  }

  return {
    emit,
    subscribe(listener) {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
  };
}
