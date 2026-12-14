import { randomUUID } from 'node:crypto';
import { hashCredential, randomToken, verifyPassword } from '../security/credentials.js';

export function registerAuth(app, db) {
  app.decorate('authenticate', async function authenticate(request) {
    const authorization = request.headers.authorization;
    if (!authorization?.startsWith('Bearer ')) {
      const error = new Error('Authentication required');
      error.statusCode = 401;
      throw error;
    }
    const credential = authorization.slice(7).trim();
    if (!credential) {
      const error = new Error('Authentication required');
      error.statusCode = 401;
      throw error;
    }

    const credentialHash = hashCredential(db, credential);
    const session = db.prepare(`
      SELECT s.*, u.username, u.display_name, u.role, u.active
      FROM sessions s JOIN users u ON u.id = s.user_id
      WHERE s.token_hash = ? AND s.revoked_at IS NULL
    `).get(credentialHash);
    if (session) {
      if (!session.active || new Date(session.expires_at).getTime() <= Date.now()) {
        const error = new Error('Session expired');
        error.statusCode = 401;
        throw error;
      }
      db.prepare('UPDATE sessions SET last_used_at = CURRENT_TIMESTAMP WHERE id = ?').run(session.id);
      return { type: 'user', id: session.user_id, username: session.username, role: session.role, permissions: null };
    }

    const key = db.prepare(`
      SELECT k.*, u.username, u.role, u.active,
             a.owner_user_id, a.name AS agent_name, a.active AS agent_active
      FROM api_keys k
      LEFT JOIN users u ON u.id = k.user_id
      LEFT JOIN ai_agents a ON a.id = k.agent_id
      WHERE k.key_hash = ? AND k.revoked_at IS NULL
    `).get(credentialHash);
    if (!key) {
      const error = new Error('Invalid credentials');
      error.statusCode = 401;
      throw error;
    }
    if (key.expires_at && new Date(key.expires_at).getTime() <= Date.now()) {
      const error = new Error('API key expired');
      error.statusCode = 401;
      throw error;
    }
    if (key.user_id) {
      if (!key.active) {
        const error = new Error('User inactive');
        error.statusCode = 401;
        throw error;
      }
      db.prepare('UPDATE api_keys SET last_used_at = CURRENT_TIMESTAMP WHERE id = ?').run(key.id);
      return {
        type: 'user',
        id: key.user_id,
        username: key.username,
        role: key.role,
        permissions: JSON.parse(key.permissions),
      };
    }
    if (!key.agent_active) {
      const error = new Error('Agent inactive');
      error.statusCode = 401;
      throw error;
    }
    db.prepare('UPDATE api_keys SET last_used_at = CURRENT_TIMESTAMP WHERE id = ?').run(key.id);
    const permissions = db.prepare('SELECT permission FROM ai_agent_permissions WHERE agent_id = ?')
      .all(key.agent_id).map((row) => row.permission);
    return { type: 'agent', id: key.agent_id, name: key.agent_name, ownerUserId: key.owner_user_id, permissions };
  });

  app.decorate('requirePermission', (permission) => async (request) => {
    const principal = await app.authenticate(request);
    request.principal = principal;
    const allowed = principal.permissions === null
      ? principal.role === 'admin'
      : principal.permissions?.includes(permission);
    if (!allowed) {
      const error = new Error(`Missing permission: ${permission}`);
      error.statusCode = 403;
      throw error;
    }
  });
}
