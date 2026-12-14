import Fastify from 'fastify';
import websocket from '@fastify/websocket';
import rateLimit from '@fastify/rate-limit';
import { randomUUID } from 'node:crypto';
import { spawn } from 'node:child_process';
import argon2 from 'argon2';
import { registerAuth } from '../auth/index.js';
import { hashPassword, verifyPassword, randomToken, hashCredential, apiKeyPrefix } from '../security/credentials.js';
import { platform } from '../platforms/index.js';
import { createEventStore } from '../events/eventBus.js';
import { registerWebSockets } from '../websocket/index.js';

export function createApp(db) {
  const app = Fastify({ logger: false });
  app.register(websocket, { options: { maxPayload: 262144 } });
  app.register(rateLimit, { global: false, max: 100, timeWindow: '1 minute' });
  const events = createEventStore(db);
  const customProcesses = new Map();
  registerAuth(app, db);

  app.setErrorHandler((error, request, reply) => {
    const statusCode = error.statusCode && error.statusCode < 600 ? error.statusCode : 500;
    reply.code(statusCode).send({
      success: false,
      error: { code: statusCode === 500 ? 'INTERNAL_ERROR' : 'REQUEST_FAILED', message: statusCode === 500 ? 'Internal server error' : error.message },
      timestamp: new Date().toISOString(),
    });
  });

  app.addHook('onSend', (request, reply, payload, done) => {
    if (typeof payload === 'string' && payload.startsWith('{')) {
      try {
        const parsed = JSON.parse(payload);
        if (parsed.success !== undefined) return done(null, payload);
      } catch {}
    }
    done(null, payload);
  });

  const ok = (reply, data, statusCode = 200) => reply.code(statusCode).send({
    success: true,
    data,
    timestamp: new Date().toISOString(),
  });

  app.post('/api/v1/auth/register', { config: { rateLimit: { max: 10, timeWindow: '1 minute' } } }, async (request, reply) => {
    const { username, password, displayName } = request.body ?? {};
    if (typeof username !== 'string' || !/^.{3,64}$/.test(username) || typeof password !== 'string' || password.length < 12) {
      const error = new Error('Username must be 3-64 characters and password at least 12 characters');
      error.statusCode = 400;
      throw error;
    }
    const existing = db.prepare('SELECT id FROM users WHERE username = ?').get(username);
    if (existing) { const error = new Error('Username already exists'); error.statusCode = 409; throw error; }
    const id = randomUUID();
    db.prepare(`
      INSERT INTO users (id, username, display_name, password_hash, role, active, created_at, updated_at)
      VALUES (?, ?, ?, ?, 'admin', 1, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
    `).run(id, username, displayName ?? username, await hashPassword(password));
    events.emit('user.registered', { userId: id, username }, { type: 'user', id });
    return ok(reply, { id, username, displayName: displayName ?? username }, 201);
  });

  app.post('/api/v1/auth/login', { config: { rateLimit: { max: 5, timeWindow: '1 minute' } } }, async (request, reply) => {
    const { username, password } = request.body ?? {};
    const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);
    if (!user || !user.active || !(await verifyPassword(user.password_hash, password ?? ''))) {
      const error = new Error('Invalid username or password');
      error.statusCode = 401;
      throw error;
    }
    const token = randomToken();
    const id = randomUUID();
    const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();
    db.prepare(`
      INSERT INTO sessions (id, user_id, token_hash, expires_at, created_at)
      VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)
    `).run(id, user.id, hashCredential(db, token), expiresAt);
    events.emit('user.connected', { userId: user.id }, { type: 'user', id: user.id });
    return ok(reply, { token, expiresAt, user: { id: user.id, username: user.username, role: user.role } });
  });

  app.post('/api/v1/auth/logout', async (request, reply) => {
    await app.authenticate(request);
    const credential = request.headers.authorization?.slice(7).trim();
    if (credential) {
      db.prepare('UPDATE sessions SET revoked_at = CURRENT_TIMESTAMP WHERE token_hash = ?').run(hashCredential(db, credential));
    }
    return ok(reply, { loggedOut: true });
  });

  app.get('/api/v1/auth/me', async (request, reply) => {
    const principal = await app.authenticate(request);
    return ok(reply, principal);
  });

  app.get('/api/v1/users/me', { preHandler: app.requirePermission('system:read') }, async (request, reply) => {
    const user = db.prepare('SELECT id, username, display_name, role, active, created_at FROM users WHERE id = ?').get(request.principal.id);
    return ok(reply, user);
  });
  app.patch('/api/v1/users/me', { preHandler: app.requirePermission('system:read') }, async (request, reply) => {
    const displayName = request.body?.displayName;
    if (typeof displayName !== 'string' || displayName.length > 128) { const error = new Error('Invalid displayName'); error.statusCode = 400; throw error; }
    db.prepare('UPDATE users SET display_name = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?').run(displayName, request.principal.id);
    return ok(reply, { id: request.principal.id, displayName });
  });
  app.get('/api/v1/users/me/api-keys', { preHandler: app.requirePermission('system:read') }, async (request, reply) => {
    const keys = db.prepare('SELECT id,name,key_prefix,permissions,expires_at,created_at,last_used_at,revoked_at FROM api_keys WHERE user_id = ? AND revoked_at IS NULL').all(request.principal.id);
    return ok(reply, keys.map((key) => ({ ...key, permissions: JSON.parse(key.permissions) })));
  });
  app.post('/api/v1/users/me/api-keys', { preHandler: app.requirePermission('system:read') }, async (request, reply) => {
    const { name, permissions = [], expiresAt } = request.body ?? {};
    if (typeof name !== 'string' || !name.trim()) { const error = new Error('Name is required'); error.statusCode = 400; throw error; }
    const validPermissions = ['processes:read','processes:terminate','services:read','services:start','services:stop','services:restart','system:read','logs:read','events:read','operations:execute'];
    if (!Array.isArray(permissions) || permissions.some((permission) => !validPermissions.includes(permission))) { const error = new Error('Invalid permissions'); error.statusCode = 400; throw error; }
    const key = `nodus_${randomToken(32)}`;
    const id = randomUUID();
    db.prepare(`
      INSERT INTO api_keys (id,user_id,name,key_prefix,key_hash,permissions,expires_at,created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
    `).run(id, request.principal.id, name, apiKeyPrefix(key), hashCredential(db, key), JSON.stringify(permissions), expiresAt ?? null);
    return ok(reply, { id, name, key, permissions, expiresAt: expiresAt ?? null }, 201);
  });
  app.delete('/api/v1/users/me/api-keys/:keyId', { preHandler: app.requirePermission('system:read') }, async (request, reply) => {
    db.prepare('UPDATE api_keys SET revoked_at = CURRENT_TIMESTAMP WHERE id = ? AND user_id = ?').run(request.params.keyId, request.principal.id);
    return ok(reply, { revoked: true, keyId: request.params.keyId });
  });

  app.get('/api/v1/ai/agents', { preHandler: app.requirePermission('system:read') }, async (request, reply) => {
    const agents = db.prepare('SELECT * FROM ai_agents WHERE owner_user_id = ?').all(request.principal.id);
    return ok(reply, agents);
  });
  app.post('/api/v1/ai/agents', { preHandler: app.requirePermission('system:read') }, async (request, reply) => {
    const { name, description, permissions = [], expiresAt } = request.body ?? {};
    if (typeof name !== 'string' || !name.trim()) { const error = new Error('Name is required'); error.statusCode = 400; throw error; }
    const validPermissions = ['processes:read','processes:terminate','services:read','services:start','services:stop','services:restart','system:read','logs:read','events:read','operations:execute'];
    if (!Array.isArray(permissions) || permissions.some((permission) => !validPermissions.includes(permission))) { const error = new Error('Invalid permissions'); error.statusCode = 400; throw error; }
    const id = randomUUID();
    db.prepare('INSERT INTO ai_agents (id,owner_user_id,name,description,expires_at,created_at,updated_at) VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)')
      .run(id, request.principal.id, name, description ?? null, expiresAt ?? null);
    const insertPermission = db.prepare('INSERT INTO ai_agent_permissions (agent_id, permission) VALUES (?, ?)');
    for (const permission of permissions) insertPermission.run(id, permission);
    return ok(reply, { id, name, description: description ?? null, permissions, expiresAt: expiresAt ?? null }, 201);
  });
  app.get('/api/v1/ai/agents/:agentId', { preHandler: app.requirePermission('system:read') }, async (request, reply) => {
    const agent = db.prepare('SELECT * FROM ai_agents WHERE id = ? AND owner_user_id = ?').get(request.params.agentId, request.principal.id);
    if (!agent) { const error = new Error('Agent not found'); error.statusCode = 404; throw error; }
    const permissions = db.prepare('SELECT permission FROM ai_agent_permissions WHERE agent_id = ?').all(agent.id).map((row) => row.permission);
    return ok(reply, { ...agent, permissions });
  });
  app.patch('/api/v1/ai/agents/:agentId', { preHandler: app.requirePermission('system:read') }, async (request, reply) => {
    const agent = db.prepare('SELECT * FROM ai_agents WHERE id = ? AND owner_user_id = ?').get(request.params.agentId, request.principal.id);
    if (!agent) { const error = new Error('Agent not found'); error.statusCode = 404; throw error; }
    db.prepare('UPDATE ai_agents SET name = ?, description = ?, active = ?, expires_at = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?')
      .run(request.body?.name ?? agent.name, request.body?.description ?? agent.description, request.body?.active === undefined ? agent.active : (request.body.active ? 1 : 0), request.body?.expiresAt ?? agent.expires_at, agent.id);
    if (Array.isArray(request.body?.permissions)) {
      db.prepare('DELETE FROM ai_agent_permissions WHERE agent_id = ?').run(agent.id);
      const insert = db.prepare('INSERT INTO ai_agent_permissions (agent_id, permission) VALUES (?, ?)');
      for (const permission of request.body.permissions) insert.run(agent.id, permission);
    }
    return ok(reply, { id: agent.id, updated: true });
  });
  app.delete('/api/v1/ai/agents/:agentId', { preHandler: app.requirePermission('system:read') }, async (request, reply) => {
    const result = db.prepare('DELETE FROM ai_agents WHERE id = ? AND owner_user_id = ?').run(request.params.agentId, request.principal.id);
    if (!result.changes) { const error = new Error('Agent not found'); error.statusCode = 404; throw error; }
    return ok(reply, { deleted: true, agentId: request.params.agentId });
  });
  app.post('/api/v1/ai/agents/:agentId/keys', { preHandler: app.requirePermission('system:read') }, async (request, reply) => {
    const agent = db.prepare('SELECT * FROM ai_agents WHERE id = ? AND owner_user_id = ?').get(request.params.agentId, request.principal.id);
    if (!agent) { const error = new Error('Agent not found'); error.statusCode = 404; throw error; }
    const key = `nodus_${randomToken(32)}`;
    const id = randomUUID();
    db.prepare('INSERT INTO api_keys (id,agent_id,name,key_prefix,key_hash,permissions,expires_at,created_at) VALUES (?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)')
      .run(id, agent.id, request.body?.name ?? 'agent-key', apiKeyPrefix(key), hashCredential(db, key), '[]', agent.expires_at);
    return ok(reply, { id, key, expiresAt: agent.expires_at }, 201);
  });
  app.delete('/api/v1/ai/agents/:agentId/keys/:keyId', { preHandler: app.requirePermission('system:read') }, async (request, reply) => {
    db.prepare('UPDATE api_keys SET revoked_at = CURRENT_TIMESTAMP WHERE id = ? AND agent_id = ?').run(request.params.keyId, request.params.agentId);
    return ok(reply, { revoked: true, keyId: request.params.keyId });
  });

  const createOperation = (principal, action, targetType, targetId, requestBody) => {
    const id = randomUUID();
    db.prepare(`
      INSERT INTO operations (id,principal_type,principal_id,action,target_type,target_id,status,request,created_at,updated_at)
      VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
    `).run(id, principal.type, principal.id, action, targetType, targetId, JSON.stringify(requestBody));
    events.emit('operation.started', { operationId: id, action, targetType, targetId }, { type: principal.type, id: principal.id });
    return id;
  };

  app.get('/api/v1/processes', { preHandler: app.requirePermission('processes:read') }, async (request, reply) => ok(reply, await platform.discoverProcesses()));
  app.get('/api/v1/processes/:pid', { preHandler: app.requirePermission('processes:read') }, async (request, reply) => {
    const pid = Number(request.params.pid);
    if (!Number.isInteger(pid)) { const error = new Error('Invalid PID'); error.statusCode = 400; throw error; }
    const process = (await platform.discoverProcesses()).find((item) => item.pid === pid);
    if (!process) { const error = new Error('Process not found'); error.statusCode = 404; throw error; }
    return ok(reply, process);
  });
  app.post('/api/v1/processes/:pid/terminate', { preHandler: app.requirePermission('processes:terminate') }, async (request, reply) => {
    const pid = Number(request.params.pid);
    if (!Number.isInteger(pid) || pid <= 0) { const error = new Error('Invalid PID'); error.statusCode = 400; throw error; }
    const operationId = createOperation(request.principal, 'process.terminate', 'process', String(pid), request.body ?? {});
    try {
      db.prepare("UPDATE operations SET status='running',updated_at=CURRENT_TIMESTAMP WHERE id=?").run(operationId);
      const result = await platform.terminateProcess(pid);
      db.prepare("UPDATE operations SET status='completed',result=?,completed_at=CURRENT_TIMESTAMP,updated_at=CURRENT_TIMESTAMP WHERE id=?").run(JSON.stringify(result), operationId);
      events.emit('operation.completed', { operationId, result }, { type: request.principal.type, id: request.principal.id });
      return ok(reply, { operationId, status: 'completed', result });
    } catch (error) {
      db.prepare("UPDATE operations SET status='failed',error=?,completed_at=CURRENT_TIMESTAMP,updated_at=CURRENT_TIMESTAMP WHERE id=?").run(error.message, operationId);
      events.emit('operation.failed', { operationId, error: error.message }, { type: request.principal.type, id: request.principal.id });
      error.statusCode = 500;
      throw error;
    }
  });

  app.get('/api/v1/services', { preHandler: app.requirePermission('services:read') }, async (request, reply) => ok(reply, await platform.listServices()));
  app.get('/api/v1/services/:id', { preHandler: app.requirePermission('services:read') }, async (request, reply) => {
    const service = (await platform.listServices()).find((item) => item.id === request.params.id);
    if (!service) { const error = new Error('Service not found'); error.statusCode = 404; throw error; }
    return ok(reply, service);
  });

  for (const action of ['start', 'stop', 'restart']) {
    app.post(`/api/v1/services/:id/${action}`, { preHandler: app.requirePermission(`services:${action}`) }, async (request, reply) => {
      const operationId = createOperation(request.principal, `service.${action}`, 'service', request.params.id, request.body ?? {});
      try {
        db.prepare("UPDATE operations SET status='running',updated_at=CURRENT_TIMESTAMP WHERE id=?").run(operationId);
        const result = await platform.serviceAction(request.params.id, action);
        db.prepare("UPDATE operations SET status='completed',result=?,completed_at=CURRENT_TIMESTAMP,updated_at=CURRENT_TIMESTAMP WHERE id=?").run(JSON.stringify(result), operationId);
        events.emit(`service.${action === 'stop' ? 'stopped' : 'started'}`, { operationId, service: result }, { type: request.principal.type, id: request.principal.id });
        events.emit('operation.completed', { operationId, result }, { type: request.principal.type, id: request.principal.id });
        return ok(reply, { operationId, status: 'completed', result });
      } catch (error) {
        db.prepare("UPDATE operations SET status='failed',error=?,completed_at=CURRENT_TIMESTAMP,updated_at=CURRENT_TIMESTAMP WHERE id=?").run(error.message, operationId);
        events.emit('operation.failed', { operationId, error: error.message }, { type: request.principal.type, id: request.principal.id });
        error.statusCode = 500;
        throw error;
      }
    });
  }

  app.get('/api/v1/custom-services', { preHandler: app.requirePermission('services:read') }, async (request, reply) => {
    const rows = db.prepare('SELECT * FROM custom_services ORDER BY created_at DESC').all();
    return ok(reply, rows.map((row) => ({ ...row, arguments: JSON.parse(row.arguments), environment: JSON.parse(row.environment), start_configuration: JSON.parse(row.start_configuration) })));
  });
  app.post('/api/v1/custom-services', { preHandler: app.requirePermission('services:start') }, async (request, reply) => {
    const { name, description, executable, arguments: args = [], workingDirectory, environment = {}, restartPolicy = 'never', startConfiguration = {} } = request.body ?? {};
    if (typeof name !== 'string' || !name.trim() || typeof executable !== 'string' || !executable.trim()) {
      const error = new Error('Name and executable are required'); error.statusCode = 400; throw error;
    }
    if (!Array.isArray(args) || args.some((arg) => typeof arg !== 'string') || typeof environment !== 'object') {
      const error = new Error('Arguments and environment are invalid'); error.statusCode = 400; throw error;
    }
    if (!['never','always','on-failure'].includes(restartPolicy)) { const error = new Error('Invalid restart policy'); error.statusCode = 400; throw error; }
    const id = randomUUID();
    db.prepare(`
      INSERT INTO custom_services (id,name,description,executable,arguments,working_directory,environment,restart_policy,start_configuration,created_at,updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
    `).run(id, name, description ?? null, executable, JSON.stringify(args), workingDirectory ?? null, JSON.stringify(environment), restartPolicy, JSON.stringify(startConfiguration));
    return ok(reply, { id, name, executable, state: 'stopped' }, 201);
  });
  app.post('/api/v1/custom-services/:id/start', { preHandler: app.requirePermission('services:start') }, async (request, reply) => {
    const service = db.prepare('SELECT * FROM custom_services WHERE id = ?').get(request.params.id);
    if (!service) { const error = new Error('Custom service not found'); error.statusCode = 404; throw error; }
    if (customProcesses.has(service.id) && !customProcesses.get(service.id).killed) {
      return ok(reply, { id: service.id, pid: customProcesses.get(service.id).pid, state: 'running' });
    }
    const child = spawn(service.executable, JSON.parse(service.arguments), {
      cwd: service.working_directory ?? undefined,
      env: { ...process.env, ...JSON.parse(service.environment) },
      detached: false,
      shell: false,
      stdio: 'ignore',
    });
    child.on('error', (error) => {
      db.prepare("UPDATE custom_services SET state='failed',updated_at=CURRENT_TIMESTAMP WHERE id=?").run(service.id);
      events.emit('service.updated', { serviceId: service.id, state: 'failed', error: error.message }, { type: request.principal.type, id: request.principal.id });
    });
    child.on('exit', (code) => {
      customProcesses.delete(service.id);
      db.prepare("UPDATE custom_services SET state='stopped',pid=NULL,updated_at=CURRENT_TIMESTAMP WHERE id=?").run(service.id);
      events.emit('service.stopped', { serviceId: service.id, exitCode: code }, { type: request.principal.type, id: request.principal.id });
    });
    customProcesses.set(service.id, child);
    db.prepare("UPDATE custom_services SET pid=?,state='running',updated_at=CURRENT_TIMESTAMP WHERE id=?").run(child.pid ?? null, service.id);
    events.emit('service.started', { serviceId: service.id, pid: child.pid ?? null }, { type: request.principal.type, id: request.principal.id });
    return ok(reply, { id: service.id, pid: child.pid ?? null, state: 'running' });
  });
  app.post('/api/v1/custom-services/:id/stop', { preHandler: app.requirePermission('services:stop') }, async (request, reply) => {
    const service = db.prepare('SELECT * FROM custom_services WHERE id = ?').get(request.params.id);
    if (!service) { const error = new Error('Custom service not found'); error.statusCode = 404; throw error; }
    const child = customProcesses.get(service.id);
    if (child) child.kill('SIGTERM');
    db.prepare("UPDATE custom_services SET state='stopped',pid=NULL,updated_at=CURRENT_TIMESTAMP WHERE id=?").run(service.id);
    customProcesses.delete(service.id);
    events.emit('service.stopped', { serviceId: service.id }, { type: request.principal.type, id: request.principal.id });
    return ok(reply, { id: service.id, state: 'stopped' });
  });

  app.get('/api/v1/system/overview', { preHandler: app.requirePermission('system:read') }, async (request, reply) => ok(reply, await platform.systemOverview()));
  app.get('/api/v1/system/cpu', { preHandler: app.requirePermission('system:read') }, async (request, reply) => ok(reply, (await platform.systemOverview()).cpuCount ? { cpuCount: (await platform.systemOverview()).cpuCount } : {}));
  app.get('/api/v1/system/memory', { preHandler: app.requirePermission('system:read') }, async (request, reply) => ok(reply, (await platform.systemOverview()).memory ?? {}));
  app.get('/api/v1/system/ports', { preHandler: app.requirePermission('system:read') }, async (request, reply) => ok(reply, await platform.listPorts()));

  app.get('/api/v1/monitor/snapshot', { preHandler: app.requirePermission('system:read') }, async (request, reply) => {
    const overview = await platform.systemOverview();
    const processes = await platform.discoverProcesses();
    const snapshot = { system: overview, processCount: processes.length, timestamp: new Date().toISOString() };
    db.prepare('INSERT INTO monitoring_snapshots (id,cpu,memory,process_count,uptime_seconds,created_at) VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP)')
      .run(randomUUID(), JSON.stringify({ cpuCount: overview.cpuCount, cpuIdlePercent: overview.cpuIdlePercent ?? null }), JSON.stringify(overview.memory ?? {}), processes.length, overview.uptimeSeconds ?? null);
    return ok(reply, snapshot);
  });
  app.get('/api/v1/events', { preHandler: app.requirePermission('events:read') }, async (request, reply) => {
    const limit = Math.min(Number(request.query.limit ?? 100), 500);
    const rows = db.prepare('SELECT * FROM events ORDER BY created_at DESC LIMIT ?').all(limit);
    return ok(reply, rows.map((row) => ({ ...row, payload: row.payload ? JSON.parse(row.payload) : null })));
  });
  app.get('/api/v1/operations', { preHandler: app.requirePermission('operations:execute') }, async (request, reply) => ok(reply, db.prepare('SELECT * FROM operations ORDER BY created_at DESC LIMIT 200').all()));
  app.get('/api/v1/logs', { preHandler: app.requirePermission('logs:read') }, async (request, reply) => ok(reply, db.prepare('SELECT * FROM logs ORDER BY created_at DESC LIMIT 500').all()));

  app.get('/api/v1/ai/context', { preHandler: app.requirePermission('system:read') }, async (request, reply) => ok(reply, { system: await platform.systemOverview(), processCount: (await platform.discoverProcesses()).length, permissions: request.principal.permissions }));
  app.get('/api/v1/ai/services', { preHandler: app.requirePermission('services:read') }, async (request, reply) => ok(reply, await platform.listServices()));
  app.get('/api/v1/ai/health', async (request, reply) => ok(reply, { status: 'healthy', database: 'connected', platform: process.platform }));
  app.post('/api/v1/ai/execute', { preHandler: app.requirePermission('operations:execute') }, async (request, reply) => {
    const { action, targetType, targetId } = request.body ?? {};
    if (!['process.terminate','service.start','service.stop','service.restart'].includes(action)) { const error = new Error('Unsupported action'); error.statusCode = 400; throw error; }
    if (action === 'process.terminate') {
      const pid = Number(targetId);
      if (!Number.isInteger(pid)) { const error = new Error('Invalid targetId'); error.statusCode = 400; throw error; }
      const operationId = createOperation(request.principal, action, targetType ?? 'process', String(pid), request.body);
      const result = await platform.terminateProcess(pid);
      db.prepare("UPDATE operations SET status='completed',result=?,completed_at=CURRENT_TIMESTAMP,updated_at=CURRENT_TIMESTAMP WHERE id=?").run(JSON.stringify(result), operationId);
      return ok(reply, { operationId, status: 'completed', result });
    }
    const serviceAction = action.split('.')[1];
    if (targetType !== 'service' || typeof targetId !== 'string') { const error = new Error('Invalid service target'); error.statusCode = 400; throw error; }
    const operationId = createOperation(request.principal, action, 'service', targetId, request.body);
    const result = await platform.serviceAction(targetId, serviceAction);
    db.prepare("UPDATE operations SET status='completed',result=?,completed_at=CURRENT_TIMESTAMP,updated_at=CURRENT_TIMESTAMP WHERE id=?").run(JSON.stringify(result), operationId);
    return ok(reply, { operationId, status: 'completed', result });
  });

  registerWebSockets(app, db, events);
  app.decorate('events', events);
  return app;
}
