import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { openDatabase } from '../src/database/connection.js';
import { migrate } from '../src/database/migrate.js';
import { createApp } from '../src/api/app.js';

async function setup() {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'nodus-test-'));
  const db = migrate(openDatabase(path.join(directory, 'nodus.db')));
  const app = await createApp(db);
  await app.ready();
  return { app, db, directory };
}

test('register, login and access authenticated system overview', async () => {
  const { app, db, directory } = await setup();
  try {
    const register = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/register',
      payload: { username: 'tester', password: 'long-password-123', displayName: 'Tester' },
    });
    assert.equal(register.statusCode, 201);

    const login = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      payload: { username: 'tester', password: 'long-password-123' },
    });
    assert.equal(login.statusCode, 200);
    const token = login.json().data.token;

    const overview = await app.inject({
      method: 'GET',
      url: '/api/v1/system/overview',
      headers: { authorization: `Bearer ${token}` },
    });
    assert.equal(overview.statusCode, 200);
    assert.equal(overview.json().success, true);
  } finally {
    await app.close();
    db.close();
    fs.rmSync(directory, { recursive: true, force: true });
  }
});

test('API key is returned once and grants configured permissions', async () => {
  const { app, db, directory } = await setup();
  try {
    await app.inject({ method: 'POST', url: '/api/v1/auth/register', payload: { username: 'owner', password: 'long-password-123' } });
    const login = await app.inject({ method: 'POST', url: '/api/v1/auth/login', payload: { username: 'owner', password: 'long-password-123' } });
    const token = login.json().data.token;
    const created = await app.inject({
      method: 'POST',
      url: '/api/v1/users/me/api-keys',
      headers: { authorization: `Bearer ${token}` },
      payload: { name: 'automation', permissions: ['processes:read'] },
    });
    assert.equal(created.statusCode, 201);
    const key = created.json().data.key;

    const allowed = await app.inject({ method: 'GET', url: '/api/v1/processes', headers: { authorization: `Bearer ${key}` } });
    assert.equal(allowed.statusCode, 200);
    const denied = await app.inject({ method: 'GET', url: '/api/v1/services', headers: { authorization: `Bearer ${key}` } });
    assert.equal(denied.statusCode, 403);
  } finally {
    await app.close();
    db.close();
    fs.rmSync(directory, { recursive: true, force: true });
  }
});

test('invalid credentials and unknown process are reported consistently', async () => {
  const { app, db, directory } = await setup();
  try {
    const unauthorized = await app.inject({ method: 'GET', url: '/api/v1/system/overview' });
    assert.equal(unauthorized.statusCode, 401);
    assert.equal(unauthorized.json().success, false);

    await app.inject({ method: 'POST', url: '/api/v1/auth/register', payload: { username: 'owner2', password: 'long-password-123' } });
    const login = await app.inject({ method: 'POST', url: '/api/v1/auth/login', payload: { username: 'owner2', password: 'long-password-123' } });
    const token = login.json().data.token;
    const process = await app.inject({ method: 'GET', url: '/api/v1/processes/not-a-pid', headers: { authorization: `Bearer ${token}` } });
    assert.equal(process.statusCode, 400);
  } finally {
    await app.close();
    db.close();
    fs.rmSync(directory, { recursive: true, force: true });
  }
});
