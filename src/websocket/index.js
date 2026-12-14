import { randomUUID } from 'node:crypto';

export function registerWebSockets(app, db, events) {
  for (const channel of ['events', 'monitor', 'ai']) {
    app.register(async (instance) => {
      instance.get(`/ws/v1/${channel}`, { websocket: true }, (socket, request) => {
        const authenticateRequest = async () => {
          const authorization = request.headers.authorization;
          if (!authorization?.startsWith('Bearer ') && request.url.includes('access_token=')) return null;
          if (!authorization?.startsWith('Bearer ')) {
            const error = new Error('Authentication required');
            error.statusCode = 401;
            throw error;
          }
          return app.authenticate(request);
        };

        authenticateRequest().then((principal) => {
          if (!principal) {
            socket.close(4401, 'Authentication required');
            return;
          }
          if (channel === 'events' && !principal.permissions?.includes('events:read') && principal.role !== 'admin') {
            socket.close(4403, 'Missing permission');
            return;
          }
          if (channel === 'monitor' && !principal.permissions?.includes('system:read') && principal.role !== 'admin') {
            socket.close(4403, 'Missing permission');
            return;
          }
          const connectionId = randomUUID();
          db.prepare(`
            INSERT INTO websocket_connections (id,principal_type,principal_id,channel,subscriptions,connected_at)
            VALUES (?, ?, ?, ?, '[]', CURRENT_TIMESTAMP)
          `).run(connectionId, principal.type, principal.id, channel);
          const unsubscribe = events.subscribe((event) => {
            if (socket.readyState === socket.OPEN) socket.send(JSON.stringify({ type: event.type, payload: event.payload, timestamp: event.timestamp }));
          });

          const heartbeat = setInterval(() => {
            if (socket.readyState === socket.OPEN) socket.send(JSON.stringify({ type: 'heartbeat', timestamp: new Date().toISOString() }));
          }, 30000);

          socket.on('message', (raw) => {
            try {
              const message = JSON.parse(raw.toString());
              if (message.type === 'ping') socket.send(JSON.stringify({ type: 'pong', timestamp: new Date().toISOString() }));
              if (message.type === 'subscribe') socket.send(JSON.stringify({ type: 'subscribed', categories: Array.isArray(message.categories) ? message.categories : [] }));
            } catch {
              socket.send(JSON.stringify({ type: 'error', error: { code: 'INVALID_MESSAGE', message: 'Invalid JSON' } }));
            }
          });
          socket.on('close', () => {
            clearInterval(heartbeat);
            unsubscribe();
            db.prepare('UPDATE websocket_connections SET disconnected_at=CURRENT_TIMESTAMP WHERE id=?').run(connectionId);
          });
          socket.send(JSON.stringify({ type: 'connected', connectionId, channel, timestamp: new Date().toISOString() }));
        }).catch(() => socket.close(4401, 'Authentication required'));
      });
    });
  }
}
