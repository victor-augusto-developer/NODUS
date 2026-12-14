export const migrations = [
  {
    version: 1,
    name: 'initial_schema',
    sql: `
      CREATE TABLE IF NOT EXISTS schema_migrations (
        version INTEGER PRIMARY KEY,
        name TEXT NOT NULL,
        applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
      );
      CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        username TEXT NOT NULL UNIQUE,
        display_name TEXT,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'admin',
        active INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS sessions (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        token_hash TEXT NOT NULL UNIQUE,
        expires_at TEXT NOT NULL,
        revoked_at TEXT,
        created_at TEXT NOT NULL,
        last_used_at TEXT,
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
      );
      CREATE TABLE IF NOT EXISTS api_keys (
        id TEXT PRIMARY KEY,
        user_id TEXT,
        agent_id TEXT,
        name TEXT NOT NULL,
        key_prefix TEXT NOT NULL,
        key_hash TEXT NOT NULL UNIQUE,
        permissions TEXT NOT NULL DEFAULT '[]',
        expires_at TEXT,
        revoked_at TEXT,
        created_at TEXT NOT NULL,
        last_used_at TEXT,
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
        CHECK (user_id IS NOT NULL OR agent_id IS NOT NULL)
      );
      CREATE TABLE IF NOT EXISTS ai_agents (
        id TEXT PRIMARY KEY,
        owner_user_id TEXT NOT NULL,
        name TEXT NOT NULL,
        description TEXT,
        active INTEGER NOT NULL DEFAULT 1,
        expires_at TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        FOREIGN KEY(owner_user_id) REFERENCES users(id) ON DELETE CASCADE
      );
      CREATE TABLE IF NOT EXISTS ai_agent_permissions (
        agent_id TEXT NOT NULL,
        permission TEXT NOT NULL,
        PRIMARY KEY(agent_id, permission),
        FOREIGN KEY(agent_id) REFERENCES ai_agents(id) ON DELETE CASCADE
      );
      CREATE TABLE IF NOT EXISTS processes (
        id TEXT PRIMARY KEY,
        pid INTEGER,
        ppid INTEGER,
        name TEXT,
        executable TEXT,
        path TEXT,
        arguments TEXT,
        username TEXT,
        platform TEXT,
        process_type TEXT,
        state TEXT,
        started_at TEXT,
        uptime_seconds INTEGER,
        cpu_percent REAL,
        memory_bytes INTEGER,
        ports TEXT,
        origin TEXT,
        unavailable TEXT,
        exit_code INTEGER,
        last_seen_at TEXT,
        stopped_at TEXT
      );
      CREATE TABLE IF NOT EXISTS services (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        description TEXT,
        category TEXT NOT NULL,
        executable TEXT,
        state TEXT,
        platform TEXT,
        start_mode TEXT,
        uptime_seconds INTEGER,
        unavailable TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS custom_services (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        description TEXT,
        executable TEXT NOT NULL,
        arguments TEXT NOT NULL DEFAULT '[]',
        working_directory TEXT,
        environment TEXT NOT NULL DEFAULT '{}',
        restart_policy TEXT NOT NULL DEFAULT 'never',
        start_configuration TEXT NOT NULL DEFAULT '{}',
        pid INTEGER,
        state TEXT NOT NULL DEFAULT 'stopped',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS operations (
        id TEXT PRIMARY KEY,
        principal_type TEXT NOT NULL,
        principal_id TEXT NOT NULL,
        action TEXT NOT NULL,
        target_type TEXT,
        target_id TEXT,
        status TEXT NOT NULL,
        request TEXT,
        result TEXT,
        error TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        completed_at TEXT
      );
      CREATE TABLE IF NOT EXISTS events (
        id TEXT PRIMARY KEY,
        category TEXT NOT NULL,
        type TEXT NOT NULL,
        source TEXT,
        actor_type TEXT,
        actor_id TEXT,
        payload TEXT,
        created_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS logs (
        id TEXT PRIMARY KEY,
        level TEXT NOT NULL,
        source TEXT,
        message TEXT NOT NULL,
        metadata TEXT,
        created_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS websocket_connections (
        id TEXT PRIMARY KEY,
        principal_type TEXT,
        principal_id TEXT,
        channel TEXT NOT NULL,
        subscriptions TEXT,
        connected_at TEXT NOT NULL,
        disconnected_at TEXT,
        last_ping_at TEXT
      );
      CREATE TABLE IF NOT EXISTS monitoring_snapshots (
        id TEXT PRIMARY KEY,
        cpu TEXT,
        memory TEXT,
        process_count INTEGER,
        service_count INTEGER,
        port_count INTEGER,
        uptime_seconds INTEGER,
        created_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS system_history (
        id TEXT PRIMARY KEY,
        metric TEXT NOT NULL,
        value TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS settings (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
      CREATE INDEX IF NOT EXISTS idx_api_keys_user ON api_keys(user_id);
      CREATE INDEX IF NOT EXISTS idx_api_keys_agent ON api_keys(agent_id);
      CREATE INDEX IF NOT EXISTS idx_processes_pid ON processes(pid);
      CREATE INDEX IF NOT EXISTS idx_events_created ON events(created_at);
      CREATE INDEX IF NOT EXISTS idx_operations_created ON operations(created_at);
      CREATE INDEX IF NOT EXISTS idx_logs_created ON logs(created_at);
      CREATE INDEX IF NOT EXISTS idx_monitoring_created ON monitoring_snapshots(created_at);
    `,
  },
];
