# NODUS
Cross-platform service and process manager for Windows and Linux, featuring REST API, WebSocket, real-time monitoring, and AI agent integration.

## Executar

Requisitos: Node.js 22 ou superior.

```bash
npm install
npm run migrate
npm start
```

Por padrão o servidor aceita apenas conexões locais em `127.0.0.1:3000`.

## Configuração

Copie `.env.example` para `.env` e ajuste as variáveis:

- `NODUS_HOST`: interface de escuta.
- `NODUS_PORT`: porta HTTP.
- `NODUS_DB_PATH`: caminho do banco SQLite.
- `NODUS_MONITOR_INTERVAL_MS`: intervalo de coleta.
- `NODUS_METRIC_RETENTION_DAYS`: período de retenção destinado a métricas.

## Primeiros passos

```bash
curl -X POST http://127.0.0.1:3000/api/v1/auth/register \
  -H 'content-type: application/json' \
  -d '{"username":"admin","password":"uma-senha-segura","displayName":"Administrador"}'

curl -X POST http://127.0.0.1:3000/api/v1/auth/login \
  -H 'content-type: application/json' \
  -d '{"username":"admin","password":"uma-senha-segura"}'
```

Use o token retornado no cabeçalho `Authorization: Bearer <token>`. API Keys criadas têm o mesmo formato.

## Interface

- REST: prefixo `/api/v1`
- Eventos WebSocket: `/ws/v1/events`
- Monitoramento WebSocket: `/ws/v1/monitor`
- Integração de agentes: `/ws/v1/ai`
- Banco: `data/nodus.db`, com migrations automáticas e WAL.

As respostas REST usam `{ success, data, timestamp }` ou `{ success: false, error, timestamp }`.

## Limitações por plataforma

- Linux: processos são descobertos via `/proc`; serviços nativos usam `systemctl`; alguns campos podem exigir permissões.
- Windows: processos e serviços usam PowerShell/CIM. Operações administrativas podem exigir o terminal elevado.
- CPU por processo, portas detalhadas e informações de usuário podem ficar indisponíveis conforme permissões e ferramentas instaladas.
- O NODUS nunca usa `shell: true` e não executa comandos arbitrários fornecidos pela API.
