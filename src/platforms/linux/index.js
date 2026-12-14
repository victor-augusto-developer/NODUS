import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { execFile as execFileCallback } from 'node:child_process';
import { promisify } from 'node:util';

const execFile = promisify(execFileCallback);

async function readText(file) {
  try { return await fs.readFile(file, 'utf8'); } catch { return null; }
}

export async function discoverProcesses() {
  let entries;
  try { entries = await fs.readdir('/proc', { withFileTypes: true }); } catch {
    return [];
  }
  const processes = [];
  for (const entry of entries) {
    if (!entry.isDirectory() || !/^\d+$/.test(entry.name)) continue;
    const pid = Number(entry.name);
    const [stat, status, cmdline] = await Promise.all([
      readText(`/proc/${pid}/stat`),
      readText(`/proc/${pid}/status`),
      readText(`/proc/${pid}/cmdline`),
    ]);
    if (!stat) continue;
    const closeParen = stat.lastIndexOf(')');
    const rest = stat.slice(closeParen + 2).trim().split(/\s+/);
    const name = stat.slice(stat.indexOf('(') + 1, closeParen);
    const ppid = Number(rest[1]);
    const utime = Number(rest[11] ?? 0);
    const stime = Number(rest[12] ?? 0);
    const rssPages = Number(rest[21] ?? 0);
    const startTicks = Number(rest[19] ?? 0);
    const statusFields = Object.fromEntries((status ?? '').split('\n').filter(Boolean).map((line) => {
      const index = line.indexOf(':');
      return index < 0 ? [line, ''] : [line.slice(0, index), line.slice(index + 1).trim()];
    }));
    const uid = statusFields.Uid?.split(/\s+/)[0];
    const args = cmdline ? cmdline.replace(/\0/g, ' ').trim().split(/\s+/).filter(Boolean) : [];
    processes.push({
      id: `${pid}:${startTicks}`,
      pid,
      ppid: Number.isFinite(ppid) ? ppid : null,
      name,
      executable: args[0] ? path.basename(args[0]) : name,
      path: args[0] ?? null,
      arguments: args.slice(1),
      username: uid ? `uid:${uid}` : null,
      platform: 'linux',
      type: 'process',
      state: 'running',
      startedAt: null,
      uptimeSeconds: null,
      cpu: null,
      memoryBytes: Number.isFinite(rssPages) ? rssPages * os.constants?.SIGTERM ? rssPages * 4096 : rssPages * 4096 : null,
      ports: [],
      unavailable: status ? [] : ['process status unavailable'],
      origin: 'linux-proc',
    });
  }
  return processes;
}

export async function systemOverview() {
  const [cpuStat, meminfo] = await Promise.all([
    readText('/proc/stat'),
    readText('/proc/meminfo'),
  ]);
  const memory = {};
  for (const line of (meminfo ?? '').split('\n')) {
    const match = line.match(/^([^:]+):\s*(\d+)\s*kB/);
    if (match) memory[match[1]] = Number(match[2]) * 1024;
  }
  const cpuLine = (cpuStat ?? '').split('\n').find((line) => line.startsWith('cpu '));
  const cpuTimes = cpuLine ? cpuLine.trim().split(/\s+/).slice(1).map(Number) : [];
  const idle = cpuTimes[3] ?? 0;
  const total = cpuTimes.reduce((sum, value) => sum + value, 0);
  return {
    platform: 'linux',
    hostname: os.hostname(),
    uptimeSeconds: Math.floor(os.uptime()),
    cpuCount: os.cpus().length,
    cpuIdlePercent: total ? Number(((idle / total) * 100).toFixed(2)) : null,
    memory: {
      totalBytes: memory.MemTotal ?? null,
      availableBytes: memory.MemAvailable ?? null,
      usedBytes: memory.MemTotal && memory.MemAvailable ? memory.MemTotal - memory.MemAvailable : null,
    },
  };
}

export async function listServices() {
  try {
    const { stdout } = await execFile('systemctl', ['list-unit-files', '--type=service', '--no-pager', '--no-legend'], { timeout: 10000 });
    return stdout.split('\n').filter(Boolean).map((line) => {
      const [name, startMode = 'unknown'] = line.trim().split(/\s+/);
      return { id: `systemd:${name}`, name, category: 'native', platform: 'linux', state: 'unknown', startMode };
    });
  } catch (error) {
    return [{ id: 'systemd', name: 'systemd', category: 'native', platform: 'linux', state: 'unavailable', unavailable: [error.message] }];
  }
}

export async function listPorts() {
  try {
    const { stdout } = await execFile('ss', ['-ltnp'], { timeout: 10000 });
    return stdout.split('\n').slice(1).filter(Boolean).map((line) => {
      const fields = line.trim().split(/\s+/);
      const localAddress = fields[3] ?? null;
      const lastColon = localAddress?.lastIndexOf(':') ?? -1;
      return {
        address: lastColon >= 0 ? localAddress.slice(0, lastColon) : null,
        port: lastColon >= 0 ? Number(localAddress.slice(lastColon + 1)) : null,
        protocol: 'tcp',
        process: fields[5] ?? null,
      };
    });
  } catch {
    return [];
  }
}

export async function serviceAction(id, action) {
  const name = id.startsWith('systemd:') ? id.slice(8) : id;
  if (!/^[a-zA-Z0-9_.@-]+\.service$/.test(name)) throw new Error('Invalid systemd service name');
  await execFile('systemctl', [action === 'restart' ? 'restart' : action, name], { timeout: 30000 });
  const { stdout } = await execFile('systemctl', ['is-active', name], { timeout: 10000 }).catch((error) => ({ stdout: error.stdout ?? 'unknown' }));
  return { id: `systemd:${name}`, name, state: stdout.trim() };
}

export async function terminateProcess(pid) {
  if (!Number.isInteger(pid) || pid <= 0) throw new Error('Invalid PID');
  process.kill(pid, 'SIGTERM');
  return { pid, signal: 'SIGTERM', requested: true };
}
