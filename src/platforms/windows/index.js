import os from 'node:os';
import { execFile as execFileCallback } from 'node:child_process';
import { promisify } from 'node:util';

const execFile = promisify(execFileCallback);

export async function discoverProcesses() {
  try {
    const script = "Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine | ConvertTo-Json -Compress";
    const { stdout } = await execFile('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], { timeout: 15000 });
    const parsed = JSON.parse(stdout || '[]');
    const rows = Array.isArray(parsed) ? parsed : [parsed];
    return rows.map((row) => ({
      id: `windows:${row.ProcessId}:${row.CreationDate ?? 'unknown'}`,
      pid: row.ProcessId,
      ppid: row.ParentProcessId,
      name: row.Name ?? null,
      executable: row.Name ?? null,
      path: row.ExecutablePath ?? null,
      arguments: row.CommandLine ? [row.CommandLine] : [],
      username: null,
      platform: 'windows',
      type: 'process',
      state: 'running',
      ports: [],
      unavailable: row.ExecutablePath ? [] : ['executable path unavailable'],
      origin: 'windows-cim',
    }));
  } catch (error) {
    return [];
  }
}

export async function systemOverview() {
  return {
    platform: 'windows',
    hostname: os.hostname(),
    uptimeSeconds: Math.floor(os.uptime()),
    cpuCount: os.cpus().length,
    memory: { totalBytes: os.totalmem(), freeBytes: os.freemem(), usedBytes: os.totalmem() - os.freemem() },
  };
}

export async function listServices() {
  try {
    const script = "Get-Service | Select-Object Name,DisplayName,Status,StartType | ConvertTo-Json -Compress";
    const { stdout } = await execFile('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], { timeout: 15000 });
    const parsed = JSON.parse(stdout || '[]');
    const rows = Array.isArray(parsed) ? parsed : [parsed];
    return rows.map((row) => ({
      id: `windows:${row.Name}`,
      name: row.Name,
      description: row.DisplayName,
      category: 'native',
      platform: 'windows',
      state: String(row.Status).toLowerCase(),
      startMode: row.StartType,
    }));
  } catch (error) {
    return [{ id: 'windows-services', name: 'Windows Services', category: 'native', platform: 'windows', state: 'unavailable', unavailable: [error.message] }];
  }
}

export async function listPorts() {
  try {
    const { stdout } = await execFile('netstat.exe', ['-ano', '-p', 'tcp'], { timeout: 15000 });
    return stdout.split('\n').slice(4).filter((line) => line.includes('LISTENING')).map((line) => {
      const fields = line.trim().split(/\s+/);
      const endpoint = fields[1] ?? '';
      const lastColon = endpoint.lastIndexOf(':');
      return {
        address: endpoint.slice(0, lastColon),
        port: Number(endpoint.slice(lastColon + 1)),
        protocol: 'tcp',
        pid: fields[4] ? Number(fields[4]) : null,
      };
    });
  } catch {
    return [];
  }
}

export async function serviceAction(id, action) {
  const name = id.startsWith('windows:') ? id.slice(8) : id;
  if (!/^[a-zA-Z0-9_. -]+$/.test(name)) throw new Error('Invalid Windows service name');
  const command = action === 'start' ? 'Start-Service' : action === 'stop' ? 'Stop-Service' : 'Restart-Service';
  await execFile('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', `${command} -Name '${name.replace(/'/g, "''")}'`], { timeout: 30000 });
  return { id: `windows:${name}`, name, state: action === 'stop' ? 'stopped' : 'running' };
}

export async function terminateProcess(pid) {
  if (!Number.isInteger(pid) || pid <= 0) throw new Error('Invalid PID');
  await execFile('taskkill.exe', ['/PID', String(pid), '/T'], { timeout: 30000 });
  return { pid, requested: true };
}
