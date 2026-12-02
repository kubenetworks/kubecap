import type {
  AuthSession,
  CaptureSession,
  LiveEvent,
  LiveStatus,
  LiveWireEvent,
  MessageFilter,
  Packet,
  PacketFilter,
  PacketPage,
  PolicyInput,
  PolicyResource,
  ProtocolMessage,
  Workload,
} from './types';

export class ApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
  }
}

type Fetch = typeof globalThis.fetch;

async function requestJSON<T>(path: string, init: RequestInit = {}, fetchImpl: Fetch = globalThis.fetch): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json', ...(init.headers as Record<string, string> | undefined) };
  if (init.body) headers['Content-Type'] = 'application/json';
  const response = await fetchImpl(path, { ...init, credentials: 'same-origin', headers });
  if (!response.ok) {
    let message = `request failed with status ${response.status}`;
    try {
      const body = await response.json() as { error?: { message?: string } };
      if (body.error?.message) message = body.error.message;
    } catch {
      // Keep the generic status message when the server did not return its error DTO.
    }
    throw new ApiError(response.status, message);
  }
  if (response.status === 204) return undefined as T;
  return response.json() as Promise<T>;
}

export function login(token: string, fetchImpl: Fetch = globalThis.fetch): Promise<AuthSession> {
  return requestJSON('/api/v1/auth/token', { method: 'POST', body: JSON.stringify({ token }) }, fetchImpl);
}

export function logout(csrfToken: string, fetchImpl: Fetch = globalThis.fetch): Promise<void> {
  return requestJSON('/api/v1/logout', { method: 'POST', headers: { 'X-CSRF-Token': csrfToken } }, fetchImpl);
}

function packetQuery(filter: PacketFilter): string {
  const query = new URLSearchParams({ namespace: filter.namespace });
  for (const [key, value] of Object.entries(filter)) {
    if (key !== 'namespace' && value !== undefined && value !== '') query.set(key, String(value));
  }
  return query.toString();
}

export async function listPackets(filter: PacketFilter, fetchImpl: Fetch = globalThis.fetch): Promise<PacketPage> {
  return requestJSON(`/api/v1/packets?${packetQuery(filter)}`, {}, fetchImpl);
}

export async function listMessages(filter: MessageFilter, fetchImpl: Fetch = globalThis.fetch): Promise<ProtocolMessage[]> {
  const query = new URLSearchParams({ namespace: filter.namespace });
  for (const [key, value] of Object.entries(filter)) {
    if (key !== 'namespace' && value !== undefined && value !== '') query.set(key, String(value));
  }
  const result = await requestJSON<{ messages: ProtocolMessage[] }>(`/api/v1/protocol-messages?${query}`, {}, fetchImpl);
  return result.messages;
}

export function getPacket(namespace: string, id: string, fetchImpl: Fetch = globalThis.fetch): Promise<Packet> {
  return requestJSON(`/api/v1/packets/${encodeURIComponent(id)}?${new URLSearchParams({ namespace })}`, {}, fetchImpl);
}

export async function listSessions(namespace: string, fetchImpl: Fetch = globalThis.fetch): Promise<CaptureSession[]> {
  const result = await requestJSON<{ sessions: CaptureSession[] }>(`/api/v1/sessions?${new URLSearchParams({ namespace })}`, {}, fetchImpl);
  return result.sessions;
}

export async function listWorkloads(namespace: string, fetchImpl: Fetch = globalThis.fetch): Promise<Workload[]> {
  const result = await requestJSON<{ workloads: Workload[] }>(`/api/v1/workloads?${new URLSearchParams({ namespace })}`, {}, fetchImpl);
  return result.workloads;
}

export async function listPolicies(namespace: string, fetchImpl: Fetch = globalThis.fetch): Promise<PolicyResource[]> {
  const result = await requestJSON<{ policies: PolicyResource[] }>(`/api/v1/policies?${new URLSearchParams({ namespace })}`, {}, fetchImpl);
  return result.policies;
}

export function createPolicy(policy: PolicyInput, csrfToken: string, fetchImpl: Fetch = globalThis.fetch): Promise<PolicyResource> {
  const query = new URLSearchParams({ namespace: policy.metadata.namespace });
  return requestJSON(`/api/v1/policies?${query}`, {
    method: 'POST', headers: { 'X-CSRF-Token': csrfToken }, body: JSON.stringify(policy),
  }, fetchImpl);
}

export interface ExportFilter {
  namespace: string;
  session: string;
  generation?: number;
  from: string;
  to: string;
}

export interface PCAPExport {
  blob: Blob;
  missing: number;
  truncated: boolean;
}

export async function exportPCAP(
  filter: ExportFilter,
  csrfToken: string,
  fetchImpl: typeof globalThis.fetch = globalThis.fetch,
): Promise<PCAPExport> {
  const query = new URLSearchParams({
    namespace: filter.namespace,
    session: filter.session,
    from: filter.from,
    to: filter.to,
  });
  if (filter.generation !== undefined) {
    query.set('generation', String(filter.generation));
  }
  const response = await fetchImpl(`/api/v1/export.pcap?${query}`, {
    method: 'GET',
    credentials: 'same-origin',
    referrerPolicy: 'same-origin',
    headers: { 'X-CSRF-Token': csrfToken },
  });
  if (!response.ok) {
    throw new ApiError(response.status, `export failed with status ${response.status}`);
  }
  const missingText = response.headers.get('Kubecap-Missing-Packets') ?? '0';
  const parsedMissing = Number(missingText);
  return {
    blob: await response.blob(),
    missing: Number.isSafeInteger(parsedMissing) && parsedMissing >= 0 ? parsedMissing : 0,
    truncated: response.headers.get('Kubecap-Truncated') === 'true',
  };
}

export function connectLive(
  namespace: string,
  session: string,
  onEvent: (event: LiveEvent) => void,
  onStatus: (status: LiveStatus) => void,
): () => void {
  const url = new URL('/api/v1/live', window.location.href);
  url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:';
  url.search = new URLSearchParams({ namespace, session }).toString();
  let cancelled = false;
  let connectedOnce = false;
  let failedAttempts = 0;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let socket: WebSocket | undefined;

  const scheduleReconnect = () => {
    if (cancelled) return;
    onStatus('disconnected');
    const delay = Math.min(2000, 100 * 2 ** failedAttempts);
    failedAttempts = Math.min(failedAttempts + 1, 5);
    timer = setTimeout(connect, delay);
  };
  const connect = () => {
    if (cancelled) return;
    onStatus('connecting');
    try {
      socket = new WebSocket(url);
    } catch {
      scheduleReconnect();
      return;
    }
    const current = socket;
    current.onopen = () => {
      if (cancelled) return;
      const reconnect = connectedOnce;
      connectedOnce = true;
      failedAttempts = 0;
      onStatus('connected');
      if (reconnect) {
        // The Hub has no replay. Reconcile every generation through the existing
        // bounded HTTP recovery path instead of assuming a clean continuation.
        onEvent({
          type: 'gap', sessionID: session, generation: 0, fromSequence: 0,
          throughSequence: Number.MAX_SAFE_INTEGER, lastSequence: Number.MAX_SAFE_INTEGER,
        });
      }
    };
    current.onmessage = (message) => {
      if (cancelled || socket !== current) return;
      try {
        const event = JSON.parse(String(message.data)) as LiveWireEvent;
        if (event.type === 'batch') {
          for (const packet of event.packets) onEvent({ type: 'packet', packet });
        } else if (event.type === 'packet' || event.type === 'gap') {
          onEvent(event);
        }
      } catch {
        onStatus('error');
      }
    };
    current.onerror = () => { if (!cancelled) onStatus('error'); };
    current.onclose = scheduleReconnect;
  };
  connect();
  return () => {
    cancelled = true;
    if (timer !== undefined) clearTimeout(timer);
    socket?.close();
    socket = undefined;
  };
}

export interface AnalyzerClient {
  login(token: string): Promise<AuthSession>;
  logout(csrfToken: string): Promise<void>;
  listPackets(filter: PacketFilter): Promise<PacketPage>;
  listMessages(filter: MessageFilter): Promise<ProtocolMessage[]>;
  getPacket(namespace: string, id: string): Promise<Packet>;
  listSessions(namespace: string): Promise<CaptureSession[]>;
  listWorkloads(namespace: string): Promise<Workload[]>;
  listPolicies(namespace: string): Promise<PolicyResource[]>;
  createPolicy(policy: PolicyInput, csrfToken: string): Promise<PolicyResource>;
  exportPCAP(filter: ExportFilter, csrfToken: string): Promise<PCAPExport>;
  connectLive(namespace: string, session: string, onEvent: (event: LiveEvent) => void, onStatus: (status: LiveStatus) => void): () => void;
}

export const defaultClient: AnalyzerClient = {
  login, logout, listPackets, listMessages, getPacket, listSessions, listWorkloads, listPolicies, createPolicy, exportPCAP, connectLive,
};
