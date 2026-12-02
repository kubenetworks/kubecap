import { vi } from 'vitest';
import { ApiError, connectLive, createPolicy, exportPCAP, getPacket, listMessages, listPackets, login } from './api';
import type { LiveEvent } from './types';

it('uses cookie authentication and parses structured packet filters', async () => {
  const fetcher = vi.fn().mockResolvedValue(new Response(JSON.stringify({ packets: [], nextCursor: 'next' }), { status: 200 }));
  await listPackets({ namespace: 'shop', session: 'session id', protocol: 'TCP', srcPort: 1234, q: 'needle' }, fetcher);
  const [url, init] = fetcher.mock.calls[0];
  const parsed = new URL(url, 'https://kubecap.test');
  expect(parsed.pathname).toBe('/api/v1/packets');
  expect(parsed.searchParams.get('namespace')).toBe('shop');
  expect(parsed.searchParams.get('session')).toBe('session id');
  expect(parsed.searchParams.get('protocol')).toBe('TCP');
  expect(parsed.searchParams.get('srcPort')).toBe('1234');
  expect(parsed.searchParams.get('q')).toBe('needle');
  expect(init.credentials).toBe('same-origin');
});

it('logs in with a token and sends CSRF only on policy mutations', async () => {
  const fetcher = vi.fn()
    .mockResolvedValueOnce(new Response(JSON.stringify({ identity: 'alice', groups: [], expires: '2027-01-01T00:00:00Z', csrfToken: 'csrf' }), { status: 200 }))
    .mockResolvedValueOnce(new Response(JSON.stringify({ metadata: { name: 'p' } }), { status: 201 }));
  await login('token-secret', fetcher);
  expect(fetcher.mock.calls[0][1].headers['X-CSRF-Token']).toBeUndefined();
  await createPolicy({ metadata: { name: 'p', namespace: 'shop' }, spec: { workloadRef: { kind: 'Deployment', name: 'web' } } }, 'csrf', fetcher);
  expect(fetcher.mock.calls[1][1].headers['X-CSRF-Token']).toBe('csrf');
  expect(fetcher.mock.calls[1][1].headers.Origin).toBeUndefined();
});

it('loads raw packet bytes only through the selected packet detail endpoint', async () => {
  const fetcher = vi.fn().mockResolvedValue(new Response(JSON.stringify({ id: 'id', rawBase64: 'R0VU' }), { status: 200 }));
  const packet = await getPacket('shop', 'session:1:2', fetcher);
  expect(packet.rawBase64).toBe('R0VU');
  expect(fetcher.mock.calls[0][0]).toBe('/api/v1/packets/session%3A1%3A2?namespace=shop');
});

it('exposes HTTP status for permission-specific messaging', async () => {
  const fetcher = vi.fn().mockResolvedValue(new Response(JSON.stringify({ error: { message: 'denied' } }), { status: 403 }));
  await expect(getPacket('shop', 'id', fetcher)).rejects.toMatchObject({ status: 403, message: 'denied' });
  await expect(getPacket('shop', 'id', fetcher)).rejects.toBeInstanceOf(ApiError);
});

it('lists typed protocol messages with generation and flow filters', async () => {
  const fetcher = vi.fn().mockResolvedValue(new Response(JSON.stringify({ messages: [{ messageSequence: 2, requestMessageSequence: 1, latencyNanos: 375000000 }] }), { status: 200 }));
  const messages = await listMessages({ namespace: 'shop', session: 's', generation: 7, flowID: 42, protocol: 'HTTP/1.1', limit: 200 }, fetcher);
  expect(messages[0]).toMatchObject({ messageSequence: 2, requestMessageSequence: 1, latencyNanos: 375000000 });
  const url = new URL(fetcher.mock.calls[0][0], 'https://kubecap.test');
  expect(url.pathname).toBe('/api/v1/protocol-messages');
  expect(url.searchParams.get('generation')).toBe('7');
  expect(url.searchParams.get('flowID')).toBe('42');
});

it('returns PCAP content together with missing and truncation warnings', async () => {
  const fetcher = vi.fn().mockResolvedValue(new Response('pcap', {
    status: 200,
    headers: { 'Kubecap-Missing-Packets': '2', 'Kubecap-Truncated': 'true' },
  }));
  const result = await exportPCAP({ namespace: 'shop', session: 's', from: '1', to: '2' }, 'csrf', fetcher);
  expect(result.missing).toBe(2);
  expect(result.truncated).toBe(true);
  expect(result.blob.size).toBe(4);
});

it('reconnects with cancellable backoff and requests bounded full-Session reconciliation', () => {
  vi.useFakeTimers();
  class ReconnectSocket {
    static instances: ReconnectSocket[] = [];
    onmessage: ((event: { data: string }) => void) | null = null;
    onopen: (() => void) | null = null;
    onerror: (() => void) | null = null;
    onclose: (() => void) | null = null;
    constructor(public url: string) { ReconnectSocket.instances.push(this); }
    close() { this.onclose?.(); }
  }
  vi.stubGlobal('WebSocket', ReconnectSocket);
  try {
    const events: LiveEvent[] = [];
    const close = connectLive('shop', 's', (event) => events.push(event), () => {});
    ReconnectSocket.instances[0].onopen?.();
    ReconnectSocket.instances[0].onclose?.();
    vi.advanceTimersByTime(100);
    expect(ReconnectSocket.instances).toHaveLength(2);
    ReconnectSocket.instances[1].onopen?.();
    expect(events).toContainEqual({
      type: 'gap', sessionID: 's', generation: 0, fromSequence: 0,
      throughSequence: Number.MAX_SAFE_INTEGER, lastSequence: Number.MAX_SAFE_INTEGER,
    });
    close();
    vi.advanceTimersByTime(10000);
    expect(ReconnectSocket.instances).toHaveLength(2);
  } finally {
    vi.unstubAllGlobals();
    vi.useRealTimers();
  }
});

it('expands bounded live batches in order and preserves gap events', () => {
  class FakeWebSocket {
    static latest: FakeWebSocket;
    onmessage: ((event: { data: string }) => void) | null = null;
    onopen: (() => void) | null = null;
    onerror: (() => void) | null = null;
    onclose: (() => void) | null = null;
    constructor(public url: string) { FakeWebSocket.latest = this; }
    emit(event: unknown) { this.onmessage?.({ data: JSON.stringify(event) }); }
    close() { this.onclose?.(); }
  }
  vi.stubGlobal('WebSocket', FakeWebSocket);
  try {
    const received: LiveEvent[] = [];
    const close = connectLive('shop', 's', (event) => received.push(event), () => {});
    FakeWebSocket.latest.emit({ type: 'batch', packets: [{ sequence: 1 }, { sequence: 2 }] });
    FakeWebSocket.latest.emit({ type: 'gap', sessionID: 's', lastSequence: 2 });
    expect(received.map((event) => event.type)).toEqual(['packet', 'packet', 'gap']);
    expect(received.slice(0, 2).map((event) => event.type === 'packet' ? event.packet.sequence : 0)).toEqual([1, 2]);
    close();
  } finally {
    vi.unstubAllGlobals();
  }
});
