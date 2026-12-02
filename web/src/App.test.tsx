import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { vi } from 'vitest';
import App from './App';
import { ApiError, type AnalyzerClient, type PCAPExport } from './api';
import type { LiveEvent, Packet, PolicyResource } from './types';

const packet: Packet = {
  id: 'czo3Ojk',
  sessionID: 's',
  generation: 7,
  sequence: 9,
  namespace: 'shop',
  timestamp: '2026-11-30T00:00:00Z',
  source: '10.0.0.1:1234',
  destination: '10.0.0.2:80',
  protocol: 'TCP',
  length: 6,
  summary: 'GET /live HTTP/1.1',
  details: { method: { value: 'GET', offset: 0, length: 3 } },
  rawBase64: 'R0VUIC8=',
};

function makeClient(overrides: Partial<AnalyzerClient> = {}): AnalyzerClient {
  return {
    login: vi.fn().mockResolvedValue({ identity: 'alice', groups: ['developers'], expires: '2027-01-01T00:00:00Z', csrfToken: 'csrf-token' }),
    logout: vi.fn().mockResolvedValue(undefined),
    listPackets: vi.fn().mockResolvedValue({ packets: [] }),
    listMessages: vi.fn().mockResolvedValue([]),
    getPacket: vi.fn().mockResolvedValue(packet),
    listSessions: vi.fn().mockResolvedValue([]),
    listWorkloads: vi.fn().mockResolvedValue([]),
    listPolicies: vi.fn().mockResolvedValue([]),
    createPolicy: vi.fn().mockResolvedValue({}),
    exportPCAP: vi.fn().mockResolvedValue({ blob: new Blob(['pcap']), missing: 0, truncated: false }),
    connectLive: vi.fn().mockReturnValue(() => undefined),
    ...overrides,
  };
}

it('shows a live gap warning', async () => {
  render(<App initialEvents={[{ type: 'gap', sessionID: 's', lastSequence: 8 }]} />);
  expect(await screen.findByText(/live data gap/i)).toBeInTheDocument();
});

it('recovers packets after the last acknowledged sequence over authorized HTTP', async () => {
  const client = makeClient({ listPackets: vi.fn().mockResolvedValue({ packets: [packet] }) });
  render(<App client={client} initialNamespace="shop" initialSession="s" initialEvents={[{ type: 'gap', sessionID: 's', lastSequence: 8 }]} />);
  expect(await screen.findByText(/recovered live data gap/i)).toBeInTheDocument();
  await waitFor(() => expect(client.listPackets).toHaveBeenCalledWith(expect.objectContaining({ namespace: 'shop', session: 's', limit: 1000 })));
  expect(await screen.findByText('GET /live HTTP/1.1')).toBeInTheDocument();
});

it('recovers legacy gaps with explicit zero generation range fields', async () => {
  const recovered = { ...packet, id: 'legacy-11', sequence: 11, summary: 'GET /recovered/11 HTTP/1.1' };
  const client = makeClient({ listPackets: vi.fn().mockResolvedValue({ packets: [recovered] }) });
  render(<App client={client} initialNamespace="shop" initialSession="s" initialEvents={[{
    type: 'gap', sessionID: 's', generation: 0, fromSequence: 0, throughSequence: 0, lastSequence: 8,
  }]} />);
  expect(await screen.findByText('GET /recovered/11 HTTP/1.1')).toBeInTheDocument();
});

it('recovers the inclusive drained range without crossing generations', async () => {
  const recovered = [41, 42].map((sequence) => ({ ...packet, id: `g7-${sequence}`, sequence, summary: `generation 7 packet ${sequence}` }));
  const client = makeClient({ listPackets: vi.fn().mockResolvedValue({ packets: [
    ...recovered,
    { ...packet, id: 'g7-43', sequence: 43, summary: 'outside range' },
    { ...packet, id: 'g8-41', generation: 8, sequence: 41, summary: 'wrong generation' },
  ] }) });
  render(<App client={client} initialNamespace="shop" initialSession="s" initialEvents={[{ type: 'gap', sessionID: 's', generation: 7, fromSequence: 41, throughSequence: 42, lastSequence: 42 }]} />);
  expect(await screen.findByText('generation 7 packet 41')).toBeInTheDocument();
  expect(screen.getByText('generation 7 packet 42')).toBeInTheDocument();
  expect(screen.queryByText('outside range')).not.toBeInTheDocument();
  expect(screen.queryByText('wrong generation')).not.toBeInTheDocument();
});

it('recovers all ranges from a generation-aware compacted gap', async () => {
  const client = makeClient({ listPackets: vi.fn().mockResolvedValue({ packets: [
    { ...packet, id: 'g7-1', sequence: 1, summary: 'first generation recovered' },
    { ...packet, id: 'g7-2', sequence: 2, summary: 'first generation outside' },
    { ...packet, id: 'g8-2', generation: 8, sequence: 2, summary: 'second generation recovered' },
  ] }) });
  render(<App client={client} initialNamespace="shop" initialSession="s" initialEvents={[{ type: 'gap', sessionID: 's', lastSequence: 2, ranges: [
    { generation: 7, fromSequence: 1, throughSequence: 1 },
    { generation: 8, fromSequence: 2, throughSequence: 2 },
  ] }]} />);
  expect(await screen.findByText('first generation recovered')).toBeInTheDocument();
  expect(await screen.findByText('second generation recovered')).toBeInTheDocument();
  expect(screen.queryByText('first generation outside')).not.toBeInTheDocument();
});

it('renders the selected Session received, written and dropped counters', async () => {
  const user = userEvent.setup();
  const client = makeClient({
    listSessions: vi.fn().mockResolvedValue([{
      metadata: { name: 'web-pod', namespace: 'shop' },
      status: { sessionID: 's', generation: 7, phase: 'Running', captureMode: 'ebpf', received: 1200, written: 1198, dropped: 2 },
    }]),
  });
  render(<App client={client} initialNamespace="shop" initialSession="s" />);
  await user.type(screen.getByLabelText(/kubernetes token/i), 'valid-token');
  await user.click(screen.getByRole('button', { name: /sign in/i }));
  expect(await screen.findByTestId('session-received')).toHaveTextContent('1200');
  expect(screen.getByTestId('session-written')).toHaveTextContent('1198');
  expect(screen.getByTestId('session-dropped')).toHaveTextContent('2');
  expect(screen.getByTestId('session-generation')).toHaveTextContent('7');
});

it('persistently exposes unknown transport loss instead of trusting balanced counters', async () => {
  const user = userEvent.setup();
  const client = makeClient({
    listSessions: vi.fn().mockResolvedValue([{
      metadata: { name: 'web-pod', namespace: 'shop' },
      status: {
        sessionID: 's', generation: 7, phase: 'Degraded', captureMode: 'ebpf',
        received: 100, written: 100, dropped: 0, transportLossUnknown: true,
        conditions: [{ type: 'Ready', status: 'False', reason: 'AgentTransportLossUnknown', message: 'Agent disconnected before terminal delivery was acknowledged' }],
      },
    }]),
  });
  render(<App client={client} initialNamespace="shop" initialSession="s" />);
  await user.type(screen.getByLabelText(/kubernetes token/i), 'valid-token');
  await user.click(screen.getByRole('button', { name: /sign in/i }));
  expect(await screen.findByTestId('session-transport-loss')).toHaveTextContent(/transport loss unknown/i);
  expect(screen.getByTestId('session-transport-loss')).toHaveTextContent(/counters do not prove complete delivery/i);
  expect(screen.getByTestId('session-ready')).toHaveTextContent('AgentTransportLossUnknown');
  expect(screen.getByTestId('session-ready')).toHaveTextContent('Agent disconnected before terminal delivery was acknowledged');
  expect(screen.getByTestId('session-capture-mode')).toHaveTextContent('ebpf');
});

it('renders actual fallback capture mode and reason', async () => {
  const user = userEvent.setup();
  const client = makeClient({
    listSessions: vi.fn().mockResolvedValue([{
      metadata: { name: 'web-pod', namespace: 'shop' },
      status: {
        sessionID: 's', phase: 'Running', captureMode: 'libpcap', fallbackReason: 'eBPF unavailable: BTF is not present',
        conditions: [{ type: 'Ready', status: 'True', reason: 'CaptureRunning', message: 'Capturing with libpcap' }],
      },
    }]),
  });
  render(<App client={client} initialNamespace="shop" initialSession="s" />);
  await user.type(screen.getByLabelText(/kubernetes token/i), 'valid-token');
  await user.click(screen.getByRole('button', { name: /sign in/i }));
  expect(await screen.findByTestId('session-capture-mode')).toHaveTextContent('libpcap');
  expect(screen.getByTestId('session-fallback')).toHaveTextContent('eBPF unavailable: BTF is not present');
  expect(screen.getByTestId('session-ready')).toHaveTextContent('CaptureRunning');
});

it('renders actionable Ready failure text', async () => {
  const user = userEvent.setup();
  const client = makeClient({
    listSessions: vi.fn().mockResolvedValue([{
      metadata: { name: 'web-pod', namespace: 'shop' },
      status: {
        sessionID: 's', phase: 'Failed', captureMode: 'libpcap',
        conditions: [{ type: 'Ready', status: 'False', reason: 'CaptureFailed', message: 'tcpdump exited: permission denied' }],
      },
    }]),
  });
  render(<App client={client} initialNamespace="shop" initialSession="s" />);
  await user.type(screen.getByLabelText(/kubernetes token/i), 'valid-token');
  await user.click(screen.getByRole('button', { name: /sign in/i }));
  expect(await screen.findByTestId('session-ready')).toHaveTextContent('CaptureFailed');
  expect(screen.getByTestId('session-ready')).toHaveTextContent('tcpdump exited: permission denied');
});

it('invalidates Session health on namespace, logout, and identity changes', async () => {
  const user = userEvent.setup();
  let identity = 'alice';
  const client = makeClient({
    login: vi.fn().mockImplementation(async (token: string) => {
      identity = token;
      return { identity, groups: [], expires: '2027-01-01T00:00:00Z', csrfToken: 'csrf-token' };
    }),
    listSessions: vi.fn().mockImplementation(async (namespace: string) => {
      if (identity === 'bob') return [];
      return [{
        metadata: { name: 'web-pod', namespace },
        status: {
          sessionID: namespace === 'shop' ? 's' : 'other-s', phase: 'Failed', transportLossUnknown: namespace === 'shop',
          conditions: [{ type: 'Ready', status: 'False', reason: namespace === 'shop' ? 'AgentTransportLossUnknown' : 'CaptureFailed', message: namespace === 'shop' ? 'old namespace unknown delivery' : 'old identity capture failure' }],
        },
      }];
    }),
  });
  render(<App client={client} initialNamespace="shop" initialSession="s" />);
  await user.type(screen.getByLabelText(/kubernetes token/i), 'alice');
  await user.click(screen.getByRole('button', { name: /sign in/i }));
  expect(await screen.findByTestId('session-transport-loss')).toBeInTheDocument();
  await user.clear(screen.getByLabelText(/^namespace$/i));
  await user.type(screen.getByLabelText(/^namespace$/i), 'other');
  await user.click(screen.getByRole('button', { name: /apply filters/i }));
  expect(screen.queryByTestId('session-transport-loss')).not.toBeInTheDocument();
  expect(screen.queryByText('old namespace unknown delivery')).not.toBeInTheDocument();
  expect(await screen.findByTestId('session-ready')).toHaveTextContent('old identity capture failure');
  await user.click(screen.getByRole('button', { name: /sign out/i }));
  expect(screen.queryByText('old identity capture failure')).not.toBeInTheDocument();
  await user.type(screen.getByLabelText(/kubernetes token/i), 'bob');
  await user.click(screen.getByRole('button', { name: /sign in/i }));
  expect(await screen.findByText(/signed in as bob/i)).toBeInTheDocument();
  expect(screen.queryByText('old identity capture failure')).not.toBeInTheDocument();
  expect(screen.queryByTestId('session-ready')).not.toBeInTheDocument();
});

it('polls existing Session counters and workload state', async () => {
  const user = userEvent.setup();
  const client = makeClient({
    listSessions: vi.fn()
      .mockResolvedValueOnce([{ metadata: { name: 'web-pod', namespace: 'shop' }, status: { sessionID: 's', received: 1, written: 1 } }])
      .mockResolvedValueOnce([{ metadata: { name: 'web-pod', namespace: 'shop' }, status: { sessionID: 's', received: 1, written: 1 } }])
      .mockResolvedValue([{ metadata: { name: 'web-pod', namespace: 'shop' }, status: { sessionID: 's', received: 9, written: 8 } }]),
  });
  render(<App client={client} initialNamespace="shop" initialSession="s" />);
  await user.type(screen.getByLabelText(/kubernetes token/i), 'valid-token');
  await user.click(screen.getByRole('button', { name: /sign in/i }));
  expect(await screen.findByTestId('session-received')).toHaveTextContent('1');
  await waitFor(() => expect(screen.getByTestId('session-received')).toHaveTextContent('9'), { timeout: 3500 });
  expect(vi.mocked(client.listWorkloads).mock.calls.length).toBeGreaterThanOrEqual(2);
}, 5000);

it('refreshes Sessions immediately after policy creation', async () => {
  const user = userEvent.setup();
  const client = makeClient({
    listSessions: vi.fn()
      .mockResolvedValueOnce([])
      .mockResolvedValue([{ metadata: { name: 'web-pod', namespace: 'shop' }, status: { sessionID: 'new-session', phase: 'Running', received: 5, written: 5 } }]),
  });
  render(<App client={client} initialNamespace="shop" />);
  await user.type(screen.getByLabelText(/kubernetes token/i), 'valid-token');
  await user.click(screen.getByRole('button', { name: /sign in/i }));
  const policyForm = within(document.querySelector('.policy-form') as HTMLElement);
  await user.type(policyForm.getByLabelText(/^policy name$/i), 'web-capture');
  await user.type(policyForm.getByLabelText(/^workload name$/i), 'web');
  await user.click(screen.getByRole('button', { name: /create policy/i }));
  expect(await screen.findByText(/web-capture created/i)).toBeInTheDocument();
  expect(await screen.findByTestId('session-received')).toHaveTextContent('5');
  expect(vi.mocked(client.listSessions).mock.calls.length).toBeGreaterThanOrEqual(2);
});

it.each([
  { transition: 'namespace switch', succeeds: true },
  { transition: 'namespace switch', succeeds: false },
  { transition: 'namespace round trip', succeeds: true },
  { transition: 'namespace round trip', succeeds: false },
  { transition: 'logout/relogin', succeeds: true },
  { transition: 'logout/relogin', succeeds: false },
])('invalidates deferred policy creation on $transition when success=$succeeds', async ({ transition, succeeds }) => {
  const user = userEvent.setup();
  let identity = 'alice';
  let resolveCreate!: (resource: PolicyResource) => void;
  let rejectCreate!: (cause: Error) => void;
  const createdPolicy: PolicyResource = {
    metadata: { name: 'stale-policy', namespace: 'shop' },
    spec: { workloadRef: { kind: 'Deployment', name: 'web' } },
  };
  const client = makeClient({
    login: vi.fn().mockImplementation(async (token: string) => {
      identity = token;
      return { identity, groups: [], expires: '2027-01-01T00:00:00Z', csrfToken: `${identity}-csrf` };
    }),
    listSessions: vi.fn().mockImplementation(async (namespace: string) => {
      if (identity !== 'alice' || namespace !== 'shop') return [];
      return [{ metadata: { name: 'stale-pod', namespace: 'shop' }, status: { sessionID: 'stale-session', received: 99 } }];
    }),
    createPolicy: vi.fn(() => new Promise<PolicyResource>((resolve, reject) => {
      resolveCreate = resolve;
      rejectCreate = reject;
    })),
  });
  render(<App client={client} initialNamespace="shop" />);
  await user.type(screen.getByLabelText(/kubernetes token/i), 'alice');
  await user.click(screen.getByRole('button', { name: /sign in/i }));
  const policyForm = within(document.querySelector('.policy-form') as HTMLElement);
  await user.type(policyForm.getByLabelText(/^policy name$/i), 'stale-policy');
  await user.type(policyForm.getByLabelText(/^workload name$/i), 'web');
  await user.click(screen.getByRole('button', { name: /create policy/i }));
  await waitFor(() => expect(client.createPolicy).toHaveBeenCalledWith(expect.objectContaining({ metadata: expect.objectContaining({ namespace: 'shop' }) }), 'alice-csrf'));

  if (transition.startsWith('namespace')) {
    await user.clear(screen.getByLabelText(/^namespace$/i));
    await user.type(screen.getByLabelText(/^namespace$/i), 'other');
    await user.click(screen.getByRole('button', { name: /apply filters/i }));
    await waitFor(() => expect(client.listSessions).toHaveBeenCalledWith('other'));
    if (transition === 'namespace round trip') {
      await user.clear(screen.getByLabelText(/^namespace$/i));
      await user.type(screen.getByLabelText(/^namespace$/i), 'shop');
      await user.click(screen.getByRole('button', { name: /apply filters/i }));
      await waitFor(() => expect(client.listSessions).toHaveBeenCalledWith('shop'));
    }
  } else {
    await user.click(screen.getByRole('button', { name: /sign out/i }));
    await user.type(screen.getByLabelText(/kubernetes token/i), 'bob');
    await user.click(screen.getByRole('button', { name: /sign in/i }));
    expect(await screen.findByText(/signed in as bob/i)).toBeInTheDocument();
    await waitFor(() => expect(client.listSessions).toHaveBeenCalledWith('shop'));
  }
  if (transition !== 'namespace round trip') {
    expect(screen.queryByTestId('session-received')).not.toBeInTheDocument();
  }
  const sessionCallsBefore = vi.mocked(client.listSessions).mock.calls.length;
  const workloadCallsBefore = vi.mocked(client.listWorkloads).mock.calls.length;
  const policyCallsBefore = vi.mocked(client.listPolicies).mock.calls.length;

  await act(async () => {
    if (succeeds) resolveCreate(createdPolicy);
    else rejectCreate(new Error('stale policy creation failure'));
  });
  expect(vi.mocked(client.listSessions).mock.calls.length).toBe(sessionCallsBefore);
  expect(vi.mocked(client.listWorkloads).mock.calls.length).toBe(workloadCallsBefore);
  expect(vi.mocked(client.listPolicies).mock.calls.length).toBe(policyCallsBefore);
  expect(screen.queryByText(/stale-policy created/i)).not.toBeInTheDocument();
  expect(screen.queryByText(/stale policy creation failure/i)).not.toBeInTheDocument();
  if (transition !== 'namespace round trip') {
    expect(screen.queryByTestId('session-received')).not.toBeInTheDocument();
  }
  if (transition.startsWith('namespace')) {
    expect(screen.getByRole('button', { name: /create policy/i })).toBeEnabled();
  }
});

it('refreshes authorized Sessions when policy listing is view-only denied', async () => {
  const user = userEvent.setup();
  const client = makeClient({
    listPolicies: vi.fn().mockRejectedValue(new ApiError(403, 'namespace access denied')),
    listWorkloads: vi.fn().mockRejectedValue(new ApiError(403, 'apps workload access denied')),
    listSessions: vi.fn().mockResolvedValue([{ metadata: { name: 'web-pod', namespace: 'shop' }, status: { sessionID: 's', received: 7 } }]),
  });
  render(<App client={client} initialNamespace="shop" />);
  await user.type(screen.getByLabelText(/kubernetes token/i), 'viewer-token');
  await user.click(screen.getByRole('button', { name: /sign in/i }));
  expect(await screen.findByTestId('session-received')).toHaveTextContent('7');
});

it('authenticates a Token and loads the analyzer identity', async () => {
  const user = userEvent.setup();
  const client = makeClient();
  render(<App client={client} />);
  await user.type(screen.getByLabelText(/kubernetes token/i), 'valid-token');
  await user.click(screen.getByRole('button', { name: /sign in/i }));
  expect(client.login).toHaveBeenCalledWith('valid-token');
  expect(await screen.findByText(/signed in as alice/i)).toBeInTheDocument();
  await waitFor(() => expect(client.listPackets).toHaveBeenCalled());
});

it('requests raw bytes only after packet selection', async () => {
  const user = userEvent.setup();
  const client = makeClient();
  render(<App client={client} initialNamespace="shop" initialEvents={[{ type: 'packet', packet: { ...packet, rawBase64: undefined } }]} />);
  expect(client.getPacket).not.toHaveBeenCalled();
  await user.click(screen.getByRole('row', { name: /GET \/live/ }));
  await waitFor(() => expect(client.getPacket).toHaveBeenCalledWith('shop', packet.id));
  expect(screen.queryByText('R0VUIC8=', { exact: false })).not.toBeInTheDocument();
  expect(screen.getByText('GET /')).toBeInTheDocument();
});

it('explains when viewpayload permission is required for raw bytes', async () => {
  const user = userEvent.setup();
  const client = makeClient({ getPacket: vi.fn().mockRejectedValue(new ApiError(403, 'denied')) });
  render(<App client={client} initialNamespace="shop" initialEvents={[{ type: 'packet', packet }]} />);
  await user.click(screen.getByRole('row', { name: /GET \/live/ }));
  expect(await screen.findByText(/raw payload requires viewpayload permission/i)).toBeInTheDocument();
});

it('explains redacted metadata when the server omits rawBase64', async () => {
  const user = userEvent.setup();
  const client = makeClient({ getPacket: vi.fn().mockResolvedValue({ ...packet, rawBase64: undefined }) });
  render(<App client={client} initialNamespace="shop" initialEvents={[{ type: 'packet', packet }]} />);
  await user.click(screen.getByRole('row', { name: /GET \/live/ }));
  expect(await screen.findByText(/viewpayload permission/i)).toBeInTheDocument();
});

it('keeps the latest selection when detail responses arrive out of order', async () => {
  const user = userEvent.setup();
  const first = { ...packet, id: 'first', sequence: 8, summary: 'first summary', rawBase64: 'R0VUIC9maXJzdA==' };
  const second = { ...packet, id: 'second', sequence: 9, summary: 'second summary', rawBase64: 'R0VUIC9zZWNvbmQ=' };
  let resolveFirst!: (value: Packet) => void;
  let resolveSecond!: (value: Packet) => void;
  const client = makeClient({ getPacket: vi.fn((_namespace, id) => new Promise<Packet>((resolve) => {
    if (id === 'first') resolveFirst = resolve;
    else resolveSecond = resolve;
  })) });
  render(<App client={client} initialNamespace="shop" initialEvents={[{ type: 'packet', packet: first }, { type: 'packet', packet: second }]} />);
  await user.click(screen.getByRole('row', { name: /first summary/ }));
  await user.click(screen.getByRole('row', { name: /second summary/ }));
  await act(async () => { resolveSecond(second); });
  expect(await screen.findByText('GET /second')).toBeInTheDocument();
  await act(async () => { resolveFirst(first); });
  expect(screen.queryByText('GET /first')).not.toBeInTheDocument();
  expect(screen.getByText('GET /second')).toBeInTheDocument();
});

it('buffers packets while paused and displays them on resume', async () => {
  const user = userEvent.setup();
  let receive: ((event: LiveEvent) => void) | undefined;
  const client = makeClient({
    connectLive: vi.fn((_namespace, _session, onEvent, onStatus) => {
      receive = onEvent;
      onStatus('connected');
      return () => undefined;
    }),
  });
  render(<App client={client} initialNamespace="shop" initialSession="s" initialEvents={[]} />);
  await waitFor(() => expect(receive).toBeDefined());
  await user.click(screen.getByRole('button', { name: /pause live/i }));
  act(() => receive?.({ type: 'packet', packet }));
  expect(screen.queryByText('GET /live HTTP/1.1')).not.toBeInTheDocument();
  expect(screen.getByText(/1 buffered/i)).toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: /resume live/i }));
  expect(await screen.findByText('GET /live HTTP/1.1')).toBeInTheDocument();
});

it('applies IP, port and time filters to incoming live packets', async () => {
  const user = userEvent.setup();
  let receive: ((event: LiveEvent) => void) | undefined;
  const client = makeClient({ connectLive: vi.fn((_namespace, _session, onEvent) => { receive = onEvent; return () => undefined; }) });
  render(<App client={client} initialNamespace="shop" initialSession="s" initialEvents={[]} />);
  await waitFor(() => expect(receive).toBeDefined());
  await user.type(screen.getByLabelText(/^source ip$/i), '10.9.9.9');
  await user.type(screen.getByLabelText(/^destination port$/i), '443');
  await user.type(screen.getByLabelText(/^from$/i), '2027-01-01T00:00');
  await user.click(screen.getByRole('button', { name: /apply filters/i }));
  await waitFor(() => expect(client.listPackets).toHaveBeenCalled());
  act(() => receive?.({ type: 'packet', packet }));
  expect(screen.queryByRole('row', { name: /GET \/live/ })).not.toBeInTheDocument();
});

it('queues a newer gap that arrives during HTTP recovery', async () => {
  let receive: ((event: LiveEvent) => void) | undefined;
  let resolveFirst!: (value: { packets: Packet[] }) => void;
  const client = makeClient({
    listPackets: vi.fn()
      .mockImplementationOnce(() => new Promise<{ packets: Packet[] }>((resolve) => { resolveFirst = resolve; }))
      .mockResolvedValueOnce({ packets: [{ ...packet, sequence: 10, summary: 'recovered second gap' }] }),
    connectLive: vi.fn((_namespace, _session, onEvent) => { receive = onEvent; return () => undefined; }),
  });
  render(<App client={client} initialNamespace="shop" initialSession="s" initialEvents={[{ type: 'gap', sessionID: 's', lastSequence: 8 }]} />);
  await waitFor(() => expect(client.listPackets).toHaveBeenCalledTimes(1));
  act(() => receive?.({ type: 'gap', sessionID: 's', lastSequence: 9 }));
  await act(async () => { resolveFirst({ packets: [] }); });
  await waitFor(() => expect(client.listPackets).toHaveBeenCalledTimes(2));
  expect(await screen.findByText(/recovered live data gap after sequence 9/i)).toBeInTheDocument();
  expect(await screen.findByText('recovered second gap')).toBeInTheDocument();
});

type Page = { packets: Packet[]; nextCursor?: string };

it('exhausts recovery cursors with bounded pending packets and buffers live events until success', async () => {
  let receive: ((event: LiveEvent) => void) | undefined;
  let resolveSecond!: (page: Page) => void;
  const existing = Array.from({ length: 1001 }, (_, sequence) => ({
    ...packet, id: `existing-${sequence}`, sequence, summary: `existing ${sequence}`,
  }));
  const live = { ...packet, id: 'live-1001', sequence: 1001, summary: 'live during recovery' };
  const client = makeClient({
    listPackets: vi.fn()
      .mockResolvedValueOnce({ packets: existing.slice(0, 1000), nextCursor: 'page-two' })
      .mockImplementationOnce(() => new Promise<Page>((resolve) => { resolveSecond = resolve; }))
      .mockResolvedValueOnce({ packets: [] }),
    connectLive: vi.fn((_namespace, _session, onEvent) => { receive = onEvent; return () => undefined; }),
  });
  render(<App client={client} initialNamespace="shop" initialSession="s" initialEvents={[{ type: 'gap', sessionID: 's', generation: 7, fromSequence: 999, throughSequence: 1000, lastSequence: 1000 }]} />);
  await waitFor(() => expect(client.listPackets).toHaveBeenCalledTimes(2));
  act(() => receive?.({ type: 'packet', packet: live }));
  expect(screen.queryByRole('row', { name: /live during recovery/ })).not.toBeInTheDocument();
  await act(async () => { resolveSecond({ packets: [existing[1000]], nextCursor: 'page-three' }); });
  expect(await screen.findByRole('row', { name: /existing 1000/ })).toBeInTheDocument();
  expect(await screen.findByRole('row', { name: /live during recovery/ })).toBeInTheDocument();
  await waitFor(() => expect(client.listPackets).toHaveBeenCalledTimes(3));
  expect(screen.getAllByRole('row', { name: /existing 1000/ })).toHaveLength(1);
  const calls = vi.mocked(client.listPackets).mock.calls;
  expect(calls.map((call) => call[0].cursor)).toEqual([undefined, 'page-two', 'page-three']);
  expect(calls[1][0].from).toBe(calls[0][0].from);
  expect(calls[1][0].to).toBe(calls[0][0].to);
  expect(calls[2][0].from).toBe(calls[0][0].from);
  expect(calls[2][0].to).toBe(calls[0][0].to);
  expect(screen.getByRole('row', { name: /existing 999/ })).toBeInTheDocument();
});

it('bounds long recovery to the newest canonical packet window', async () => {
  const pages = Array.from({ length: 6 }, (_, page) => ({
    packets: Array.from({ length: 1000 }, (_, offset) => {
      const sequence = page * 1000 + offset;
      return { ...packet, id: `long-${sequence}`, sequence, summary: `long recovery ${sequence}` };
    }),
    nextCursor: page === 5 ? undefined : `page-${page + 1}`,
  }));
  const client = makeClient();
  // Use an explicit page queue so cursor completion, not mock call indexing, drives recovery.
  let page = 0;
  client.listPackets = vi.fn(() => Promise.resolve(pages[page++]));
  render(<App client={client} initialNamespace="shop" initialSession="s" initialEvents={[{ type: 'gap', sessionID: 's', generation: 7, fromSequence: 0, throughSequence: 5999, lastSequence: 5999 }]} />);
  expect(await screen.findByText(/recovered live data gap after sequence 5999: 5000 packets loaded/i)).toBeInTheDocument();
  await waitFor(() => expect(client.listPackets).toHaveBeenCalledTimes(6));
  expect(screen.getByRole('table', { name: /captured packets/i })).toHaveAttribute('aria-rowcount', '5001');
  expect(screen.getByText('long recovery 1000')).toBeInTheDocument();
  expect(screen.queryByText('long recovery 0')).not.toBeInTheDocument();
});

it('keeps retry state and partial rows private when a later recovery page fails', async () => {
  const boundary = { ...packet, id: 'boundary-8', sequence: 8, summary: 'partial boundary' };
  const client = makeClient({ listPackets: vi.fn()
    .mockResolvedValueOnce({ packets: [boundary], nextCursor: 'page-two' })
    .mockRejectedValueOnce(new Error('page unavailable')) });
  render(<App client={client} initialNamespace="shop" initialSession="s" initialEvents={[{ type: 'gap', sessionID: 's', lastSequence: 8 }]} />);
  expect(await screen.findByText(/HTTP recovery failed: page unavailable/i)).toBeInTheDocument();
  expect(screen.getByRole('button', { name: /retry recovery/i })).toBeInTheDocument();
  expect(screen.queryByRole('row', { name: /partial boundary/ })).not.toBeInTheDocument();
});

it('merges live packets that arrive while a snapshot query is pending', async () => {
  const user = userEvent.setup();
  let receive: ((event: LiveEvent) => void) | undefined;
  let resolveSnapshot!: (page: Page) => void;
  const client = makeClient({
    listPackets: vi.fn(() => new Promise<Page>((resolve) => { resolveSnapshot = resolve; })),
    connectLive: vi.fn((_namespace, _session, onEvent) => { receive = onEvent; return () => undefined; }),
  });
  render(<App client={client} initialNamespace="shop" initialSession="s" initialEvents={[]} />);
  await waitFor(() => expect(receive).toBeDefined());
  await user.click(screen.getByRole('button', { name: /apply filters/i }));
  await waitFor(() => expect(client.listPackets).toHaveBeenCalled());
  await user.click(screen.getByRole('button', { name: /pause live/i }));
  expect(receive).toBeDefined();
  act(() => receive?.({ type: 'packet', packet }));
  await user.click(screen.getByRole('button', { name: /resume live/i }));
  expect(screen.getByRole('row', { name: /GET \/live/ })).toBeInTheDocument();
  await act(async () => { resolveSnapshot({ packets: [] }); });
  expect(screen.getByRole('row', { name: /GET \/live/ })).toBeInTheDocument();
});

it('keeps snapshot-time live packets paused and updates their buffered count', async () => {
  const user = userEvent.setup();
  let receive: ((event: LiveEvent) => void) | undefined;
  let resolveSnapshot!: (page: Page) => void;
  const client = makeClient({
    listPackets: vi.fn(() => new Promise<Page>((resolve) => { resolveSnapshot = resolve; })),
    connectLive: vi.fn((_namespace, _session, onEvent) => { receive = onEvent; return () => undefined; }),
  });
  render(<App client={client} initialNamespace="shop" initialSession="s" initialEvents={[]} />);
  await waitFor(() => expect(receive).toBeDefined());
  await user.click(screen.getByRole('button', { name: /pause live/i }));
  await user.click(screen.getByRole('button', { name: /apply filters/i }));
  await waitFor(() => expect(client.listPackets).toHaveBeenCalled());
  act(() => receive?.({ type: 'packet', packet }));
  await act(async () => { resolveSnapshot({ packets: [] }); });
  expect(screen.queryByRole('row', { name: /GET \/live/ })).not.toBeInTheDocument();
  expect(screen.getByText(/1 buffered/i)).toBeInTheDocument();
});

it('invalidates pending detail on logout before a different identity logs in', async () => {
  const user = userEvent.setup();
  let resolveDetail!: (value: Packet) => void;
  const client = makeClient({
    login: vi.fn().mockResolvedValue({ identity: 'bob', groups: [], expires: '2027-01-01T00:00:00Z', csrfToken: 'new-csrf' }),
    getPacket: vi.fn(() => new Promise<Packet>((resolve) => { resolveDetail = resolve; })),
  });
  render(<App client={client} initialNamespace="shop" initialEvents={[{ type: 'packet', packet: { ...packet, rawBase64: undefined } }]} />);
  await user.click(screen.getByRole('row', { name: /GET \/live/ }));
  await user.click(screen.getByRole('button', { name: /sign out/i }));
  await user.type(screen.getByLabelText(/kubernetes token/i), 'bob-token');
  await user.click(screen.getByRole('button', { name: /sign in/i }));
  expect(await screen.findByText(/signed in as bob/i)).toBeInTheDocument();
  await act(async () => { resolveDetail(packet); });
  expect(screen.queryByRole('heading', { name: /packet 9/i })).not.toBeInTheDocument();
  expect(screen.queryByText('GET /')).not.toBeInTheDocument();
  expect(screen.getByText(/select a packet to recursively inspect/i)).toBeInTheDocument();
});

it('invalidates pending recovery on logout and identity change', async () => {
  const user = userEvent.setup();
  let resolveRecovery!: (page: Page) => void;
  const client = makeClient({
    login: vi.fn().mockResolvedValue({ identity: 'bob', groups: [], expires: '2027-01-01T00:00:00Z', csrfToken: 'new-csrf' }),
    listPackets: vi.fn(() => new Promise<Page>((resolve) => { resolveRecovery = resolve; })),
  });
  render(<App client={client} initialNamespace="shop" initialSession="s" initialEvents={[{ type: 'gap', sessionID: 's', lastSequence: 8 }]} />);
  await waitFor(() => expect(client.listPackets).toHaveBeenCalled());
  await user.click(screen.getByRole('button', { name: /sign out/i }));
  await user.type(screen.getByLabelText(/kubernetes token/i), 'bob-token');
  await user.click(screen.getByRole('button', { name: /sign in/i }));
  expect(await screen.findByText(/signed in as bob/i)).toBeInTheDocument();
  await act(async () => { resolveRecovery({ packets: [packet] }); });
  expect(screen.queryByRole('row', { name: /GET \/live/ })).not.toBeInTheDocument();
  expect(screen.queryByText(/live data gap/i)).not.toBeInTheDocument();
});

it('retries the earliest failed recovery before advancing to a queued newer gap', async () => {
  const user = userEvent.setup();
  let receive: ((event: LiveEvent) => void) | undefined;
  let rejectFirst!: (cause: Error) => void;
  const firstBoundary = { ...packet, id: 'boundary-8', sequence: 8, summary: 'first boundary' };
  const newerBoundary = { ...packet, id: 'boundary-9', sequence: 9, summary: 'newer boundary' };
  const newestBoundary = { ...packet, id: 'boundary-10', sequence: 10, summary: 'newest boundary' };
  const client = makeClient({
    listPackets: vi.fn()
      .mockImplementationOnce(() => new Promise<Page>((_resolve, reject) => { rejectFirst = reject; }))
      .mockResolvedValueOnce({ packets: [firstBoundary] })
      .mockResolvedValueOnce({ packets: [newerBoundary] })
      .mockResolvedValueOnce({ packets: [newestBoundary] }),
    connectLive: vi.fn((_namespace, _session, onEvent) => { receive = onEvent; return () => undefined; }),
  });
  render(<App client={client} initialNamespace="shop" initialSession="s" initialEvents={[{ type: 'gap', sessionID: 's', lastSequence: 8 }]} />);
  await waitFor(() => expect(client.listPackets).toHaveBeenCalledTimes(1));
  act(() => receive?.({ type: 'gap', sessionID: 's', lastSequence: 9 }));
  await act(async () => { rejectFirst(new Error('first recovery failed')); });
  expect(await screen.findByText(/HTTP recovery failed: first recovery failed/i)).toBeInTheDocument();
  expect(client.listPackets).toHaveBeenCalledTimes(1);
  expect(screen.getByRole('button', { name: /retry recovery/i })).toBeInTheDocument();
  act(() => receive?.({ type: 'gap', sessionID: 's', lastSequence: 10 }));
  expect(client.listPackets).toHaveBeenCalledTimes(1);
  await user.click(screen.getByRole('button', { name: /retry recovery/i }));
  expect(await screen.findByRole('row', { name: /first boundary/ })).toBeInTheDocument();
  expect(await screen.findByRole('row', { name: /newer boundary/ })).toBeInTheDocument();
  expect(await screen.findByRole('row', { name: /newest boundary/ })).toBeInTheDocument();
  await waitFor(() => expect(client.listPackets).toHaveBeenCalledTimes(4));
});

it('retains live-before-pause rows when an old snapshot resolves', async () => {
  const user = userEvent.setup();
  let receive: ((event: LiveEvent) => void) | undefined;
  let resolveSnapshot!: (page: Page) => void;
  const client = makeClient({
    listPackets: vi.fn(() => new Promise<Page>((resolve) => { resolveSnapshot = resolve; })),
    connectLive: vi.fn((_namespace, _session, onEvent) => { receive = onEvent; return () => undefined; }),
  });
  render(<App client={client} initialNamespace="shop" initialSession="s" initialEvents={[]} />);
  await waitFor(() => expect(receive).toBeDefined());
  await user.click(screen.getByRole('button', { name: /apply filters/i }));
  await waitFor(() => expect(client.listPackets).toHaveBeenCalled());
  act(() => receive?.({ type: 'packet', packet }));
  expect(screen.getByRole('row', { name: /GET \/live/ })).toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: /pause live/i }));
  await act(async () => { resolveSnapshot({ packets: [] }); });
  expect(screen.getByRole('row', { name: /GET \/live/ })).toBeInTheDocument();
});

it('retains recovered rows when an older empty snapshot resolves', async () => {
  const user = userEvent.setup();
  let receive: ((event: LiveEvent) => void) | undefined;
  let resolveSnapshot!: (page: Page) => void;
  const recovered = { ...packet, id: 'recovered-9', summary: 'recovered before old snapshot' };
  const client = makeClient({
    listPackets: vi.fn()
      .mockImplementationOnce(() => new Promise<Page>((resolve) => { resolveSnapshot = resolve; }))
      .mockResolvedValueOnce({ packets: [recovered] }),
    connectLive: vi.fn((_namespace, _session, onEvent) => { receive = onEvent; return () => undefined; }),
  });
  render(<App client={client} initialNamespace="shop" initialSession="s" initialEvents={[]} />);
  await waitFor(() => expect(receive).toBeDefined());
  await user.click(screen.getByRole('button', { name: /apply filters/i }));
  await waitFor(() => expect(client.listPackets).toHaveBeenCalledTimes(1));
  act(() => receive?.({ type: 'gap', sessionID: 's', lastSequence: 9 }));
  expect(await screen.findByRole('row', { name: /recovered before old snapshot/ })).toBeInTheDocument();
  await act(async () => { resolveSnapshot({ packets: [] }); });
  expect(screen.getByRole('row', { name: /recovered before old snapshot/ })).toBeInTheDocument();
});

it('renders protocol message associations, packet links and matched latency', async () => {
  const client = makeClient({
    listMessages: vi.fn().mockResolvedValue([
      {
        sessionID: 's', generation: 7, sequence: 10, flowID: 42, messageSequence: 1,
        timestamp: '2026-11-30T00:00:00Z', protocol: 'HTTP/1.1', direction: 'egress', method: 'GET', target: '/orders',
        details: { kind: 'request' }, packetSequences: [10],
      },
      {
        sessionID: 's', generation: 7, sequence: 11, flowID: 42, messageSequence: 2, requestMessageSequence: 1,
        timestamp: '2026-11-30T00:00:00.375Z', protocol: 'HTTP/1.1', direction: 'ingress', httpStatus: 204,
        latencyNanos: 375000000, details: { kind: 'response' }, packetSequences: [11, 12],
      },
    ]),
  });
  render(<App client={client} initialNamespace="shop" initialSession="s" initialEvents={[]} />);
  expect(await screen.findByText('GET /orders')).toBeInTheDocument();
  expect(screen.getByText(/request message #1/i)).toBeInTheDocument();
  expect(screen.getByText(/375 ms/i)).toBeInTheDocument();
  expect(screen.getByText(/packets 11, 12/i)).toBeInTheDocument();
  expect(screen.getAllByText(/flow 42/i)).toHaveLength(2);
});

it('keeps PCAP missing-packet and truncation warnings visible after download', async () => {
  const user = userEvent.setup();
  const client = makeClient({
    exportPCAP: vi.fn().mockResolvedValue({ blob: new Blob(['pcap']), missing: 2, truncated: true }),
  });
  const originalCreate = Object.getOwnPropertyDescriptor(URL, 'createObjectURL');
  const originalRevoke = Object.getOwnPropertyDescriptor(URL, 'revokeObjectURL');
  Object.defineProperty(URL, 'createObjectURL', { configurable: true, value: vi.fn(() => 'blob:pcap') });
  Object.defineProperty(URL, 'revokeObjectURL', { configurable: true, value: vi.fn() });
  vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined);
  try {
    render(<App client={client} initialNamespace="shop" initialSession="s" initialEvents={[]} />);
    await user.click(screen.getByRole('button', { name: /export pcap/i }));
    const status = await screen.findByRole('status');
    expect(status).toHaveTextContent(/2 raw packets are missing/i);
    expect(status).toHaveTextContent(/truncated by snapLen/i);
    expect(status).toHaveClass('warning');
  } finally {
    if (originalCreate) Object.defineProperty(URL, 'createObjectURL', originalCreate);
    if (originalRevoke) Object.defineProperty(URL, 'revokeObjectURL', originalRevoke);
  }
});

it.each([
  { transition: 'namespace switch', succeeds: true },
  { transition: 'namespace switch', succeeds: false },
  { transition: 'session switch', succeeds: true },
  { transition: 'session switch', succeeds: false },
  { transition: 'logout', succeeds: true },
  { transition: 'logout', succeeds: false },
])('invalidates a deferred export on $transition when success=$succeeds', async ({ transition, succeeds }) => {
  const user = userEvent.setup();
  let resolveExport!: (result: PCAPExport) => void;
  let rejectExport!: (cause: Error) => void;
  const client = makeClient({
    listSessions: vi.fn().mockResolvedValue([
      { metadata: { name: 'web-pod', namespace: 'shop' }, status: { sessionID: 's' } },
      { metadata: { name: 'other-pod', namespace: 'shop' }, status: { sessionID: 'other-session' } },
    ]),
    exportPCAP: vi.fn(() => new Promise<PCAPExport>((resolve, reject) => {
      resolveExport = resolve;
      rejectExport = reject;
    })),
  });
  const createObjectURL = vi.fn(() => 'blob:stale');
  const originalDescriptor = Object.getOwnPropertyDescriptor(URL, 'createObjectURL');
  Object.defineProperty(URL, 'createObjectURL', { configurable: true, value: createObjectURL });
  const anchorClick = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined);
  try {
    render(<App client={client} initialNamespace="shop" initialSession="s" initialEvents={[]} />);
    await user.click(screen.getByRole('button', { name: /export pcap/i }));
    await waitFor(() => expect(client.exportPCAP).toHaveBeenCalledWith(expect.objectContaining({ namespace: 'shop', session: 's' }), expect.anything()));

    if (transition === 'namespace switch') {
      await user.clear(screen.getByLabelText(/^namespace$/i));
      await user.type(screen.getByLabelText(/^namespace$/i), 'other');
      await user.click(screen.getByRole('button', { name: /apply filters/i }));
    } else if (transition === 'session switch') {
      await user.selectOptions(screen.getByTestId('capture-session'), 'other-session');
    } else {
      await user.click(screen.getByRole('button', { name: /sign out/i }));
    }
    expect(screen.queryByText(/PCAP export ready|PCAP export failed/i)).not.toBeInTheDocument();

    await act(async () => {
      if (succeeds) resolveExport({ blob: new Blob(['stale packet bytes']), missing: 0, truncated: false });
      else rejectExport(new Error('stale export failure'));
    });
    expect(createObjectURL).not.toHaveBeenCalled();
    expect(anchorClick).not.toHaveBeenCalled();
    expect(screen.queryByText(/PCAP export ready|PCAP export failed/i)).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /exporting/i })).not.toBeInTheDocument();
  } finally {
    anchorClick.mockRestore();
    if (originalDescriptor) Object.defineProperty(URL, 'createObjectURL', originalDescriptor);
    else Reflect.deleteProperty(URL, 'createObjectURL');
  }
});

it('invalidates a deferred old-identity export across logout and login', async () => {
  const user = userEvent.setup();
  let resolveExport!: (result: PCAPExport) => void;
  const client = makeClient({
    login: vi.fn().mockResolvedValue({ identity: 'bob', groups: [], expires: '2027-01-01T00:00:00Z', csrfToken: 'new-csrf' }),
    exportPCAP: vi.fn(() => new Promise<PCAPExport>((resolve) => { resolveExport = resolve; })),
  });
  const createObjectURL = vi.fn(() => 'blob:old-identity');
  const originalDescriptor = Object.getOwnPropertyDescriptor(URL, 'createObjectURL');
  Object.defineProperty(URL, 'createObjectURL', { configurable: true, value: createObjectURL });
  const anchorClick = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined);
  try {
    render(<App client={client} initialNamespace="shop" initialSession="s" initialEvents={[]} />);
    await user.click(screen.getByRole('button', { name: /export pcap/i }));
    await waitFor(() => expect(client.exportPCAP).toHaveBeenCalled());
    await user.click(screen.getByRole('button', { name: /sign out/i }));
    await user.type(screen.getByLabelText(/kubernetes token/i), 'bob-token');
    await user.click(screen.getByRole('button', { name: /sign in/i }));
    expect(await screen.findByText(/signed in as bob/i)).toBeInTheDocument();
    await act(async () => { resolveExport({ blob: new Blob(['old packet bytes']), missing: 0, truncated: false }); });
    expect(createObjectURL).not.toHaveBeenCalled();
    expect(anchorClick).not.toHaveBeenCalled();
    expect(screen.queryByText(/PCAP export ready|PCAP export failed/i)).not.toBeInTheDocument();
  } finally {
    if (originalDescriptor) Object.defineProperty(URL, 'createObjectURL', originalDescriptor);
    else Reflect.deleteProperty(URL, 'createObjectURL');
  }
});

it('submits structured packet filters instead of one opaque query', async () => {
  const user = userEvent.setup();
  const client = makeClient();
  render(<App client={client} initialNamespace="shop" initialEvents={[]} />);
  await user.type(screen.getByLabelText(/^protocol$/i), 'TCP');
  await user.type(screen.getByLabelText(/summary contains/i), 'health');
  await user.type(screen.getByLabelText(/^source port$/i), '4321');
  await user.click(screen.getByRole('button', { name: /apply filters/i }));
  await waitFor(() => expect(client.listPackets).toHaveBeenCalledWith(expect.objectContaining({ namespace: 'shop', protocol: 'TCP', q: 'health', srcPort: 4321 })));
});
