import { act, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { vi } from 'vitest';
import App from './App';
import { ApiError, type AnalyzerClient } from './api';
import type { LiveEvent, Packet } from './types';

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
    getPacket: vi.fn().mockResolvedValue(packet),
    listSessions: vi.fn().mockResolvedValue([]),
    listWorkloads: vi.fn().mockResolvedValue([]),
    listPolicies: vi.fn().mockResolvedValue([]),
    createPolicy: vi.fn().mockResolvedValue({}),
    exportPCAP: vi.fn().mockResolvedValue(new Blob(['pcap'])),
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
