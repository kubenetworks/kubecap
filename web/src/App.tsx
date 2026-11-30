import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import { ApiError, defaultClient, type AnalyzerClient } from './api';
import { HexView } from './components/HexView';
import { LoginForm } from './components/LoginForm';
import { PacketTable } from './components/PacketTable';
import { PolicyForm } from './components/PolicyForm';
import { ProtocolTree } from './components/ProtocolTree';
import type {
  AuthSession,
  ByteRange,
  CaptureSession,
  LiveEvent,
  LiveStatus,
  Packet,
  PacketFilter,
  PolicyInput,
  PolicyResource,
  Workload,
} from './types';

interface AppProps {
  initialEvents?: LiveEvent[];
  initialNamespace?: string;
  initialSession?: string;
  client?: AnalyzerClient;
}

interface FilterDraft {
  generation: string;
  workloadKind: string;
  workloadName: string;
  pod: string;
  protocol: string;
  q: string;
  ip: string;
  srcIP: string;
  dstIP: string;
  port: string;
  srcPort: string;
  dstPort: string;
  from: string;
  to: string;
}

const emptyDraft: FilterDraft = {
  generation: '', workloadKind: '', workloadName: '', pod: '', protocol: '', q: '',
  ip: '', srcIP: '', dstIP: '', port: '', srcPort: '', dstPort: '', from: '', to: '',
};

const previewSession: AuthSession = { identity: 'Preview', groups: [], expires: '', csrfToken: '' };
const maxPackets = 5000;

function mergePackets(current: Packet[], incoming: Packet[]): Packet[] {
  const unique = new Map<string, Packet>();
  for (const packet of [...current, ...incoming]) {
    unique.set(packet.id || `${packet.sessionID}:${packet.generation}:${packet.sequence}`, packet);
  }
  return [...unique.values()].sort((left, right) =>
    left.timestamp.localeCompare(right.timestamp) || left.generation - right.generation || left.sequence - right.sequence,
  ).slice(-maxPackets);
}

function inputTime(date: Date): string {
  const local = new Date(date.getTime() - date.getTimezoneOffset() * 60_000);
  return local.toISOString().slice(0, 16);
}

function isoTime(value: string): string | undefined {
  return value ? new Date(value).toISOString() : undefined;
}

function draftFilter(draft: FilterDraft): Omit<PacketFilter, 'namespace'> {
  return {
    generation: draft.generation ? Number(draft.generation) : undefined,
    workloadKind: draft.workloadKind || undefined,
    workloadName: draft.workloadName || undefined,
    pod: draft.pod || undefined,
    protocol: draft.protocol || undefined,
    q: draft.q || undefined,
    ip: draft.ip || undefined,
    srcIP: draft.srcIP || undefined,
    dstIP: draft.dstIP || undefined,
    port: draft.port ? Number(draft.port) : undefined,
    srcPort: draft.srcPort ? Number(draft.srcPort) : undefined,
    dstPort: draft.dstPort ? Number(draft.dstPort) : undefined,
    from: isoTime(draft.from),
    to: isoTime(draft.to),
  };
}

function endpointParts(endpoint: string): { ip: string; port?: number } {
  if (endpoint.startsWith('[')) {
    const closing = endpoint.indexOf(']');
    if (closing > 0) {
      const suffix = endpoint.slice(closing + 1);
      return { ip: endpoint.slice(1, closing), port: suffix.startsWith(':') ? Number(suffix.slice(1)) : undefined };
    }
  }
  const firstColon = endpoint.indexOf(':');
  if (firstColon >= 0 && firstColon === endpoint.lastIndexOf(':')) {
    return { ip: endpoint.slice(0, firstColon), port: Number(endpoint.slice(firstColon + 1)) };
  }
  return { ip: endpoint };
}

function liveMatches(packet: Packet, filter: Omit<PacketFilter, 'namespace'>): boolean {
  if (filter.generation !== undefined && packet.generation !== filter.generation) return false;
  if (filter.protocol && packet.protocol.toLowerCase() !== filter.protocol.toLowerCase()) return false;
  if (filter.q && !packet.summary.toLowerCase().includes(filter.q.toLowerCase())) return false;
  if (filter.workloadKind && packet.workloadKind !== filter.workloadKind) return false;
  if (filter.workloadName && packet.workloadName !== filter.workloadName) return false;
  if (filter.pod && packet.podName !== filter.pod) return false;
  const source = endpointParts(packet.source);
  const destination = endpointParts(packet.destination);
  if (filter.ip && source.ip !== filter.ip && destination.ip !== filter.ip) return false;
  if (filter.srcIP && source.ip !== filter.srcIP) return false;
  if (filter.dstIP && destination.ip !== filter.dstIP) return false;
  if (filter.port !== undefined && source.port !== filter.port && destination.port !== filter.port) return false;
  if (filter.srcPort !== undefined && source.port !== filter.srcPort) return false;
  if (filter.dstPort !== undefined && destination.port !== filter.dstPort) return false;
  const timestamp = Date.parse(packet.timestamp);
  if (filter.from && timestamp < Date.parse(filter.from)) return false;
  if (filter.to && timestamp >= Date.parse(filter.to)) return false;
  return true;
}

function errorText(cause: unknown): string {
  return cause instanceof Error ? cause.message : 'Request failed';
}

export default function App({ initialEvents, initialNamespace = 'default', initialSession = '', client: injectedClient }: AppProps) {
  const client = injectedClient ?? defaultClient;
  const preview = initialEvents !== undefined;
  const firstEventSession = initialEvents?.find((event) => event.type === 'packet' ? Boolean(event.packet.sessionID) : Boolean(event.sessionID));
  const eventSession = firstEventSession?.type === 'packet' ? firstEventSession.packet.sessionID : firstEventSession?.sessionID;
  const initialPackets = initialEvents?.flatMap((event) => event.type === 'packet' ? [event.packet] : []) ?? [];
  const initialGap = initialEvents?.find((event) => event.type === 'gap');

  const [auth, setAuth] = useState<AuthSession | null>(preview ? previewSession : null);
  const [loginPending, setLoginPending] = useState(false);
  const [loginError, setLoginError] = useState('');
  const [namespace, setNamespace] = useState(initialNamespace);
  const [activeNamespace, setActiveNamespace] = useState(initialNamespace);
  const [session, setSession] = useState(initialSession || eventSession || '');
  const [sessions, setSessions] = useState<CaptureSession[]>([]);
  const [workloads, setWorkloads] = useState<Workload[]>([]);
  const [policies, setPolicies] = useState<PolicyResource[]>([]);
  const [packets, setPackets] = useState<Packet[]>(() => mergePackets([], initialPackets));
  const packetsRef = useRef(packets);
  const [draft, setDraft] = useState<FilterDraft>(emptyDraft);
  const [appliedFilters, setAppliedFilters] = useState<Omit<PacketFilter, 'namespace'>>({});
  const filtersRef = useRef(appliedFilters);
  filtersRef.current = appliedFilters;
  const [queryPending, setQueryPending] = useState(false);
  const [queryError, setQueryError] = useState('');
  const [selected, setSelected] = useState<Packet | null>(null);
  const detailRequest = useRef(0);
  const [detailPending, setDetailPending] = useState(false);
  const [detailError, setDetailError] = useState('');
  const [selectedField, setSelectedField] = useState<{ path: string; range: ByteRange }>();
  const [paused, setPaused] = useState(false);
  const pausedRef = useRef(false);
  const pausedPackets = useRef<Packet[]>([]);
  const recovering = useRef(false);
  const queuedGap = useRef<Extract<LiveEvent, { type: 'gap' }> | null>(null);
  const recoveryPackets = useRef<Packet[]>([]);
  const initialRecoveryStarted = useRef(false);
  const [liveStatus, setLiveStatus] = useState<LiveStatus>('idle');
  const [gapMessage, setGapMessage] = useState(initialGap?.type === 'gap' ? `Live data gap after sequence ${initialGap.lastSequence}; recovering over HTTP…` : '');
  const [lastGap, setLastGap] = useState<Extract<LiveEvent, { type: 'gap' }> | null>(initialGap?.type === 'gap' ? initialGap : null);
  const [exportPending, setExportPending] = useState(false);
  const [exportMessage, setExportMessage] = useState('');
  const [exportFrom, setExportFrom] = useState(() => inputTime(new Date(Date.now() - 15 * 60_000)));
  const [exportTo, setExportTo] = useState(() => inputTime(new Date()));
  const [exportCustomRange, setExportCustomRange] = useState(false);

  const replacePackets = useCallback((next: Packet[]) => {
    const merged = mergePackets([], next);
    packetsRef.current = merged;
    setPackets(merged);
  }, []);

  const addPackets = useCallback((incoming: Packet[]) => {
    if (pausedRef.current) {
      pausedPackets.current = mergePackets(pausedPackets.current, incoming);
      return;
    }
    const merged = mergePackets(packetsRef.current, incoming);
    packetsRef.current = merged;
    setPackets(merged);
  }, []);

  const recoverGap = useCallback(async (gap: Extract<LiveEvent, { type: 'gap' }>) => {
    if (recovering.current) {
      queuedGap.current = gap;
      return;
    }
    recovering.current = true;
    setLastGap(gap);
    setGapMessage(`Live data gap after sequence ${gap.lastSequence}; recovering over HTTP…`);
    try {
      const page = await client.listPackets({
        ...filtersRef.current,
        namespace: activeNamespace,
        session: gap.sessionID,
        from: '1970-01-01T00:00:00.000Z',
        to: new Date().toISOString(),
        cursor: undefined,
        limit: 1000,
      });
      const recovered = page.packets.filter((packet) => packet.sessionID === gap.sessionID && packet.sequence > gap.lastSequence && liveMatches(packet, filtersRef.current));
      const known = new Set([...packetsRef.current, ...pausedPackets.current].map((packet) => packet.id));
      const added = recovered.filter((packet) => !known.has(packet.id));
      addPackets(recovered);
      setGapMessage(`Recovered live data gap after sequence ${gap.lastSequence}: ${added.length} packet${added.length === 1 ? '' : 's'} loaded over HTTP.`);
      setLastGap(null);
    } catch (cause) {
      setGapMessage(`Live data gap after sequence ${gap.lastSequence}; HTTP recovery failed: ${errorText(cause)}`);
    } finally {
      recovering.current = false;
      const buffered = recoveryPackets.current;
      recoveryPackets.current = [];
      addPackets(buffered);
      const nextGap = queuedGap.current;
      queuedGap.current = null;
      if (nextGap) queueMicrotask(() => { void recoverGap(nextGap); });
    }
  }, [activeNamespace, addPackets, client]);

  useEffect(() => {
    if (!initialRecoveryStarted.current && initialGap?.type === 'gap') {
      initialRecoveryStarted.current = true;
      void recoverGap(initialGap);
    }
  }, [initialGap, recoverGap]);

  useEffect(() => {
    if (!auth || !session || (preview && !injectedClient)) {
      setLiveStatus('idle');
      return;
    }
    return client.connectLive(activeNamespace, session, (event) => {
      if (event.type === 'gap') {
        void recoverGap(event);
        return;
      }
      if (event.packet.sessionID !== session || !liveMatches(event.packet, filtersRef.current)) return;
      if (recovering.current) recoveryPackets.current.push(event.packet);
      else addPackets([event.packet]);
    }, setLiveStatus);
  }, [activeNamespace, addPackets, auth, client, injectedClient, preview, recoverGap, session]);

  useEffect(() => {
    if (!auth || preview) return;
    let current = true;
    Promise.all([client.listSessions(activeNamespace), client.listWorkloads(activeNamespace), client.listPolicies(activeNamespace)])
      .then(([nextSessions, nextWorkloads, nextPolicies]) => {
        if (!current) return;
        setSessions(nextSessions);
        setWorkloads(nextWorkloads);
        setPolicies(nextPolicies);
        setSession((existing) => existing || nextSessions.find((item) => item.status.sessionID)?.status.sessionID || '');
      })
      .catch((cause) => { if (current) setQueryError(errorText(cause)); });
    return () => { current = false; };
  }, [activeNamespace, auth, client]);

  useEffect(() => {
    if (!auth || preview) return;
    let current = true;
    setQueryPending(true);
    client.listPackets({ ...appliedFilters, namespace: activeNamespace, session: session || undefined, limit: 200 })
      .then((page) => { if (current) { replacePackets(page.packets); setQueryError(''); } })
      .catch((cause) => { if (current) setQueryError(errorText(cause)); })
      .finally(() => { if (current) setQueryPending(false); });
    return () => { current = false; };
  }, [activeNamespace, appliedFilters, auth, client, replacePackets, session]);

  async function handleLogin(token: string) {
    setLoginPending(true);
    setLoginError('');
    try {
      setAuth(await client.login(token));
    } catch (cause) {
      setLoginError(errorText(cause));
    } finally {
      setLoginPending(false);
    }
  }

  async function handleLogout() {
    if (!auth) return;
    try {
      await client.logout(auth.csrfToken);
      setAuth(null);
      setPackets([]);
      packetsRef.current = [];
      setSelected(null);
      setSession('');
    } catch (cause) {
      setQueryError(errorText(cause));
    }
  }

  function applyFilters(event: FormEvent) {
    event.preventDefault();
    const nextNamespace = namespace.trim();
    if (nextNamespace !== activeNamespace) setSession('');
    setActiveNamespace(nextNamespace);
    setAppliedFilters(draftFilter(draft));
    setSelected(null);
    setSelectedField(undefined);
    if (preview) {
      const nextFilters = draftFilter(draft);
      setQueryPending(true);
      void client.listPackets({ ...nextFilters, namespace: nextNamespace, session: session || undefined, limit: 200 })
        .then((page) => { replacePackets(page.packets); setQueryError(''); })
        .catch((cause) => setQueryError(errorText(cause)))
        .finally(() => setQueryPending(false));
    }
  }

  async function selectPacket(packet: Packet) {
    const request = ++detailRequest.current;
    setSelected(packet);
    setDetailPending(true);
    setDetailError('');
    setSelectedField(undefined);
    try {
      const detail = await client.getPacket(packet.namespace || activeNamespace, packet.id);
      if (request === detailRequest.current) setSelected(detail);
    } catch (cause) {
      if (request === detailRequest.current) {
        setDetailError(cause instanceof ApiError && cause.status === 403
          ? 'Raw payload requires viewpayload permission.'
          : `Packet detail unavailable: ${errorText(cause)}`);
      }
    } finally {
      if (request === detailRequest.current) setDetailPending(false);
    }
  }

  async function submitPolicy(policy: PolicyInput) {
    if (!auth) return;
    await client.createPolicy(policy, auth.csrfToken);
    setPolicies(await client.listPolicies(activeNamespace));
  }

  function togglePause() {
    if (pausedRef.current) {
      pausedRef.current = false;
      setPaused(false);
      const buffered = pausedPackets.current;
      pausedPackets.current = [];
      addPackets(buffered);
    } else {
      pausedRef.current = true;
      setPaused(true);
    }
  }

  async function downloadPCAP(event: FormEvent) {
    event.preventDefault();
    if (!auth || !session) return;
    setExportPending(true);
    setExportMessage('');
    try {
      const now = Date.now();
      const from = exportCustomRange ? new Date(exportFrom) : new Date(now - 15 * 60_000);
      const to = exportCustomRange ? new Date(exportTo) : new Date(now);
      const blob = await client.exportPCAP({
        namespace: activeNamespace, session, generation: appliedFilters.generation,
        from: from.toISOString(), to: to.toISOString(),
      }, auth.csrfToken);
      const href = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = href;
      anchor.download = `kubecap-${session}.pcap`;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      window.setTimeout(() => URL.revokeObjectURL(href), 0);
      setExportMessage('PCAP export ready. The download includes only authorized raw packets.');
    } catch (cause) {
      setExportMessage(cause instanceof ApiError && cause.status === 403
        ? 'PCAP export requires viewpayload permission.'
        : `PCAP export failed: ${errorText(cause)}`);
    } finally {
      setExportPending(false);
    }
  }

  const raw = useMemo(() => {
    if (!selected?.rawBase64) return { bytes: undefined, error: '' };
    try {
      const decoded = atob(selected.rawBase64);
      return { bytes: Uint8Array.from(decoded, (character) => character.charCodeAt(0)), error: '' };
    } catch {
      return { bytes: undefined, error: 'The server returned invalid raw packet encoding.' };
    }
  }, [selected?.rawBase64]);

  if (!auth) {
    return <main className="login-page"><section className="login-card"><div className="brand-mark">K</div><h1>KubeCap Packet Analyzer</h1><p>Inspect authorized Kubernetes workload traffic in real time.</p><LoginForm onLogin={handleLogin} pending={loginPending} error={loginError} /></section></main>;
  }

  return (
    <div className="app-shell">
      <header className="app-header">
        <div><span className="eyebrow">NATIVE TRAFFIC ANALYSIS</span><h1>KubeCap Packet Analyzer</h1></div>
        <div className="identity"><span>Signed in as {auth.identity}</span><button type="button" className="secondary" onClick={handleLogout}>Sign out</button></div>
      </header>

      <aside className="sidebar">
        <section><h2>Capture policy</h2><p className="section-copy">Start authorized capture for a Deployment or StatefulSet.</p><PolicyForm namespace={activeNamespace} workloads={workloads} onSubmit={submitPolicy} />
          {policies.length > 0 && <p className="hint">{policies.length} polic{policies.length === 1 ? 'y' : 'ies'} in {activeNamespace}</p>}
        </section>
        <section><h2>PCAP export</h2><form onSubmit={downloadPCAP} className="stack-form">
          <label>Export from<input type="datetime-local" value={exportFrom} onChange={(event) => { setExportFrom(event.target.value); setExportCustomRange(true); }} required /></label>
          <label>Export to<input type="datetime-local" value={exportTo} onChange={(event) => { setExportTo(event.target.value); setExportCustomRange(true); }} required /></label>
          <button type="submit" disabled={exportPending || !session}>{exportPending ? 'Exporting…' : 'Export PCAP'}</button>
          {!session && <p className="hint">Select a capture session to export.</p>}
          {exportMessage && <p className={exportMessage.startsWith('PCAP export ready') ? 'success' : 'error'} role="status">{exportMessage}</p>}
        </form></section>
      </aside>

      <main className="analyzer-main">
        <form className="filter-panel" onSubmit={applyFilters}>
          <div className="filter-primary">
            <label>Namespace<input value={namespace} onChange={(event) => setNamespace(event.target.value)} required /></label>
            <label>Capture session<select value={session} onChange={(event) => { setSession(event.target.value); setSelected(null); }}>
              <option value="">All sessions (live off)</option>
              {session && !sessions.some((item) => item.status.sessionID === session) && <option value={session}>{session}</option>}
              {sessions.filter((item) => item.status.sessionID).map((item) => <option key={item.metadata.name} value={item.status.sessionID}>{item.metadata.name} · {item.status.sessionID}</option>)}
            </select></label>
            <button type="submit">Apply filters</button>
          </div>
          <div className="live-controls"><span className={`live-indicator ${liveStatus}`}>{paused ? 'Live paused' : `Live ${liveStatus}`}</span><button type="button" className="secondary" disabled={!session} onClick={togglePause}>{paused ? 'Resume live' : 'Pause live'}</button></div>
          <div className="filter-grid">
            <label>Protocol<input value={draft.protocol} onChange={(event) => setDraft({ ...draft, protocol: event.target.value })} placeholder="TCP" /></label>
            <label>Summary contains<input value={draft.q} onChange={(event) => setDraft({ ...draft, q: event.target.value })} placeholder="GET /health" /></label>
            <label>Generation<input type="number" min="0" value={draft.generation} onChange={(event) => setDraft({ ...draft, generation: event.target.value })} /></label>
            <label>Workload kind<select value={draft.workloadKind} onChange={(event) => setDraft({ ...draft, workloadKind: event.target.value })}><option value="">Any</option><option>Deployment</option><option>StatefulSet</option></select></label>
            <label>Workload name<input value={draft.workloadName} onChange={(event) => setDraft({ ...draft, workloadName: event.target.value })} /></label>
            <label>Pod<input value={draft.pod} onChange={(event) => setDraft({ ...draft, pod: event.target.value })} /></label>
            <label>Either IP<input value={draft.ip} onChange={(event) => setDraft({ ...draft, ip: event.target.value })} /></label>
            <label>Source IP<input value={draft.srcIP} onChange={(event) => setDraft({ ...draft, srcIP: event.target.value })} /></label>
            <label>Destination IP<input value={draft.dstIP} onChange={(event) => setDraft({ ...draft, dstIP: event.target.value })} /></label>
            <label>Either port<input type="number" min="0" max="65535" value={draft.port} onChange={(event) => setDraft({ ...draft, port: event.target.value })} /></label>
            <label>Source port<input type="number" min="0" max="65535" value={draft.srcPort} onChange={(event) => setDraft({ ...draft, srcPort: event.target.value })} /></label>
            <label>Destination port<input type="number" min="0" max="65535" value={draft.dstPort} onChange={(event) => setDraft({ ...draft, dstPort: event.target.value })} /></label>
            <label>From<input type="datetime-local" value={draft.from} onChange={(event) => setDraft({ ...draft, from: event.target.value })} /></label>
            <label>To<input type="datetime-local" value={draft.to} onChange={(event) => setDraft({ ...draft, to: event.target.value })} /></label>
          </div>
        </form>

        {gapMessage && <div className="gap-banner" role="alert"><span>{gapMessage}</span>{lastGap && <button type="button" className="secondary" onClick={() => void recoverGap(lastGap)}>Retry recovery</button>}</div>}
        {queryError && <p className="error" role="alert">{queryError}</p>}
        <div className="packet-heading"><h2>Packets</h2><span>{queryPending ? 'Loading…' : `${packets.length} shown${pausedPackets.current.length ? ` · ${pausedPackets.current.length} buffered` : ''}`}</span></div>
        <PacketTable packets={packets} selectedID={selected?.id ?? ''} onSelect={(packet) => void selectPacket(packet)} follow={!paused} />

        <section className="detail-panel">
          {selected ? <>
            <div className="detail-heading"><div><span className="eyebrow">SELECTED PACKET</span><h2>Packet {selected.sequence} · {selected.protocol}</h2></div><span>{selected.source} → {selected.destination}</span></div>
            <p className="packet-summary">{selected.summary}</p>
            {detailPending && <p>Loading authorized packet detail…</p>}
            {detailError && <p className="error" role="alert">{detailError}</p>}
            <div className="detail-grid">
              <div><h3>Protocol fields</h3><ProtocolTree value={selected.details} selectedPath={selectedField?.path} onSelect={(path, range) => setSelectedField({ path, range })} /></div>
              <div><h3>Hex + ASCII</h3>{selectedField && <p className="hint">Highlighting {selectedField.path}: offset {selectedField.range.offset}, length {selectedField.range.length}</p>}
                {!detailPending && raw.bytes ? <HexView bytes={raw.bytes} highlight={selectedField?.range} /> : !detailPending && <p className="permission-message" role="note">{raw.error || detailError || 'Raw payload unavailable: viewpayload permission is required or raw bytes were not retained.'}</p>}
              </div>
            </div>
          </> : <div className="empty-state"><h2>Packet details</h2><p>Select a packet to recursively inspect decoded fields and authorized raw bytes.</p></div>}
        </section>
      </main>
    </div>
  );
}
