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
  GapRange,
  LiveEvent,
  LiveStatus,
  Packet,
  PacketFilter,
  PolicyInput,
  PolicyResource,
  ProtocolMessage,
  Workload,
} from './types';

interface AppProps {
  initialEvents?: LiveEvent[];
  initialNamespace?: string;
  initialSession?: string;
  client?: AnalyzerClient;
}

interface ResourceEpoch {
  generation: number;
  namespace: string;
  namespaceGeneration: number;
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
const maxQueuedGaps = 16;
type GapEvent = Extract<LiveEvent, { type: 'gap' }>;

function gapRanges(gap: GapEvent): GapRange[] {
  if (gap.ranges?.length) return gap.ranges;
  const legacyZeroRange = (gap.generation ?? 0) === 0 && gap.lastSequence > 0 &&
    (gap.throughSequence === undefined || gap.throughSequence === 0) &&
    (gap.fromSequence === undefined || gap.fromSequence === 0);
  const through = legacyZeroRange ? Number.MAX_SAFE_INTEGER : gap.throughSequence ?? Number.MAX_SAFE_INTEGER;
  return [{ generation: gap.generation ?? 0, fromSequence: legacyZeroRange ? gap.lastSequence : gap.fromSequence ?? gap.lastSequence, throughSequence: through }];
}

function packetInGap(packet: Packet, gap: GapEvent): boolean {
  if (packet.sessionID !== gap.sessionID) return false;
  return gapRanges(gap).some((range) =>
    (range.generation === 0 || packet.generation === range.generation) &&
    packet.sequence >= range.fromSequence && packet.sequence <= range.throughSequence,
  );
}

function gapIdentity(gap: GapEvent): string {
  return `${gap.sessionID}:${JSON.stringify(gapRanges(gap))}`;
}

function fullSessionGap(gap: GapEvent): GapEvent {
  return {
    type: 'gap', sessionID: gap.sessionID, generation: 0, fromSequence: 0,
    throughSequence: Number.MAX_SAFE_INTEGER, lastSequence: Number.MAX_SAFE_INTEGER,
  };
}

function packetKey(packet: Packet): string {
  return `${packet.sessionID}:${packet.generation}:${packet.sequence}`;
}

function orderedPackets(packets: Iterable<Packet>): Packet[] {
  return [...packets].sort((left, right) =>
    left.timestamp.localeCompare(right.timestamp) || left.generation - right.generation || left.sequence - right.sequence,
  ).slice(-maxPackets);
}

function mergePackets(current: Packet[], incoming: Packet[]): Packet[] {
  const unique = new Map<string, Packet>();
  for (const packet of [...current, ...incoming]) unique.set(packetKey(packet), packet);
  return orderedPackets(unique.values());
}

function queryIdentity(filter: PacketFilter): string {
  return JSON.stringify(Object.entries(filter)
    .filter(([key, value]) => key !== 'cursor' && key !== 'limit' && value !== undefined && value !== '')
    .sort(([left], [right]) => left.localeCompare(right)));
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

function messageTitle(message: ProtocolMessage): string {
  if (message.method) return `${message.method} ${message.target || ''}`.trim();
  if (message.dnsQuery) return `DNS ${message.dnsQuery} ${message.dnsType || ''} ${message.dnsResponseCode || ''}`.trim();
  if (message.httpStatus !== undefined) return `HTTP ${message.httpStatus}`;
  return message.protocol;
}

function messageLatency(nanoseconds = 0): string {
  if (nanoseconds <= 0) return '';
  const milliseconds = nanoseconds / 1_000_000;
  return `${Number.isInteger(milliseconds) ? milliseconds : milliseconds.toFixed(3)} ms`;
}

export default function App({ initialEvents, initialNamespace = 'default', initialSession = '', client: injectedClient }: AppProps) {
  const client = injectedClient ?? defaultClient;
  const preview = initialEvents !== undefined;
  const firstEventSession = initialEvents?.find((event) => event.type === 'packet' ? Boolean(event.packet.sessionID) : Boolean(event.sessionID));
  const eventSession = firstEventSession?.type === 'packet' ? firstEventSession.packet.sessionID : firstEventSession?.sessionID;
  const initialPackets = initialEvents?.flatMap((event) => event.type === 'packet' ? [event.packet] : []) ?? [];
  const initialGap = initialEvents?.find((event) => event.type === 'gap');

  const [auth, setAuth] = useState<AuthSession | null>(preview ? previewSession : null);
  const authGeneration = useRef(0);
  const [loginPending, setLoginPending] = useState(false);
  const [loginError, setLoginError] = useState('');
  const [namespace, setNamespace] = useState(initialNamespace);
  const [activeNamespace, setActiveNamespace] = useState(initialNamespace);
  const namespaceGeneration = useRef(0);
  const [session, setSession] = useState(initialSession || eventSession || '');
  const [sessions, setSessions] = useState<CaptureSession[]>([]);
  const [workloads, setWorkloads] = useState<Workload[]>([]);
  const [policies, setPolicies] = useState<PolicyResource[]>([]);
  const [messages, setMessages] = useState<ProtocolMessage[]>([]);
  const [messageError, setMessageError] = useState('');
  const resourceRequest = useRef(0);
  const [packets, setPackets] = useState<Packet[]>(() => mergePackets([], initialPackets));
  const packetsRef = useRef(new Map<string, Packet>(packets.map((packet) => [packetKey(packet), packet])));
  const [draft, setDraft] = useState<FilterDraft>(emptyDraft);
  const [appliedFilters, setAppliedFilters] = useState<Omit<PacketFilter, 'namespace'>>({});
  const filtersRef = useRef(appliedFilters);
  filtersRef.current = appliedFilters;
  const [queryPending, setQueryPending] = useState(false);
  const [queryError, setQueryError] = useState('');
  const queryGeneration = useRef(0);
  const activeQuery = useRef(queryIdentity({ namespace: initialNamespace, session: initialSession || eventSession || undefined }));
  const snapshotPending = useRef(0);
  const [selected, setSelected] = useState<Packet | null>(null);
  const detailRequest = useRef(0);
  const [detailPending, setDetailPending] = useState(false);
  const [detailError, setDetailError] = useState('');
  const [selectedField, setSelectedField] = useState<{ path: string; range: ByteRange }>();
  const [paused, setPaused] = useState(false);
  const [pausedView, setPausedView] = useState<Packet[]>([]);
  const recovering = useRef(false);
  const outstandingGap = useRef<GapEvent | null>(null);
  const queuedGaps = useRef<GapEvent[]>([]);
  const recoveryPackets = useRef<Packet[]>([]);
  const initialRecoveryStarted = useRef(false);
  const [liveStatus, setLiveStatus] = useState<LiveStatus>('idle');
  const [gapMessage, setGapMessage] = useState(initialGap?.type === 'gap' ? `Live data gap after sequence ${initialGap.lastSequence}; recovering over HTTP…` : '');
  const [lastGap, setLastGap] = useState<Extract<LiveEvent, { type: 'gap' }> | null>(initialGap?.type === 'gap' ? initialGap : null);
  const [exportPending, setExportPending] = useState(false);
  const exportRequest = useRef(0);
  const [exportMessage, setExportMessage] = useState('');
  const [exportFrom, setExportFrom] = useState(() => inputTime(new Date(Date.now() - 15 * 60_000)));
  const [exportTo, setExportTo] = useState(() => inputTime(new Date()));
  const [exportCustomRange, setExportCustomRange] = useState(false);

  const upsertPackets = useCallback((incoming: Packet[]) => {
    if (incoming.length === 0) return;
    const next = new Map(packetsRef.current);
    for (const packet of incoming) next.set(packetKey(packet), packet);
    const ordered = orderedPackets(next.values());
    packetsRef.current = new Map(ordered.map((packet) => [packetKey(packet), packet]));
    setPackets(ordered);
  }, []);

  const clearPackets = useCallback(() => {
    packetsRef.current = new Map();
    setPackets([]);
  }, []);

  const querySnapshot = useCallback(async (filter: PacketFilter) => {
    const identity = queryIdentity(filter);
    if (identity !== activeQuery.current) {
      activeQuery.current = identity;
      queryGeneration.current += 1;
      snapshotPending.current = 0;
      clearPackets();
      setPaused(false);
      setPausedView([]);
      recovering.current = false;
      outstandingGap.current = null;
      queuedGaps.current = [];
      recoveryPackets.current = [];
      setLastGap(null);
      setGapMessage('');
    }
    const query = queryGeneration.current;
    const generation = authGeneration.current;
    snapshotPending.current += 1;
    setQueryPending(true);
    try {
      const page = await client.listPackets(filter);
      if (generation !== authGeneration.current || query !== queryGeneration.current) return;
      // Historical responses only upsert the active canonical map. They never
      // replace live or recovered entries, regardless of request completion order.
      upsertPackets(page.packets);
      setQueryError('');
    } catch (cause) {
      if (generation === authGeneration.current && query === queryGeneration.current) setQueryError(errorText(cause));
    } finally {
      if (generation === authGeneration.current && query === queryGeneration.current) {
        snapshotPending.current = Math.max(0, snapshotPending.current - 1);
        setQueryPending(snapshotPending.current > 0);
      }
    }
  }, [clearPackets, client, upsertPackets]);

  const visiblePackets = paused ? pausedView : packets;
  const selectedSession = sessions.find((item) => item.status.sessionID === session);
  const selectedReady = selectedSession?.status.conditions?.find((condition) => condition.type === 'Ready');
  const pausedCount = useMemo(() => {
    if (!paused) return 0;
    const visible = new Set(pausedView.map(packetKey));
    return packets.filter((packet) => !visible.has(packetKey(packet))).length;
  }, [paused, pausedView, packets]);

  const runRecovery = useCallback(async (gap: GapEvent) => {
    if (recovering.current) return;
    const generation = authGeneration.current;
    const query = queryGeneration.current;
    recovering.current = true;
    setLastGap(gap);
    setGapMessage(`Live data gap after sequence ${gap.lastSequence}; recovering over HTTP…`);
    let completed = false;
    try {
      const from = '1970-01-01T00:00:00.000Z';
      const to = new Date().toISOString();
      let collected: Packet[] = [];
      let cursor: string | undefined;
      do {
        const page = await client.listPackets({
          ...filtersRef.current,
          namespace: activeNamespace,
          session: gap.sessionID,
          from,
          to,
          cursor,
          limit: 1000,
        });
        if (generation !== authGeneration.current || query !== queryGeneration.current) return;
        const matching = page.packets.filter((candidate) => packetInGap(candidate, gap) && liveMatches(candidate, filtersRef.current));
        // Merge one bounded page at a time. Recovery never accumulates an
        // epoch-sized side slice, and the canonical display window stays fixed.
        collected = mergePackets(collected, matching);
        if (page.nextCursor && page.nextCursor === cursor) throw new Error('recovery cursor did not advance');
        cursor = page.nextCursor || undefined;
      } while (cursor);

      const recovered = mergePackets([], collected);
      const added = recovered.filter((candidate) => !packetsRef.current.has(packetKey(candidate)));
      upsertPackets(recovered);
      setGapMessage(`Recovered live data gap after sequence ${gap.lastSequence}: ${added.length} packet${added.length === 1 ? '' : 's'} loaded over HTTP.`);
      setLastGap(null);
      completed = true;
    } catch (cause) {
      if (generation === authGeneration.current && query === queryGeneration.current) {
        setGapMessage(`Live data gap after sequence ${gap.lastSequence}; HTTP recovery failed: ${errorText(cause)}`);
      }
    } finally {
      if (generation === authGeneration.current && query === queryGeneration.current) {
        recovering.current = false;
        if (completed) {
          outstandingGap.current = null;
          const buffered = recoveryPackets.current;
          recoveryPackets.current = [];
          upsertPackets(buffered);
          const nextGap = queuedGaps.current.shift();
          if (nextGap) {
            outstandingGap.current = nextGap;
            queueMicrotask(() => { void runRecovery(nextGap); });
          }
        }
      }
    }
  }, [activeNamespace, client, upsertPackets]);

  const receiveGap = useCallback((gap: GapEvent) => {
    if (outstandingGap.current || recovering.current) {
      const identity = gapIdentity(gap);
      const duplicate = outstandingGap.current && gapIdentity(outstandingGap.current) === identity;
      const queued = queuedGaps.current.some((item) => gapIdentity(item) === identity);
      if (!duplicate && !queued) {
        if (queuedGaps.current.some((item) => item.generation === 0 && item.fromSequence === 0)) return;
        if (queuedGaps.current.length >= maxQueuedGaps) {
          // Bound gap state without losing completeness: an overflowing queue
          // becomes one all-generation reconciliation of the same Session.
          queuedGaps.current = [fullSessionGap(gap)];
        } else {
          queuedGaps.current.push(gap);
          queuedGaps.current.sort((left, right) => {
            const a = gapRanges(left)[0];
            const b = gapRanges(right)[0];
            return left.sessionID.localeCompare(right.sessionID) || a.generation - b.generation || a.fromSequence - b.fromSequence || a.throughSequence - b.throughSequence;
          });
        }
      }
      return;
    }
    outstandingGap.current = gap;
    void runRecovery(gap);
  }, [runRecovery]);

  useEffect(() => {
    if (!initialRecoveryStarted.current && initialGap?.type === 'gap') {
      initialRecoveryStarted.current = true;
      receiveGap(initialGap);
    }
  }, [initialGap, receiveGap]);

  useEffect(() => {
    if (!auth || !session || (preview && !injectedClient)) {
      setLiveStatus('idle');
      return;
    }
    let active = true;
    const close = client.connectLive(activeNamespace, session, (event) => {
      if (!active) return;
      if (event.type === 'gap') {
        receiveGap(event);
        return;
      }
      if (event.packet.sessionID !== session || !liveMatches(event.packet, filtersRef.current)) return;
      if (recovering.current) {
        recoveryPackets.current.push(event.packet);
        if (recoveryPackets.current.length > maxPackets) recoveryPackets.current = recoveryPackets.current.slice(-maxPackets);
      } else upsertPackets([event.packet]);
    }, (status) => { if (active) setLiveStatus(status); });
    return () => { active = false; close(); };
  }, [activeNamespace, auth, client, injectedClient, preview, receiveGap, session, upsertPackets]);

  const refreshResources = useCallback(async (epoch?: ResourceEpoch) => {
    const generation = epoch?.generation ?? authGeneration.current;
    const namespace = epoch?.namespace ?? activeNamespace;
    const namespaceVersion = epoch?.namespaceGeneration ?? namespaceGeneration.current;
    if (generation !== authGeneration.current || namespaceVersion !== namespaceGeneration.current) return;
    const request = ++resourceRequest.current;
    const selectedSession = session;
    const filters = filtersRef.current;
    try {
      const messageRequest = selectedSession ? client.listMessages({
        namespace, session: selectedSession, generation: filters.generation,
        protocol: filters.protocol, from: filters.from, to: filters.to, limit: 200,
      }) : Promise.resolve([]);
      // A view-only identity may not list policies, but that optional panel must
      // not suppress otherwise authorized Session/workload/message refreshes.
      const policyRequest = client.listPolicies(namespace).catch((cause) => {
        if (cause instanceof ApiError && cause.status === 403) return [];
        throw cause;
      });
      const workloadRequest = client.listWorkloads(namespace).catch((cause) => {
        if (cause instanceof ApiError && cause.status === 403) return [];
        throw cause;
      });
      const [nextSessions, nextWorkloads, nextPolicies, nextMessages] = await Promise.all([
        client.listSessions(namespace), workloadRequest, policyRequest, messageRequest,
      ]);
      if (generation !== authGeneration.current || namespaceVersion !== namespaceGeneration.current || request !== resourceRequest.current) return;
      setSessions(nextSessions);
      setWorkloads(nextWorkloads);
      setPolicies(nextPolicies);
      setMessages(nextMessages);
      setMessageError('');
      setSession((existing) => existing || nextSessions.find((item) => item.status.sessionID)?.status.sessionID || '');
    } catch (cause) {
      if (generation === authGeneration.current && namespaceVersion === namespaceGeneration.current && request === resourceRequest.current) setMessageError(errorText(cause));
    }
  }, [activeNamespace, client, session]);

  useEffect(() => {
    if (!auth || preview && !injectedClient) return;
    let active = true;
    const refresh = () => { if (active) void refreshResources(); };
    refresh();
    const timer = window.setInterval(refresh, 2000);
    return () => {
      active = false;
      window.clearInterval(timer);
      resourceRequest.current += 1;
    };
  }, [activeNamespace, appliedFilters, auth, client, injectedClient, preview, refreshResources]);

  useEffect(() => {
    if (!auth || preview) return;
    void querySnapshot({ ...appliedFilters, namespace: activeNamespace, session: session || undefined, limit: 200 });
  }, [activeNamespace, appliedFilters, auth, preview, querySnapshot, session]);

  function invalidateExport() {
    exportRequest.current += 1;
    setExportPending(false);
    setExportMessage('');
  }

  function invalidateAuthorizedState() {
    authGeneration.current += 1;
    invalidateExport();
    detailRequest.current += 1;
    queryGeneration.current += 1;
    resourceRequest.current += 1;
    activeQuery.current = '';
    recovering.current = false;
    outstandingGap.current = null;
    queuedGaps.current = [];
    recoveryPackets.current = [];
    snapshotPending.current = 0;
    clearPackets();
    setPaused(false);
    setPausedView([]);
    setSelected(null);
    setDetailPending(false);
    setDetailError('');
    setSelectedField(undefined);
    setGapMessage('');
    setLastGap(null);
    setQueryPending(false);
    setQueryError('');
    setMessages([]);
    setMessageError('');
    setSessions([]);
    setWorkloads([]);
    setPolicies([]);
  }

  async function handleLogin(token: string) {
    setLoginPending(true);
    setLoginError('');
    try {
      const nextAuth = await client.login(token);
      invalidateAuthorizedState();
      setSession('');
      setAuth(nextAuth);
    } catch (cause) {
      setLoginError(errorText(cause));
    } finally {
      setLoginPending(false);
    }
  }

  async function handleLogout() {
    if (!auth) return;
    invalidateAuthorizedState();
    setAuth(null);
    setSession('');
    setSessions([]);
    setWorkloads([]);
    setPolicies([]);
    try {
      await client.logout(auth.csrfToken);
    } catch (cause) {
      setLoginError(`Sign-out request failed: ${errorText(cause)}`);
    }
  }

  function applyFilters(event: FormEvent) {
    event.preventDefault();
    const nextNamespace = namespace.trim();
    if (nextNamespace !== activeNamespace) {
      namespaceGeneration.current += 1;
      // Invalidate the old namespace before any deferred response can repopulate
      // its Session health, workload, policy, message, or export details.
      resourceRequest.current += 1;
      setSession('');
      setSessions([]);
      setWorkloads([]);
      setPolicies([]);
      setMessages([]);
      setMessageError('');
      invalidateExport();
    }
    setActiveNamespace(nextNamespace);
    setAppliedFilters(draftFilter(draft));
    detailRequest.current += 1;
    setSelected(null);
    setDetailPending(false);
    setDetailError('');
    setSelectedField(undefined);
    if (preview) {
      const nextFilters = draftFilter(draft);
      void querySnapshot({ ...nextFilters, namespace: nextNamespace, session: nextNamespace === activeNamespace ? session || undefined : undefined, limit: 200 });
    }
  }

  async function selectPacket(packet: Packet) {
    const request = ++detailRequest.current;
    const generation = authGeneration.current;
    setSelected(packet);
    setDetailPending(true);
    setDetailError('');
    setSelectedField(undefined);
    try {
      const detail = await client.getPacket(packet.namespace || activeNamespace, packet.id);
      if (generation === authGeneration.current && request === detailRequest.current) setSelected(detail);
    } catch (cause) {
      if (generation === authGeneration.current && request === detailRequest.current) {
        setDetailError(cause instanceof ApiError && cause.status === 403
          ? 'Raw payload requires viewpayload permission.'
          : `Packet detail unavailable: ${errorText(cause)}`);
      }
    } finally {
      if (generation === authGeneration.current && request === detailRequest.current) setDetailPending(false);
    }
  }

  async function submitPolicy(policy: PolicyInput) {
    if (!auth) return;
    const epoch = { generation: authGeneration.current, namespace: activeNamespace, namespaceGeneration: namespaceGeneration.current };
    await client.createPolicy(policy, auth.csrfToken);
    if (epoch.generation !== authGeneration.current || epoch.namespaceGeneration !== namespaceGeneration.current) return;
    await refreshResources(epoch);
  }

  function togglePause() {
    if (paused) {
      setPaused(false);
    } else {
      setPausedView(orderedPackets(packetsRef.current.values()));
      setPaused(true);
    }
  }

  async function downloadPCAP(event: FormEvent) {
    event.preventDefault();
    if (!auth || !session) return;
    const generation = authGeneration.current;
    const request = ++exportRequest.current;
    setExportPending(true);
    setExportMessage('');
    try {
      const now = Date.now();
      const from = exportCustomRange ? new Date(exportFrom) : new Date(now - 15 * 60_000);
      const to = exportCustomRange ? new Date(exportTo) : new Date(now);
      const result = await client.exportPCAP({
        namespace: activeNamespace, session, generation: appliedFilters.generation,
        from: from.toISOString(), to: to.toISOString(),
      }, auth.csrfToken);
      if (generation !== authGeneration.current || request !== exportRequest.current) return;
      const href = URL.createObjectURL(result.blob);
      const anchor = document.createElement('a');
      anchor.href = href;
      anchor.download = `kubecap-${session}.pcap`;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      window.setTimeout(() => URL.revokeObjectURL(href), 0);
      const warnings: string[] = [];
      if (result.missing > 0) {
        warnings.push(`${result.missing} raw packet${result.missing === 1 ? ' is' : 's are'} missing`);
      }
      if (result.truncated) warnings.push('some packets were truncated by snapLen');
      setExportMessage(warnings.length > 0
        ? `PCAP export ready with warnings: ${warnings.join('; ')}. The download contains only available authorized raw packets.`
        : 'PCAP export ready. The download includes only authorized raw packets.');
    } catch (cause) {
      if (generation === authGeneration.current && request === exportRequest.current) {
        setExportMessage(cause instanceof ApiError && cause.status === 403
          ? 'PCAP export requires viewpayload permission.'
          : `PCAP export failed: ${errorText(cause)}`);
      }
    } finally {
      if (generation === authGeneration.current && request === exportRequest.current) setExportPending(false);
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
        <section><h2>Capture policy</h2><p className="section-copy">Start authorized capture for a Deployment or StatefulSet.</p><PolicyForm namespace={activeNamespace} epoch={`${authGeneration.current}:${namespaceGeneration.current}:${activeNamespace}`} workloads={workloads} onSubmit={submitPolicy} />
          {policies.length > 0 && <p className="hint">{policies.length} polic{policies.length === 1 ? 'y' : 'ies'} in {activeNamespace}</p>}
        </section>
        <section><h2>PCAP export</h2><form onSubmit={downloadPCAP} className="stack-form">
          <label>Export from<input type="datetime-local" value={exportFrom} onChange={(event) => { setExportFrom(event.target.value); setExportCustomRange(true); }} required /></label>
          <label>Export to<input type="datetime-local" value={exportTo} onChange={(event) => { setExportTo(event.target.value); setExportCustomRange(true); }} required /></label>
          <button type="submit" disabled={exportPending || !session}>{exportPending ? 'Exporting…' : 'Export PCAP'}</button>
          {!session && <p className="hint">Select a capture session to export.</p>}
          {exportMessage && <p className={exportMessage.startsWith('PCAP export ready with warnings') ? 'warning' : exportMessage.startsWith('PCAP export ready') ? 'success' : 'error'} role="status">{exportMessage}</p>}
        </form></section>
      </aside>

      <main className="analyzer-main">
        <form className="filter-panel" onSubmit={applyFilters}>
          <div className="filter-primary">
            <label>Namespace<input value={namespace} onChange={(event) => setNamespace(event.target.value)} required /></label>
            <label>Capture session<select data-testid="capture-session" value={session} onChange={(event) => { invalidateExport(); setSession(event.target.value); setSelected(null); }}>
              <option value="">All sessions (live off)</option>
              {session && !sessions.some((item) => item.status.sessionID === session) && <option value={session}>{session}</option>}
              {sessions.filter((item) => item.status.sessionID).map((item) => <option key={item.metadata.name} value={item.status.sessionID}>{item.metadata.name} · {item.status.sessionID}</option>)}
            </select></label>
            <button type="submit">Apply filters</button>
          </div>
          <div className="live-controls"><span className={`live-indicator ${liveStatus}`}>{paused ? 'Live paused' : `Live ${liveStatus}`}</span><button type="button" className="secondary" disabled={!session} onClick={togglePause}>{paused ? 'Resume live' : 'Pause live'}</button></div>
          {selectedSession && <section className="session-health" aria-label="Session health">
            <div className="session-counters" aria-label="Session counters">
              <span>Phase <output data-testid="session-phase">{selectedSession.status.phase ?? ''}</output></span>
              <span>Generation <output data-testid="session-generation">{selectedSession.status.generation ?? 0}</output></span>
              <span>Capture mode <output data-testid="session-capture-mode">{selectedSession.status.captureMode || 'Unknown'}</output></span>
              <span>Received <output data-testid="session-received">{selectedSession.status.received ?? 0}</output></span>
              <span>Written <output data-testid="session-written">{selectedSession.status.written ?? 0}</output></span>
              <span>Dropped <output data-testid="session-dropped">{selectedSession.status.dropped ?? 0}</output></span>
            </div>
            {selectedSession.status.transportLossUnknown && <p className="warning" role="alert" data-testid="session-transport-loss">Transport loss unknown: terminal delivery was not reconciled; counters do not prove complete delivery.</p>}
            {selectedSession.status.fallbackReason && <p className="warning" data-testid="session-fallback">Capture fallback: {selectedSession.status.fallbackReason}</p>}
            {selectedReady && <p className={selectedReady.status === 'True' ? 'hint' : 'error'} role={selectedReady.status === 'True' ? 'status' : 'alert'} data-testid="session-ready">
              Ready {selectedReady.status}{selectedReady.reason ? ` · ${selectedReady.reason}` : ''}{selectedReady.message ? `: ${selectedReady.message}` : ''}
            </p>}
          </section>}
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

        {gapMessage && <div className="gap-banner" role="alert"><span>{gapMessage}</span>{lastGap && <button type="button" className="secondary" onClick={() => void runRecovery(lastGap)}>Retry recovery</button>}</div>}
        {queryError && <p className="error" role="alert">{queryError}</p>}
        <div className="packet-heading"><h2>Packets</h2><span>{queryPending ? 'Loading…' : `${visiblePackets.length} shown${pausedCount ? ` · ${pausedCount} buffered` : ''}`}</span></div>
        <PacketTable packets={visiblePackets} selectedID={selected?.id ?? ''} onSelect={(packet) => void selectPacket(packet)} follow={!paused} />

        <section className="messages-panel" aria-label="Protocol messages">
          <div className="packet-heading"><h2>Protocol messages</h2><span>{messages.length} shown</span></div>
          {messageError && <p className="error" role="alert">Protocol messages unavailable: {messageError}</p>}
          {messages.map((message) => <article className="message-record" key={`${message.sessionID}:${message.generation}:${message.flowID}:${message.messageSequence}`}>
            <div className="message-heading"><strong>{messageTitle(message)}</strong><span>{message.protocol} · flow {message.flowID}</span></div>
            <div className="message-meta">
              <span>message #{message.messageSequence}</span>
              {message.requestMessageSequence !== undefined && <span>request message #{message.requestMessageSequence}</span>}
              {message.latencyNanos !== undefined && message.latencyNanos > 0 && <span>latency {messageLatency(message.latencyNanos)}</span>}
              {message.packetSequences && message.packetSequences.length > 0 && <span>packets {message.packetSequences.join(', ')}</span>}
            </div>
            <ProtocolTree value={message.details} />
          </article>)}
          {!messageError && messages.length === 0 && <p className="empty-state">No protocol messages match this Session and time range.</p>}
        </section>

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
