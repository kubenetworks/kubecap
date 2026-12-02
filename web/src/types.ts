export interface ByteRange {
  offset: number;
  length: number;
}

export interface Packet {
  id: string;
  sessionID: string;
  generation: number;
  sequence: number;
  namespace: string;
  workloadKind?: string;
  workloadName?: string;
  podName?: string;
  timestamp: string;
  source: string;
  destination: string;
  protocol: string;
  length: number;
  capturedLength?: number;
  originalLength?: number;
  direction?: string;
  layers?: string[];
  summary: string;
  parseError?: string;
  details: Record<string, unknown>;
  rawBase64?: string;
}

export interface GapRange {
  generation: number;
  fromSequence: number;
  throughSequence: number;
}

export type LiveEvent =
  | { type: 'packet'; packet: Packet }
  | {
      type: 'gap';
      sessionID: string;
      lastSequence: number;
      generation?: number;
      fromSequence?: number;
      throughSequence?: number;
      ranges?: GapRange[];
    };

export type LiveWireEvent = LiveEvent | { type: 'batch'; packets: Packet[] };

export interface PacketFilter {
  namespace: string;
  session?: string;
  generation?: number;
  workloadKind?: string;
  workloadName?: string;
  pod?: string;
  protocol?: string;
  q?: string;
  ip?: string;
  srcIP?: string;
  dstIP?: string;
  port?: number;
  srcPort?: number;
  dstPort?: number;
  from?: string;
  to?: string;
  cursor?: string;
  limit?: number;
}

export interface PacketPage {
  packets: Packet[];
  nextCursor?: string;
}

export interface ProtocolMessage {
  sessionID: string;
  generation: number;
  sequence: number;
  flowID: number;
  messageSequence: number;
  timestamp: string;
  protocol: string;
  direction: string;
  requestMessageSequence?: number;
  method?: string;
  target?: string;
  httpStatus?: number;
  dnsQuery?: string;
  dnsType?: string;
  dnsResponseCode?: string;
  latencyNanos?: number;
  details: Record<string, unknown>;
  packetSequences?: number[];
}

export interface MessageFilter {
  namespace: string;
  session?: string;
  generation?: number;
  flowID?: number;
  protocol?: string;
  from?: string;
  to?: string;
  limit?: number;
}

export interface AuthSession {
  identity: string;
  groups: string[];
  expires: string;
  csrfToken: string;
}

export interface Workload {
  kind: 'Deployment' | 'StatefulSet';
  namespace: string;
  name: string;
}

export interface SessionCondition {
  type: string;
  status: 'True' | 'False' | 'Unknown' | string;
  reason?: string;
  message?: string;
  observedGeneration?: number;
  lastTransitionTime?: string;
}

export interface CaptureSession {
  metadata: { name: string; namespace: string };
  status: {
    sessionID?: string;
    generation?: number;
    phase?: string;
    captureMode?: string;
    fallbackReason?: string;
    transportLossUnknown?: boolean;
    conditions?: SessionCondition[];
    received?: number;
    written?: number;
    dropped?: number;
  };
}

export interface CapturePolicySpec {
  workloadRef: { kind: 'Deployment' | 'StatefulSet'; name: string };
  captureMode?: 'auto' | 'ebpf' | 'libpcap';
  interface?: string;
  filter?: {
    protocols?: string[];
    sourceCIDRs?: string[];
    destinationCIDRs?: string[];
    sourcePorts?: { first: number; last: number }[];
    destinationPorts?: { first: number; last: number }[];
  };
  bpfFilter?: string;
  snapLen?: number;
  storeRaw?: boolean;
  maxPacketsPerSecond?: number;
  maxBytesPerSecond?: number;
}

export interface PolicyInput {
  metadata: { name: string; namespace: string };
  spec: CapturePolicySpec;
}

export interface PolicyResource extends PolicyInput {
  metadata: { name: string; namespace: string };
}

export type LiveStatus = 'idle' | 'connecting' | 'connected' | 'disconnected' | 'error';
