import { useEffect, useRef, useState, type FormEvent } from 'react';
import type { PolicyInput, Workload } from '../types';

type PortRange = { first: number; last: number };

function listValues(value: string): string[] {
  return value.split(/[\s,]+/).map((item) => item.trim()).filter(Boolean);
}

function portRanges(value: string): PortRange[] {
  return listValues(value).map((item) => {
    const parts = item.split('-');
    if (parts.length > 2) throw new Error(`Invalid port range ${item}`);
    const first = Number(parts[0]);
    const last = parts.length === 1 ? first : Number(parts[1]);
    if (!Number.isInteger(first) || !Number.isInteger(last) || first < 1 || last > 65535 || first > last) {
      throw new Error(`Invalid port range ${item}`);
    }
    return { first, last };
  });
}

interface PolicyFormProps {
  namespace: string;
  epoch?: string;
  workloads?: Workload[];
  onSubmit: (policy: PolicyInput) => Promise<void>;
}

export function PolicyForm({ namespace, epoch = '', workloads = [], onSubmit }: PolicyFormProps) {
  const [name, setName] = useState('');
  const [workloadKind, setWorkloadKind] = useState<'Deployment' | 'StatefulSet'>('Deployment');
  const [workloadName, setWorkloadName] = useState('');
  const [captureMode, setCaptureMode] = useState<'auto' | 'ebpf' | 'libpcap'>('auto');
  const [interfaceName, setInterfaceName] = useState('any');
  const [protocols, setProtocols] = useState('');
  const [sourceCIDRs, setSourceCIDRs] = useState('');
  const [destinationCIDRs, setDestinationCIDRs] = useState('');
  const [sourcePorts, setSourcePorts] = useState('');
  const [destinationPorts, setDestinationPorts] = useState('');
  const [maxPackets, setMaxPackets] = useState('');
  const [maxBytes, setMaxBytes] = useState('');
  const [snapLen, setSnapLen] = useState(2048);
  const [storeRaw, setStoreRaw] = useState(true);
  const [pending, setPending] = useState(false);
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');
  const currentEpoch = useRef(epoch);
  currentEpoch.current = epoch;

  useEffect(() => {
    setPending(false);
    setMessage('');
    setError('');
  }, [epoch]);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setMessage('');
    setError('');
    let parsedSourcePorts: PortRange[];
    let parsedDestinationPorts: PortRange[];
    try {
      parsedSourcePorts = portRanges(sourcePorts);
      parsedDestinationPorts = portRanges(destinationPorts);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Invalid port range');
      return;
    }
    setPending(true);
    const sourceCIDRList = listValues(sourceCIDRs);
    const destinationCIDRList = listValues(destinationCIDRs);
    const packetLimit = maxPackets.trim() === '' ? 0 : Number(maxPackets);
    const byteLimit = maxBytes.trim() === '' ? 0 : Number(maxBytes);
    const policy: PolicyInput = {
      metadata: { name: name.trim(), namespace },
      spec: {
        workloadRef: { kind: workloadKind, name: workloadName.trim() },
        captureMode,
        interface: interfaceName.trim() || 'any',
        filter: {
          protocols: listValues(protocols),
          ...(sourceCIDRList.length > 0 ? { sourceCIDRs: sourceCIDRList } : {}),
          ...(destinationCIDRList.length > 0 ? { destinationCIDRs: destinationCIDRList } : {}),
          ...(parsedSourcePorts.length > 0 ? { sourcePorts: parsedSourcePorts } : {}),
          ...(parsedDestinationPorts.length > 0 ? { destinationPorts: parsedDestinationPorts } : {}),
        },
        bpfFilter: '',
        snapLen,
        storeRaw,
        ...(packetLimit > 0 ? { maxPacketsPerSecond: packetLimit } : {}),
        ...(byteLimit > 0 ? { maxBytesPerSecond: byteLimit } : {}),
      },
    };
    const submissionEpoch = epoch;
    try {
      await onSubmit(policy);
      if (currentEpoch.current !== submissionEpoch) return;
      setMessage(`Policy ${policy.metadata.name} created`);
      setName('');
    } catch (cause) {
      if (currentEpoch.current !== submissionEpoch) return;
      setError(cause instanceof Error ? cause.message : 'Could not create policy');
    } finally {
      if (currentEpoch.current === submissionEpoch) setPending(false);
    }
  }

  return (
    <form className="policy-form" onSubmit={submit}>
      <div className="form-grid">
        <label>Policy name
          <input value={name} onChange={(event) => setName(event.target.value)} required pattern="[a-z0-9.-]+" />
        </label>
        <label>Workload kind
          <select value={workloadKind} onChange={(event) => setWorkloadKind(event.target.value as 'Deployment' | 'StatefulSet')}>
            <option>Deployment</option><option>StatefulSet</option>
          </select>
        </label>
        <label>Workload name
          <input list="workload-names" value={workloadName} onChange={(event) => setWorkloadName(event.target.value)} required />
          <datalist id="workload-names">{workloads.filter((item) => item.kind === workloadKind).map((item) => <option key={item.name} value={item.name} />)}</datalist>
        </label>
        <label>Capture mode
          <select value={captureMode} onChange={(event) => setCaptureMode(event.target.value as 'auto' | 'ebpf' | 'libpcap')}>
            <option value="auto">auto</option><option value="ebpf">ebpf</option><option value="libpcap">libpcap</option>
          </select>
        </label>
        <label>Interface
          <input value={interfaceName} onChange={(event) => setInterfaceName(event.target.value)} required />
        </label>
        <label>Protocols (comma separated)
          <input value={protocols} onChange={(event) => setProtocols(event.target.value)} placeholder="TCP, UDP" />
        </label>
        <label>Source CIDRs
          <input value={sourceCIDRs} onChange={(event) => setSourceCIDRs(event.target.value)} placeholder="10.0.0.0/8, 192.168.0.0/16" />
        </label>
        <label>Destination CIDRs
          <input value={destinationCIDRs} onChange={(event) => setDestinationCIDRs(event.target.value)} placeholder="2001:db8::/32" />
        </label>
        <label>Source ports
          <input value={sourcePorts} onChange={(event) => setSourcePorts(event.target.value)} placeholder="1000-2000, 443" />
        </label>
        <label>Destination ports
          <input value={destinationPorts} onChange={(event) => setDestinationPorts(event.target.value)} placeholder="53, 8000-8001" />
        </label>
        <label>Max packets / second (optional)
          <input type="number" min="0" value={maxPackets} placeholder="1000 packets/s (finite default)" onChange={(event) => setMaxPackets(event.target.value)} />
        </label>
        <label>Max bytes / second (optional)
          <input type="number" min="0" value={maxBytes} placeholder="1048576 bytes/s (finite default)" onChange={(event) => setMaxBytes(event.target.value)} />
        </label>
        <p className="hint rate-limit-help">Leave both rate limits empty or zero to omit them and use the finite Server defaults: 1000 packets/s and 1048576 bytes/s. Zero never disables throttling.</p>
        <label>Snap length
          <input type="number" min="0" value={snapLen} onChange={(event) => setSnapLen(Number(event.target.value))} required />
        </label>
        <label className="checkbox-label">Store raw packets
          <input type="checkbox" checked={storeRaw} onChange={(event) => setStoreRaw(event.target.checked)} />
        </label>
      </div>
      <button type="submit" disabled={pending || !namespace}>{pending ? 'Creating…' : 'Create policy'}</button>
      {message && <p className="success" role="status">{message}</p>}
      {error && <p className="error" role="alert">{error}</p>}
    </form>
  );
}
