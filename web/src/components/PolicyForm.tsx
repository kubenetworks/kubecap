import { useState, type FormEvent } from 'react';
import type { PolicyInput, Workload } from '../types';

interface PolicyFormProps {
  namespace: string;
  workloads?: Workload[];
  onSubmit: (policy: PolicyInput) => Promise<void>;
}

export function PolicyForm({ namespace, workloads = [], onSubmit }: PolicyFormProps) {
  const [name, setName] = useState('');
  const [workloadKind, setWorkloadKind] = useState<'Deployment' | 'StatefulSet'>('Deployment');
  const [workloadName, setWorkloadName] = useState('');
  const [captureMode, setCaptureMode] = useState<'auto' | 'ebpf' | 'libpcap'>('auto');
  const [interfaceName, setInterfaceName] = useState('any');
  const [protocols, setProtocols] = useState('');
  const [snapLen, setSnapLen] = useState(2048);
  const [storeRaw, setStoreRaw] = useState(true);
  const [pending, setPending] = useState(false);
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');

  async function submit(event: FormEvent) {
    event.preventDefault();
    setPending(true);
    setMessage('');
    setError('');
    const policy: PolicyInput = {
      metadata: { name: name.trim(), namespace },
      spec: {
        workloadRef: { kind: workloadKind, name: workloadName.trim() },
        captureMode,
        interface: interfaceName.trim() || 'any',
        filter: { protocols: protocols.split(',').map((value) => value.trim()).filter(Boolean) },
        bpfFilter: '',
        snapLen,
        storeRaw,
      },
    };
    try {
      await onSubmit(policy);
      setMessage(`Policy ${policy.metadata.name} created`);
      setName('');
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Could not create policy');
    } finally {
      setPending(false);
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
