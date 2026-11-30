import { useState } from 'react';
import type { ByteRange } from '../types';

interface ProtocolTreeProps {
  value: unknown;
  onSelect?: (path: string, range: ByteRange) => void;
  selectedPath?: string;
}

interface NodeProps extends ProtocolTreeProps {
  name: string;
  path: string;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

function byteRange(value: Record<string, unknown>): ByteRange | undefined {
  return typeof value.offset === 'number' && Number.isInteger(value.offset) && value.offset >= 0 &&
    typeof value.length === 'number' && Number.isInteger(value.length) && value.length > 0
    ? { offset: value.offset, length: value.length }
    : undefined;
}

function scalar(value: unknown): string {
  if (typeof value === 'string') return value;
  if (value === null) return 'null';
  if (value === undefined) return 'undefined';
  return String(value);
}

function Node({ name, path, value, onSelect, selectedPath }: NodeProps) {
  const [expanded, setExpanded] = useState(false);
  if (!isObject(value)) {
    return <div className={`tree-leaf${selectedPath === path ? ' selected-field' : ''}`}><span>{name}</span><span>{scalar(value)}</span></div>;
  }

  const entries = Object.entries(value);
  const range = byteRange(value);
  const summary = range && 'value' in value && !isObject(value.value) ? scalar(value.value) : Array.isArray(value) ? `[${entries.length}]` : `{${entries.length}}`;
  return (
    <div className={`tree-node${selectedPath === path ? ' selected-field' : ''}`}>
      <div className="tree-node-line">
        <button type="button" className="tree-expand" aria-expanded={expanded} onClick={() => setExpanded((current) => !current)}>
          <span aria-hidden="true">{expanded ? '▾' : '▸'}</span> {name} <span className="tree-summary">{summary}</span>
        </button>
        {range && onSelect && <button type="button" className="field-select" onClick={() => onSelect(path, range)}>Select {name} bytes</button>}
      </div>
      {expanded && <div className="tree-children">{entries.filter(([key]) => !range || !['offset', 'length', 'value'].includes(key)).map(([key, child]) => (
        <Node key={key} name={key} path={`${path}.${key}`} value={child} onSelect={onSelect} selectedPath={selectedPath} />
      ))}{range && entries.filter(([key]) => !['offset', 'length', 'value'].includes(key)).length === 0 && <span className="hint">No nested fields</span>}</div>}
    </div>
  );
}

export function ProtocolTree({ value, onSelect, selectedPath }: ProtocolTreeProps) {
  if (!isObject(value)) return <div className="protocol-tree">{scalar(value)}</div>;
  return (
    <div className="protocol-tree" aria-label="Protocol fields">
      {Object.entries(value).map(([key, child]) => <Node key={key} name={key} path={key} value={child} onSelect={onSelect} selectedPath={selectedPath} />)}
      {Object.keys(value).length === 0 && <p className="empty-state">No decoded protocol fields.</p>}
    </div>
  );
}
