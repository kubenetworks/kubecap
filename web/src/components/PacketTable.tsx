import { useEffect, useRef, type KeyboardEvent } from 'react';
import { useVirtualizer } from '@tanstack/react-virtual';
import type { Packet } from '../types';

interface PacketTableProps {
  packets: Packet[];
  selectedID: string;
  onSelect: (packet: Packet) => void;
  follow?: boolean;
}

export function PacketTable({ packets, selectedID, onSelect, follow = true }: PacketTableProps) {
  const parentRef = useRef<HTMLDivElement>(null);
  const virtualizer = useVirtualizer({
    count: packets.length,
    getScrollElement: () => parentRef.current,
    estimateSize: () => 38,
    overscan: 12,
    initialRect: { width: 1000, height: 480 },
  });
  const latest = packets.at(-1)?.id;

  useEffect(() => {
    if (follow && parentRef.current && packets.length) {
      parentRef.current.scrollTop = parentRef.current.scrollHeight;
    }
  }, [follow, latest, packets.length]);

  function keySelect(event: KeyboardEvent, packet: Packet) {
    if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault();
      onSelect(packet);
    }
  }

  return (
    <div className="packet-table" role="table" aria-label="Captured packets" aria-rowcount={packets.length + 1}>
      <div className="packet-header" role="row">
        <span role="columnheader">Time</span><span role="columnheader">Seq</span><span role="columnheader">Source</span>
        <span role="columnheader">Destination</span><span role="columnheader">Protocol</span><span role="columnheader">Length</span><span role="columnheader">Summary</span>
      </div>
      {packets.length === 0 ? <p className="empty-state">No packets match the current query.</p> : (
        <div className="packet-scroll" ref={parentRef}>
          <div className="packet-spacer" style={{ height: virtualizer.getTotalSize() }}>
            {virtualizer.getVirtualItems().map((item) => {
              const packet = packets[item.index];
              return (
                <div
                  className={`packet-row${selectedID === packet.id ? ' selected' : ''}`}
                  key={packet.id}
                  role="row"
                  aria-label={`Packet ${packet.sequence} ${packet.summary}`}
                  aria-selected={selectedID === packet.id}
                  tabIndex={0}
                  onClick={() => onSelect(packet)}
                  onKeyDown={(event) => keySelect(event, packet)}
                  style={{ transform: `translateY(${item.start}px)` }}
                >
                  <span role="cell">{new Date(packet.timestamp).toLocaleTimeString()}</span>
                  <span role="cell">{packet.sequence}</span><span role="cell">{packet.source}</span>
                  <span role="cell">{packet.destination}</span><span role="cell">{packet.protocol}</span>
                  <span role="cell">{packet.length}</span><span role="cell" className="summary-cell">{packet.summary}</span>
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
