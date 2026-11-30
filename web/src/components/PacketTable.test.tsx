import { fireEvent, render, screen } from '@testing-library/react';
import { vi } from 'vitest';
import type { Packet } from '../types';
import { PacketTable } from './PacketTable';

function packet(sequence: number): Packet {
  return {
    id: `packet-${sequence}`,
    sessionID: 's',
    generation: 1,
    sequence,
    namespace: 'shop',
    timestamp: new Date(sequence * 1000).toISOString(),
    source: '10.0.0.1:1234',
    destination: '10.0.0.2:80',
    protocol: 'TCP',
    length: 60,
    summary: `GET /${sequence}`,
    details: {},
  };
}

it('virtualizes long packet lists and selects a visible packet', () => {
  const selected = vi.fn();
  const packets = Array.from({ length: 1000 }, (_, index) => packet(index + 1));
  render(<PacketTable packets={packets} selectedID="" onSelect={selected} />);
  expect(screen.getAllByRole('row').length).toBeLessThan(80);
  expect(screen.queryByText('GET /1000')).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole('row', { name: /GET \/1$/ }));
  expect(selected).toHaveBeenCalledWith(packets[0]);
});

it('announces an empty result set', () => {
  render(<PacketTable packets={[]} selectedID="" onSelect={vi.fn()} />);
  expect(screen.getByText(/no packets match/i)).toBeInTheDocument();
});
