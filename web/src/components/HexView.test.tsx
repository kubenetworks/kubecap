import { render, screen } from '@testing-library/react';
import { HexView } from './HexView';

it('renders offsets, hex and ASCII', () => {
  render(<HexView bytes={new Uint8Array([0x47, 0x45, 0x54, 0x20])} />);
  expect(screen.getByText('00000000')).toBeInTheDocument();
  expect(screen.getByText('47 45 54 20')).toBeInTheDocument();
  expect(screen.getByText((_, element) => element?.textContent === 'GET ')).toBeInTheDocument();
});

it('renders multiple rows and replaces non-printable ASCII', () => {
  const bytes = new Uint8Array([...Array(16).fill(0x41), 0x00, 0x7e, 0xff]);
  render(<HexView bytes={bytes} />);
  expect(screen.getByText('00000010')).toBeInTheDocument();
  expect(screen.getByText('00 7e ff')).toBeInTheDocument();
  expect(screen.getByText('.~.')).toBeInTheDocument();
});

it('highlights the selected byte range in hex and ASCII', () => {
  render(<HexView bytes={new Uint8Array([0x47, 0x45, 0x54, 0x20])} highlight={{ offset: 1, length: 2 }} />);
  const highlights = screen.getAllByTestId('byte-highlight');
  expect(highlights.map((element) => element.textContent)).toEqual(['45 54', 'ET']);
});
