import type { ByteRange } from '../types';

interface HexViewProps {
  bytes: Uint8Array;
  highlight?: ByteRange;
}

interface Segment {
  text: string;
  highlighted: boolean;
}

function segments(part: Uint8Array, rowOffset: number, highlight: ByteRange | undefined, ascii: boolean): Segment[] {
  const result: Segment[] = [];
  for (let index = 0; index < part.length; index += 1) {
    const byte = part[index];
    const globalOffset = rowOffset + index;
    const highlighted = Boolean(highlight && highlight.length > 0 && globalOffset >= highlight.offset && globalOffset < highlight.offset + highlight.length);
    const text = ascii
      ? (byte >= 32 && byte <= 126 ? String.fromCharCode(byte) : '.')
      : byte.toString(16).padStart(2, '0');
    const previous = result.at(-1);
    if (previous?.highlighted === highlighted) {
      previous.text += (ascii ? '' : ' ') + text;
    } else {
      result.push({ text, highlighted });
    }
  }
  return result;
}

function renderSegments(items: Segment[], ascii: boolean) {
  if (items.length === 1 && !items[0].highlighted) return items[0].text;
  return items.map((segment, index) => (
    <span key={index}>
      {index > 0 && !ascii ? ' ' : ''}
      {segment.highlighted
        ? <mark data-testid="byte-highlight" className="byte-highlight">{segment.text}</mark>
        : segment.text}
    </span>
  ));
}

export function HexView({ bytes, highlight }: HexViewProps) {
  if (bytes.length === 0) return <p className="empty-state">No raw bytes.</p>;
  const rows = Array.from({ length: Math.ceil(bytes.length / 16) }, (_, row) => {
    const offset = row * 16;
    const part = bytes.slice(offset, offset + 16);
    return {
      offset: offset.toString(16).padStart(8, '0'),
      hex: segments(part, offset, highlight, false),
      ascii: segments(part, offset, highlight, true),
    };
  });
  return (
    <pre className="hex-view" aria-label="Raw packet bytes">{rows.map((row) => (
      <div className="hex-row" key={row.offset}>
        <span className="hex-offset">{row.offset}</span>{' '}
        <span className="hex-bytes">{renderSegments(row.hex, false)}</span>{' '}
        <span className="hex-ascii">{renderSegments(row.ascii, true)}</span>
      </div>
    ))}</pre>
  );
}
