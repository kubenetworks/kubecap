import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { vi } from 'vitest';
import { ProtocolTree } from './ProtocolTree';

it('recursively expands objects and arrays', async () => {
  const user = userEvent.setup();
  render(<ProtocolTree value={{ http: { headers: [{ name: 'Host', value: 'example.test' }] } }} />);
  await user.click(screen.getByRole('button', { name: /http/i }));
  await user.click(screen.getByRole('button', { name: /headers/i }));
  await user.click(screen.getByRole('button', { name: /^0/i }));
  expect(screen.getByText('Host')).toBeInTheDocument();
  expect(screen.getByText('example.test')).toBeInTheDocument();
});

it('selects a field with its byte range for hex highlighting', async () => {
  const user = userEvent.setup();
  const selected = vi.fn();
  render(<ProtocolTree value={{ method: { value: 'GET', offset: 4, length: 3 } }} onSelect={selected} />);
  await user.click(screen.getByRole('button', { name: /^method/i }));
  await user.click(screen.getByRole('button', { name: /select method/i }));
  expect(selected).toHaveBeenCalledWith('method', { offset: 4, length: 3 });
});
