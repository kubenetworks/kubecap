import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { vi } from 'vitest';
import { PolicyForm } from './PolicyForm';

it('creates a typed capture policy with workload and capture settings', async () => {
  const user = userEvent.setup();
  const submit = vi.fn().mockResolvedValue(undefined);
  render(<PolicyForm namespace="shop" onSubmit={submit} />);
  await user.type(screen.getByLabelText(/^policy name/i), 'observe-web');
  await user.type(screen.getByLabelText(/workload name/i), 'web');
  await user.selectOptions(screen.getByLabelText(/capture mode/i), 'libpcap');
  await user.type(screen.getByLabelText(/protocols/i), 'TCP, UDP');
  await user.click(screen.getByLabelText(/store raw packets/i));
  await user.click(screen.getByRole('button', { name: /create policy/i }));
  expect(submit).toHaveBeenCalledWith({
    metadata: { name: 'observe-web', namespace: 'shop' },
    spec: {
      workloadRef: { kind: 'Deployment', name: 'web' },
      captureMode: 'libpcap',
      interface: 'any',
      filter: { protocols: ['TCP', 'UDP'] },
      bpfFilter: '',
      snapLen: 2048,
      storeRaw: false,
    },
  });
});
