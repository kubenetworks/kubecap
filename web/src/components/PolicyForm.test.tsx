import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { vi } from 'vitest';
import { PolicyForm } from './PolicyForm';

it('submits rate limits and structured CIDR and port filters', async () => {
  const user = userEvent.setup();
  const submit = vi.fn().mockResolvedValue(undefined);
  render(<PolicyForm namespace="shop" onSubmit={submit} />);
  await user.type(screen.getByLabelText(/^policy name/i), 'limited');
  await user.type(screen.getByLabelText(/workload name/i), 'web');
  await user.type(screen.getByLabelText(/source CIDRs/i), '10.0.0.0/8, 192.168.0.0/16');
  await user.type(screen.getByLabelText(/destination CIDRs/i), '2001:db8::/32');
  await user.type(screen.getByLabelText(/^source ports/i), '1000-2000, 443');
  await user.type(screen.getByLabelText(/^destination ports/i), '53, 8000-8001');
  await user.type(screen.getByLabelText(/max packets/i), '25');
  await user.type(screen.getByLabelText(/max bytes/i), '4096');
  await user.click(screen.getByRole('button', { name: /create policy/i }));
  expect(submit).toHaveBeenCalledWith(expect.objectContaining({
    spec: expect.objectContaining({
      filter: {
        protocols: [],
        sourceCIDRs: ['10.0.0.0/8', '192.168.0.0/16'],
        destinationCIDRs: ['2001:db8::/32'],
        sourcePorts: [{ first: 1000, last: 2000 }, { first: 443, last: 443 }],
        destinationPorts: [{ first: 53, last: 53 }, { first: 8000, last: 8001 }],
      },
      maxPacketsPerSecond: 25,
      maxBytesPerSecond: 4096,
    }),
  }));
});

it.each(['empty', 'zero'])('omits %s rate fields so finite Server defaults apply', async (value) => {
  const user = userEvent.setup();
  const submit = vi.fn().mockResolvedValue(undefined);
  const { unmount } = render(<PolicyForm namespace="shop" onSubmit={submit} />);
  const packets = screen.getByLabelText(/max packets \/ second/i);
  const bytes = screen.getByLabelText(/max bytes \/ second/i);
  expect(packets).toHaveAttribute('placeholder', '1000 packets/s (finite default)');
  expect(bytes).toHaveAttribute('placeholder', '1048576 bytes/s (finite default)');
  expect(screen.queryByText(/unlimited/i)).not.toBeInTheDocument();
  expect(screen.getByText(/leave both rate limits empty or zero/i)).toHaveTextContent('1000');
  await user.type(screen.getByLabelText(/^policy name/i), `defaulted-${value}`);
  await user.type(screen.getByLabelText(/workload name/i), 'web');
  if (value !== 'empty') {
    await user.type(packets, value);
    await user.type(bytes, value);
  }
  await user.click(screen.getByRole('button', { name: /create policy/i }));
  expect(submit).toHaveBeenCalledTimes(1);
  const policy = submit.mock.calls[0][0];
  expect(policy.spec).not.toHaveProperty('maxPacketsPerSecond');
  expect(policy.spec).not.toHaveProperty('maxBytesPerSecond');
  unmount();
});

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
