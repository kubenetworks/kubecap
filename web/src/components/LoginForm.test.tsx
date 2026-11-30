import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { vi } from 'vitest';
import { LoginForm } from './LoginForm';

it('submits a Kubernetes bearer token without retaining it in the DOM', async () => {
  const user = userEvent.setup();
  const login = vi.fn().mockResolvedValue(undefined);
  render(<LoginForm onLogin={login} pending={false} error="" />);
  const token = screen.getByLabelText(/kubernetes token/i);
  await user.type(token, 'secret-token');
  await user.click(screen.getByRole('button', { name: /sign in/i }));
  expect(login).toHaveBeenCalledWith('secret-token');
  expect(token).toHaveValue('');
});
