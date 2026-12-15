import { createMemoryHistory } from '@tanstack/react-router';
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { createQueryClient } from './api/queries';
import registry from './api/fixtures/registry.json';
import registryBreakGlass from './api/fixtures/registry-break-glass.json';
import whoamiDenied from './api/fixtures/whoami-denied.json';
import whoamiOperator from './api/fixtures/whoami-operator.json';
import { App } from './App';

/** A fake broker answering each API path with a status and a JSON body. */
function broker(routes: Record<string, readonly [number, unknown]>) {
  const fetch = vi.fn((path: string) => {
    const [status, body] = routes[path] ?? [404, { error: 'not found' }];
    return Promise.resolve(new Response(JSON.stringify(body), { status }));
  });
  vi.stubGlobal('fetch', fetch);
  return fetch;
}

function renderAt(path: string) {
  const history = createMemoryHistory({ initialEntries: [`/ui${path}`] });
  render(<App queryClient={createQueryClient()} history={history} />);
  return history;
}

const operator = {
  '/v1/whoami': [200, whoamiOperator],
  '/v1/registry': [200, registry],
} as const;

describe('App', () => {
  it('shows what needs attention on the overview', async () => {
    broker(operator);
    renderAt('/');
    expect(await screen.findByRole('heading', { name: 'Overview' })).toBeInTheDocument();
    const list = screen.getByRole('list');
    expect(within(list).getByText('CI client: no handle issued')).toBeInTheDocument();
    expect(within(list).getAllByText(/rotate_by 2027-06-01 has passed/)).toHaveLength(2);
  });

  it('filters clients through the URL search', async () => {
    broker(operator);
    const history = renderAt('/clients?kind=operator');
    expect(await screen.findByRole('link', { name: 'loup' })).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'oh-my-pi' })).not.toBeInTheDocument();

    await userEvent.selectOptions(screen.getByLabelText('Kind'), '');
    await userEvent.type(screen.getByLabelText('Filter clients'), 'homebrew');
    expect(await screen.findByRole('link', { name: 'oh-my-pi' })).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'loup' })).not.toBeInTheDocument();
    expect(history.location.search).toContain('q=homebrew');
  });

  it('ignores an invalid search parameter', async () => {
    broker(operator);
    renderAt('/clients?kind=bogus');
    expect(await screen.findByRole('link', { name: 'oh-my-pi' })).toBeInTheDocument();
  });

  it('shows a client and what it may obtain', async () => {
    broker(operator);
    renderAt('/clients/sherpas-api:pr');
    expect(await screen.findByRole('heading', { name: 'sherpas-api:pr' })).toBeInTheDocument();
    expect(screen.getByText('sesame_client_pr')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'github-packages-read' })).toBeInTheDocument();
  });

  it("shows an operator's role and which grants it gives", async () => {
    broker({ '/v1/whoami': [200, whoamiOperator], '/v1/registry': [200, registryBreakGlass] });
    renderAt('/clients/anna');
    expect(await screen.findByRole('heading', { name: 'anna' })).toBeInTheDocument();
    expect(screen.getByText('role reader')).toBeInTheDocument();
    expect(screen.getAllByText('(from role)')).toHaveLength(1);
  });

  it('says so when a client does not exist', async () => {
    broker(operator);
    renderAt('/clients/ghost');
    expect(await screen.findByText(/No client named/)).toBeInTheDocument();
  });

  it('explains a refusal instead of loading the registry', async () => {
    const fetch = broker({ '/v1/whoami': [200, whoamiDenied] });
    renderAt('/secrets');
    expect(await screen.findByText('The broker refuses this caller')).toBeInTheDocument();
    expect(screen.getByText('login "denis" is not a registered operator')).toBeInTheDocument();
    expect(fetch).not.toHaveBeenCalledWith('/v1/registry', expect.anything());
  });

  it("shows the broker's error when the registry is refused", async () => {
    broker({
      '/v1/whoami': [200, whoamiOperator],
      '/v1/registry': [403, { error: 'only an operator may read the registry' }],
    });
    renderAt('/aws-roles');
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'only an operator may read the registry',
    );
  });
});
