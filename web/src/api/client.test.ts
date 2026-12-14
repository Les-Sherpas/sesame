import { describe, expect, it, vi } from 'vitest';
import { ApiError, ContractError, endpoints, request } from './client';
import whoamiOperator from './fixtures/whoami-operator.json';

function respond(status: number, body: string) {
  const fetch = vi.fn(() => Promise.resolve(new Response(body, { status })));
  vi.stubGlobal('fetch', fetch);
  return fetch;
}

describe('request', () => {
  it('parses a 200 body with the endpoint schema', async () => {
    const fetch = respond(200, JSON.stringify(whoamiOperator));
    await expect(request(endpoints.whoami)).resolves.toMatchObject({ status: 'admitted' });
    expect(fetch).toHaveBeenCalledWith('/v1/whoami', expect.objectContaining({ method: 'GET' }));
  });

  it("throws the broker's refusal reason", async () => {
    respond(403, '{"error":"only an operator may read the registry"}\n');
    const err = await request(endpoints.registry).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect(err).toMatchObject({ status: 403, message: 'only an operator may read the registry' });
  });

  it('reports a non-JSON error body by its status', async () => {
    respond(404, '404 page not found\n');
    await expect(request(endpoints.registry)).rejects.toMatchObject({
      status: 404,
      message: 'HTTP 404',
    });
  });

  it('refuses a 200 body that breaks the contract', async () => {
    respond(200, '{"addr":"x"}');
    await expect(request(endpoints.whoami)).rejects.toBeInstanceOf(ContractError);
  });
});
