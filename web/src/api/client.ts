import { z } from 'zod';
import { apiErrorSchema, registrySchema, whoamiSchema } from './schemas';

/** One read-only broker route and the schema its 200 body must satisfy. */
interface Endpoint<S extends z.ZodType> {
  readonly method: 'GET';
  readonly path: `/v1/${string}`;
  readonly response: S;
}

export const endpoints = {
  whoami: { method: 'GET', path: '/v1/whoami', response: whoamiSchema },
  registry: { method: 'GET', path: '/v1/registry', response: registrySchema },
} as const satisfies Record<string, Endpoint<z.ZodType>>;

/** The broker answered with a refusal or an error status. */
export class ApiError extends Error {
  override readonly name = 'ApiError';
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

/** The broker answered 200 with a body this UI does not understand. */
export class ContractError extends Error {
  override readonly name = 'ContractError';

  constructor(path: string, cause: z.ZodError) {
    super(`${path}: unexpected response\n${z.prettifyError(cause)}`, { cause });
  }
}

function parseJSON(text: string): unknown {
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return undefined; // a non-JSON body: ServeMux's own 404/405, a proxy error page
  }
}

export async function request<S extends z.ZodType>(
  endpoint: Endpoint<S>,
  init: { signal?: AbortSignal } = {},
): Promise<z.output<S>> {
  const res = await fetch(endpoint.path, {
    method: endpoint.method,
    headers: { Accept: 'application/json' },
    credentials: 'same-origin',
    ...(init.signal ? { signal: init.signal } : {}),
  });
  const body = parseJSON(await res.text());
  if (!res.ok) {
    const refusal = apiErrorSchema.safeParse(body);
    throw new ApiError(
      res.status,
      refusal.success ? refusal.data.error : `HTTP ${res.status} ${res.statusText}`.trim(),
    );
  }
  const parsed = endpoint.response.safeParse(body);
  if (!parsed.success) throw new ContractError(endpoint.path, parsed.error);
  return parsed.data;
}
