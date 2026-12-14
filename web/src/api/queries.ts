import { QueryClient, queryOptions } from '@tanstack/react-query';
import { ApiError, ContractError, endpoints, request } from './client';

export const whoamiQuery = queryOptions({
  queryKey: ['whoami'],
  queryFn: ({ signal }) => request(endpoints.whoami, { signal }),
  staleTime: 5 * 60_000,
});

export const registryQuery = queryOptions({
  queryKey: ['registry'],
  queryFn: ({ signal }) => request(endpoints.registry, { signal }),
  // The broker reloads its mounted files within seconds; a minute is fresh enough.
  staleTime: 30_000,
  refetchInterval: 60_000,
});

/** A refusal (4xx) or a contract break does not get better by asking again. */
function retry(failures: number, error: Error): boolean {
  if (error instanceof ContractError) return false;
  if (error instanceof ApiError && error.status < 500) return false;
  return failures < 2;
}

export function createQueryClient(): QueryClient {
  return new QueryClient({ defaultOptions: { queries: { retry } } });
}
