import { useSuspenseQuery } from '@tanstack/react-query';
import { getRouteApi } from '@tanstack/react-router';
import { registryQuery } from '../api/queries';
import { clientKindSchema, type Client } from '../api/schemas';
import {
  ClientLink,
  Empty,
  GrantView,
  KindBadge,
  Loaded,
  PageHeader,
  RoleBadge,
  Table,
  Td,
} from '../components/ui';
import { federationLabel, matchesSearch } from '../domain';

/** How the client is known: its handle's events, its login, or its identities. */
function who(c: Client): string {
  switch (c.kind) {
    case 'operator':
      return c.headscale_login;
    case 'workload':
      return c.federation.map(federationLabel).join('; ');
    case 'ci-repo':
    case 'ci-repo-pr':
      return c.handle_events.join(', ');
  }
}

const route = getRouteApi('/clients');

const field =
  'rounded-md border border-zinc-300 bg-white px-3 py-1.5 text-sm dark:border-zinc-700 dark:bg-zinc-900';

export function ClientsPage() {
  const { data: reg } = useSuspenseQuery(registryQuery);
  const search = route.useSearch();
  const navigate = route.useNavigate();
  const clients = reg.clients.filter(
    (c) => (!search.kind || c.kind === search.kind) && matchesSearch(c, search.q),
  );

  return (
    <>
      <PageHeader title="Clients">
        <form
          role="search"
          className="flex gap-2"
          onSubmit={(e) => {
            e.preventDefault();
          }}
        >
          <input
            type="search"
            aria-label="Filter clients"
            placeholder="name, owner, repo, secret…"
            className={`${field} w-64`}
            value={search.q ?? ''}
            onChange={(e) =>
              void navigate({
                search: (prev) => ({ ...prev, q: e.target.value || undefined }),
                replace: true,
              })
            }
          />
          <select
            aria-label="Kind"
            className={field}
            value={search.kind ?? ''}
            onChange={(e) => {
              const kind = clientKindSchema.safeParse(e.target.value);
              void navigate({
                search: (prev) => ({ ...prev, kind: kind.success ? kind.data : undefined }),
                replace: true,
              });
            }}
          >
            <option value="">every kind</option>
            {clientKindSchema.options.map((k) => (
              <option key={k} value={k}>
                {k}
              </option>
            ))}
          </select>
        </form>
      </PageHeader>

      {clients.length === 0 ? (
        <Empty>No client matches.</Empty>
      ) : (
        <Table columns={['Client', 'Kind', 'Events / login / identity', 'Handle', 'Grants']}>
          {clients.map((c) => (
            <tr key={c.name}>
              <Td>
                <ClientLink name={c.name} />
              </Td>
              <Td>
                <span className="flex flex-wrap gap-1">
                  <KindBadge kind={c.kind} />
                  {c.kind === 'operator' ? <RoleBadge role={c.role} /> : null}
                </span>
              </Td>
              <Td mono>{who(c)}</Td>
              <Td>
                {c.kind === 'operator' || c.kind === 'workload' ? (
                  <span className="text-zinc-400">—</span>
                ) : (
                  <Loaded loaded={c.handle_loaded} missing="none issued" />
                )}
              </Td>
              <Td>
                <ul className="space-y-1">
                  {c.allow.map((g, i) => (
                    <li key={i}>
                      <GrantView grant={g} />
                    </li>
                  ))}
                </ul>
              </Td>
            </tr>
          ))}
        </Table>
      )}
    </>
  );
}
