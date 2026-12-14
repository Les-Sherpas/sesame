import { useSuspenseQuery } from '@tanstack/react-query';
import { getRouteApi } from '@tanstack/react-router';
import { registryQuery } from '../api/queries';
import { clientKindSchema } from '../api/schemas';
import {
  ClientLink,
  Empty,
  GrantView,
  KindBadge,
  Loaded,
  PageHeader,
  Table,
  Td,
} from '../components/ui';
import { matchesSearch } from '../domain';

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
        <Table columns={['Client', 'Kind', 'Events / login', 'Handle', 'Grants']}>
          {clients.map((c) => (
            <tr key={c.name}>
              <Td>
                <ClientLink name={c.name} />
              </Td>
              <Td>
                <KindBadge kind={c.kind} />
              </Td>
              <Td mono>{c.kind === 'operator' ? c.headscale_login : c.handle_events.join(', ')}</Td>
              <Td>
                {c.kind === 'operator' ? (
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
