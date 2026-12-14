import { useSuspenseQuery } from '@tanstack/react-query';
import { Link, Outlet, useRouter, type ErrorComponentProps } from '@tanstack/react-router';
import { ApiError, ContractError } from '../api/client';
import { whoamiQuery } from '../api/queries';
import { Badge, Card } from '../components/ui';

const nav = [
  { to: '/', label: 'Overview' },
  { to: '/clients', label: 'Clients' },
  { to: '/secrets', label: 'Secrets' },
  { to: '/aws-roles', label: 'AWS roles' },
] as const;

function Shell({ children }: { children: React.ReactNode }) {
  const { data: whoami } = useSuspenseQuery(whoamiQuery);
  return (
    <div className="min-h-screen">
      <header className="border-b border-zinc-200 bg-white dark:border-zinc-800 dark:bg-zinc-900">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center gap-x-8 gap-y-2 px-6 py-3">
          <Link to="/" className="flex items-center gap-2 font-semibold">
            <img src={`${import.meta.env.BASE_URL}favicon.svg`} alt="" className="size-6" />
            Sesame
          </Link>
          <nav aria-label="Main" className="flex gap-1 text-sm">
            {nav.map((item) => (
              <Link
                key={item.to}
                to={item.to}
                activeOptions={{ exact: item.to === '/', includeSearch: false }}
                className="rounded-md px-3 py-1.5 text-zinc-600 hover:bg-zinc-100 dark:text-zinc-400 dark:hover:bg-zinc-800"
                activeProps={{
                  className: 'bg-zinc-100 text-zinc-900 dark:bg-zinc-800 dark:text-zinc-100',
                  'aria-current': 'page',
                }}
              >
                {item.label}
              </Link>
            ))}
          </nav>
          <div className="ml-auto flex items-center gap-2 text-sm text-zinc-500 dark:text-zinc-400">
            <span className="font-mono text-xs">{whoami.self.login || whoami.self.node}</span>
            {whoami.status === 'admitted' ? (
              <Badge tone="good">{whoami.client}</Badge>
            ) : (
              <Badge tone="bad">refused</Badge>
            )}
            <Badge>read-only</Badge>
          </div>
        </div>
      </header>
      <main className="mx-auto max-w-6xl px-6 py-8">{children}</main>
    </div>
  );
}

export function Layout() {
  const { data: whoami } = useSuspenseQuery(whoamiQuery);
  return (
    <Shell>
      {whoami.status === 'admitted' ? (
        <Outlet />
      ) : (
        <Card>
          <h1 className="mb-2 text-lg font-semibold">The broker refuses this caller</h1>
          <p className="mb-4 text-sm text-zinc-600 dark:text-zinc-400">{whoami.reason}</p>
          <dl className="grid grid-cols-[max-content_1fr] gap-x-6 gap-y-1 text-sm">
            <dt className="text-zinc-500">node</dt>
            <dd className="font-mono">{whoami.self.node}</dd>
            <dt className="text-zinc-500">login</dt>
            <dd className="font-mono">{whoami.self.login || '—'}</dd>
            <dt className="text-zinc-500">node key</dt>
            <dd className="font-mono text-xs break-all">{whoami.self.node_key ?? '—'}</dd>
            <dt className="text-zinc-500">tags</dt>
            <dd className="font-mono">{whoami.self.tags.join(', ') || '—'}</dd>
          </dl>
          <p className="mt-4 text-sm text-zinc-600 dark:text-zinc-400">
            An operator is registered in <code>machine-credentials.yaml</code> by their Headscale
            login.
          </p>
        </Card>
      )}
    </Shell>
  );
}

/** A failed load: the broker's refusal, a contract break or an unreachable broker. */
export function RouteError({ error }: ErrorComponentProps) {
  const router = useRouter();
  const title =
    error instanceof ApiError
      ? `The broker answered ${error.status}`
      : error instanceof ContractError
        ? 'The broker answered something this UI does not understand'
        : error instanceof TypeError
          ? 'The broker is unreachable'
          : 'Something went wrong';
  return (
    <div role="alert" className="mx-auto max-w-3xl p-8">
      <Card>
        <h1 className="mb-2 text-lg font-semibold">{title}</h1>
        <pre className="mb-4 overflow-x-auto text-xs whitespace-pre-wrap text-zinc-600 dark:text-zinc-400">
          {error instanceof Error ? error.message : String(error)}
        </pre>
        <button
          type="button"
          onClick={() => void router.invalidate()}
          className="rounded-md bg-zinc-900 px-3 py-1.5 text-sm text-white hover:bg-zinc-700 dark:bg-zinc-100 dark:text-zinc-900"
        >
          Retry
        </button>
      </Card>
    </div>
  );
}

export function NotFound() {
  return (
    <Card>
      <p className="text-sm">
        No such page.{' '}
        <Link to="/" className="text-sky-700 hover:underline dark:text-sky-400">
          Back to the overview
        </Link>
      </p>
    </Card>
  );
}
