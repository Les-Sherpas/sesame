import { useSuspenseQuery } from '@tanstack/react-query';
import { getRouteApi, Link } from '@tanstack/react-router';
import { registryQuery } from '../api/queries';
import type { Client } from '../api/schemas';
import { federationLabel } from '../domain';
import {
  Badge,
  Card,
  Empty,
  GrantView,
  KindBadge,
  Loaded,
  PageHeader,
  RoleBadge,
  Section,
} from '../components/ui';

const route = getRouteApi('/clients/$name');

export function ClientPage() {
  const { name } = route.useParams();
  const { data: reg } = useSuspenseQuery(registryQuery);
  const client = reg.clients.find((c) => c.name === name);

  if (!client) {
    return (
      <Card>
        <p className="text-sm">
          No client named <span className="font-mono">{name}</span> in the registry.{' '}
          <Link to="/clients" className="text-sky-700 hover:underline dark:text-sky-400">
            Every client
          </Link>
        </p>
      </Card>
    );
  }

  return (
    <>
      <PageHeader title={client.name}>
        <span className="flex gap-1">
          <KindBadge kind={client.kind} />
          {client.kind === 'operator' ? <RoleBadge role={client.role} /> : null}
        </span>
      </PageHeader>

      <Section title="Identity">
        <Card>
          <dl className="grid grid-cols-[max-content_1fr] gap-x-8 gap-y-2 text-sm">
            <dt className="text-zinc-500">owner</dt>
            <dd>{client.owner ?? '—'}</dd>
            <KindDetails client={client} />
          </dl>
        </Card>
      </Section>

      <Section title="May obtain">
        {client.allow.length === 0 ? (
          <Empty>Nothing: this client has no grant.</Empty>
        ) : (
          <Card>
            <ul className="space-y-2 text-sm">
              {client.allow.map((g, i) => (
                <li key={i}>
                  <GrantView grant={g} />
                </li>
              ))}
            </ul>
          </Card>
        )}
      </Section>
    </>
  );
}

// KindDetails is the part of the identity card each kind of client has on its own.
function KindDetails({ client }: { client: Client }) {
  switch (client.kind) {
    case 'operator':
      return (
        <>
          <dt className="text-zinc-500">Headscale login</dt>
          <dd className="font-mono">{client.headscale_login}</dd>
          <dt className="text-zinc-500">role</dt>
          <dd>{client.role ?? 'none: only the grants listed below'}</dd>
          <dt className="text-zinc-500">pinned devices</dt>
          <dd>
            {client.node_keys?.length ? (
              <ul className="space-y-1">
                {client.node_keys.map((k) => (
                  <li key={k} className="font-mono text-xs break-all">
                    {k}
                  </li>
                ))}
              </ul>
            ) : (
              <Badge tone="bad">none: the broker refuses this operator</Badge>
            )}
          </dd>
          <dt className="text-zinc-500">step-up keys</dt>
          <dd>
            {client.step_up_keys?.length ? (
              <ul className="space-y-1">
                {client.step_up_keys.map((k) => (
                  <li key={k} className="font-mono text-xs break-all">
                    {k}
                  </li>
                ))}
              </ul>
            ) : (
              '—'
            )}
          </dd>
        </>
      );
    case 'workload':
      return (
        <>
          <dt className="text-zinc-500">proves itself with</dt>
          <dd>
            <ul className="space-y-1">
              {client.federation.map((f, i) => (
                // Two entries may render the same label; the registry's order is stable.
                <li key={i} className="font-mono text-xs break-all">
                  {federationLabel(f)}
                </li>
              ))}
            </ul>
          </dd>
          <dt className="text-zinc-500">served on</dt>
          <dd>the public listener only</dd>
        </>
      );
    case 'ci-repo':
    case 'ci-repo-pr':
      return (
        <>
          <dt className="text-zinc-500">handle</dt>
          <dd>
            <Loaded loaded={client.handle_loaded} missing="none issued" />
          </dd>
          <dt className="text-zinc-500">Woodpecker secret</dt>
          <dd className="font-mono">
            {client.kind === 'ci-repo-pr' ? 'sesame_client_pr' : 'sesame_client'}
          </dd>
          <dt className="text-zinc-500">events</dt>
          <dd className="flex flex-wrap gap-1">
            {client.handle_events.map((e) => (
              <Badge key={e}>{e}</Badge>
            ))}
          </dd>
        </>
      );
  }
}
