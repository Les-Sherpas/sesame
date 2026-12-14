import { useSuspenseQuery } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { registryQuery } from '../api/queries';
import { Badge, Card, Empty, Loaded, PageHeader, Section, Time } from '../components/ui';
import { attention, type Attention } from '../domain';

function Stat({
  label,
  value,
  to,
}: {
  label: string;
  value: number;
  to: '/clients' | '/secrets' | '/aws-roles';
}) {
  return (
    <Link to={to} className="block">
      <Card>
        <div className="text-3xl font-semibold tabular-nums">{value}</div>
        <div className="text-sm text-zinc-500 dark:text-zinc-400">{label}</div>
      </Card>
    </Link>
  );
}

function AttentionItem({ item }: { item: Attention }) {
  const label = <span className="font-mono text-sm font-medium">{item.label}</span>;
  return (
    <li className="flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-2.5">
      <Badge tone="bad">action</Badge>
      {item.where === 'client' ? (
        <Link to="/clients/$name" params={{ name: item.label }} className="hover:underline">
          {label}
        </Link>
      ) : item.where === 'secrets' ? (
        <Link to="/secrets" hash={item.label} className="hover:underline">
          {label}
        </Link>
      ) : (
        label
      )}
      <span className="text-sm text-zinc-600 dark:text-zinc-400">{item.detail}</span>
    </li>
  );
}

export function OverviewPage() {
  const { data: reg } = useSuspenseQuery(registryQuery);
  const items = attention(reg);
  const operators = reg.clients.filter((c) => c.kind === 'operator').length;
  return (
    <>
      <PageHeader title="Overview">
        <p className="text-sm text-zinc-500 dark:text-zinc-400">
          snapshot <span className="font-mono">{reg.snapshot}</span> · as of{' '}
          <Time date={reg.generated_at} />
        </p>
      </PageHeader>

      <div className="mb-8 grid grid-cols-2 gap-4 md:grid-cols-4">
        <Stat
          label={`clients, ${operators} operator${operators === 1 ? '' : 's'}`}
          value={reg.clients.length}
          to="/clients"
        />
        <Stat label="static secrets" value={reg.static_secrets.length} to="/secrets" />
        <Stat label="registered credentials" value={reg.registered.length} to="/secrets" />
        <Stat label="AWS roles" value={reg.aws_roles.length} to="/aws-roles" />
      </div>

      <Section title="Needs attention">
        {items.length === 0 ? (
          <Empty>Nothing: every key and handle is loaded and no rotation is overdue.</Empty>
        ) : (
          <ul className="divide-y divide-zinc-100 rounded-xl border border-zinc-200 bg-white dark:divide-zinc-800 dark:border-zinc-800 dark:bg-zinc-900">
            {items.map((item) => (
              <AttentionItem key={`${item.where}/${item.label}/${item.detail}`} item={item} />
            ))}
          </ul>
        )}
      </Section>

      <Section title="Root material">
        <div className="grid gap-4 md:grid-cols-2">
          <Card>
            <div className="mb-1 flex items-center justify-between">
              <span className="font-medium">GitHub App key</span>
              <Loaded loaded={reg.app_key_loaded} />
            </div>
            <p className="mb-2 text-sm text-zinc-500 dark:text-zinc-400">
              The ceiling of every GitHub token the broker mints:
            </p>
            <div className="flex flex-wrap gap-1">
              {Object.entries(reg.app_permissions)
                .sort(([a], [b]) => a.localeCompare(b))
                .map(([perm, level]) => (
                  <Badge key={perm} tone={level === 'write' ? 'warn' : 'neutral'}>
                    {perm}={level}
                  </Badge>
                ))}
            </div>
          </Card>
          <Card>
            <div className="mb-1 flex items-center justify-between">
              <span className="font-medium">AWS key</span>
              <Loaded loaded={reg.aws_key_loaded} />
            </div>
            <p className="text-sm text-zinc-500 dark:text-zinc-400">
              The broker&apos;s IAM user, which assumes the <code>/sesame/</code> roles.
            </p>
          </Card>
        </div>
      </Section>
    </>
  );
}
