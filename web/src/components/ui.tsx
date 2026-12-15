import { Link } from '@tanstack/react-router';
import type { ReactNode } from 'react';
import { WILDCARD, type ClientKind, type Grant, type OperatorRole } from '../api/schemas';
import { formatPermissions, rotation } from '../domain';

type Tone = 'neutral' | 'good' | 'warn' | 'bad' | 'info';

const tones: Record<Tone, string> = {
  neutral:
    'bg-zinc-100 text-zinc-700 ring-zinc-200 dark:bg-zinc-800 dark:text-zinc-300 dark:ring-zinc-700',
  good: 'bg-emerald-50 text-emerald-800 ring-emerald-200 dark:bg-emerald-950 dark:text-emerald-300 dark:ring-emerald-900',
  warn: 'bg-amber-50 text-amber-800 ring-amber-200 dark:bg-amber-950 dark:text-amber-300 dark:ring-amber-900',
  bad: 'bg-red-50 text-red-800 ring-red-200 dark:bg-red-950 dark:text-red-300 dark:ring-red-900',
  info: 'bg-sky-50 text-sky-800 ring-sky-200 dark:bg-sky-950 dark:text-sky-300 dark:ring-sky-900',
};

export function Badge({ tone = 'neutral', children }: { tone?: Tone; children: ReactNode }) {
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-md px-1.5 py-0.5 text-xs font-medium whitespace-nowrap ring-1 ring-inset ${tones[tone]}`}
    >
      {children}
    </span>
  );
}

export function PageHeader({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <header className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
      {children}
    </header>
  );
}

export function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="mb-8">
      <h2 className="mb-3 text-sm font-semibold tracking-wide text-zinc-500 uppercase dark:text-zinc-400">
        {title}
      </h2>
      {children}
    </section>
  );
}

export function Card({ children }: { children: ReactNode }) {
  return (
    <div className="rounded-xl border border-zinc-200 bg-white p-4 shadow-xs dark:border-zinc-800 dark:bg-zinc-900">
      {children}
    </div>
  );
}

/** A table whose header row is `columns`; children are its <tr> rows. */
export function Table({ columns, children }: { columns: readonly string[]; children: ReactNode }) {
  return (
    <div className="overflow-x-auto rounded-xl border border-zinc-200 bg-white shadow-xs dark:border-zinc-800 dark:bg-zinc-900">
      <table className="w-full text-left text-sm">
        <thead className="border-b border-zinc-200 text-xs text-zinc-500 uppercase dark:border-zinc-800 dark:text-zinc-400">
          <tr>
            {columns.map((c) => (
              <th key={c} scope="col" className="px-4 py-2.5 font-medium">
                {c}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800">{children}</tbody>
      </table>
    </div>
  );
}

export function Td({ children, mono = false }: { children: ReactNode; mono?: boolean }) {
  return <td className={`px-4 py-2.5 align-top ${mono ? 'font-mono text-xs' : ''}`}>{children}</td>;
}

export function Empty({ children }: { children: ReactNode }) {
  return <p className="text-sm text-zinc-500 dark:text-zinc-400">{children}</p>;
}

const kindLabels: Record<ClientKind, { label: string; tone: Tone }> = {
  'ci-repo': { label: 'CI', tone: 'info' },
  'ci-repo-pr': { label: 'CI pull request', tone: 'warn' },
  operator: { label: 'operator', tone: 'good' },
  workload: { label: 'workload', tone: 'neutral' },
};

export function KindBadge({ kind }: { kind: ClientKind }) {
  const { label, tone } = kindLabels[kind];
  return <Badge tone={tone}>{label}</Badge>;
}

const roleTones: Record<OperatorRole, Tone> = { reader: 'neutral', user: 'info', admin: 'warn' };

/** An operator's role; an operator without one holds only the grants its entry lists. */
export function RoleBadge({ role }: { role: OperatorRole | undefined }) {
  return role ? <Badge tone={roleTones[role]}>role {role}</Badge> : null;
}

export function RotationBadge({
  rotateBy,
  breached,
  now,
}: {
  rotateBy: string;
  breached: boolean;
  now: Date;
}) {
  const r = rotation(rotateBy, breached, now);
  switch (r.status) {
    case 'breached':
      return <Badge tone="bad">overdue by {-r.days} d</Badge>;
    case 'due':
      return <Badge tone="warn">due in {r.days} d</Badge>;
    case 'ok':
      return <Badge tone="good">{r.days} d left</Badge>;
  }
}

export function Loaded({ loaded, missing = 'not loaded' }: { loaded: boolean; missing?: string }) {
  return loaded ? <Badge tone="good">loaded</Badge> : <Badge tone="bad">{missing}</Badge>;
}

const linkClass = 'font-medium text-sky-700 hover:underline dark:text-sky-400';

export function ClientLink({ name }: { name: string }) {
  return (
    <Link to="/clients/$name" params={{ name }} className={linkClass}>
      {name}
    </Link>
  );
}

/** One allow entry, linking to the secret or role it reaches; break_glass entries are marked. */
export function GrantView({ grant }: { grant: Grant }) {
  return (
    <span>
      {grant.break_glass ? (
        <>
          <Badge tone="warn">break-glass</Badge>{' '}
        </>
      ) : null}
      <GrantTarget grant={grant} />
      {grant.from_role ? (
        <span className="text-xs text-zinc-500 dark:text-zinc-400"> (from role)</span>
      ) : null}
    </span>
  );
}

function GrantTarget({ grant }: { grant: Grant }) {
  switch (grant.type) {
    case 'github':
      return (
        <span>
          <Badge>github</Badge>{' '}
          <span className="font-mono text-xs">
            {grant.repo === WILDCARD ? 'every repository' : grant.repo}
          </span>{' '}
          <span className="text-zinc-500 dark:text-zinc-400">
            {formatPermissions(grant.permissions)}
          </span>
        </span>
      );
    case 'aws':
      return (
        <span>
          <Badge>aws</Badge>{' '}
          <Link to="/aws-roles" hash={grant.role} className={`font-mono text-xs ${linkClass}`}>
            {grant.role === WILDCARD ? 'every role' : grant.role}
          </Link>
        </span>
      );
    case 'static':
      return (
        <span>
          <Badge>static</Badge>{' '}
          <Link to="/secrets" hash={grant.name} className={`font-mono text-xs ${linkClass}`}>
            {grant.name === WILDCARD ? 'every secret' : grant.name}
          </Link>
        </span>
      );
    case 'apt_sign':
      return (
        <span>
          <Badge>apt sign</Badge>{' '}
          <Link to="/secrets" hash={grant.name} className={`font-mono text-xs ${linkClass}`}>
            {grant.name === WILDCARD ? 'every key' : grant.name}
          </Link>{' '}
          <span className="text-zinc-500 dark:text-zinc-400">
            {grant.suites.includes(WILDCARD) ? 'every suite' : grant.suites.join(', ')}
          </span>
        </span>
      );
  }
}

const dateTime = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' });

export function Time({ date }: { date: Date }) {
  return <time dateTime={date.toISOString()}>{dateTime.format(date)}</time>;
}
