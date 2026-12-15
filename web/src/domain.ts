import { WILDCARD, type Client, type Federation, type Grant, type Registry } from './api/schemas';

/** Days before rotate_by from which an entry is shown as due. */
const DUE_WITHIN_DAYS = 30;

export type Rotation =
  | { readonly status: 'breached'; readonly days: number }
  | { readonly status: 'due'; readonly days: number }
  | { readonly status: 'ok'; readonly days: number };

const DAY_MS = 86_400_000;

/**
 * Where a rotate_by day stands at `now`. The broker's `breached` is authoritative (it
 * drives the rotate_by_breach alert); `days` counts whole UTC days left, negative once over.
 */
export function rotation(rotateBy: string, breached: boolean, now: Date): Rotation {
  const today = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
  const days = Math.round((Date.parse(`${rotateBy}T00:00:00Z`) - today) / DAY_MS);
  if (breached) return { status: 'breached', days };
  return { status: days <= DUE_WITHIN_DAYS ? 'due' : 'ok', days };
}

/** Clients whose allow list reaches the static secret `name`, wildcards included. */
export function clientsWithStatic(clients: readonly Client[], name: string): Client[] {
  return clients.filter((c) =>
    c.allow.some((g) => g.type === 'static' && (g.name === name || g.name === WILDCARD)),
  );
}

/** Clients that may assume the AWS role `role`, wildcards included. */
export function clientsWithRole(clients: readonly Client[], role: string): Client[] {
  return clients.filter((c) =>
    c.allow.some((g) => g.type === 'aws' && (g.role === role || g.role === WILDCARD)),
  );
}

function grantTarget(g: Grant): string {
  switch (g.type) {
    case 'github':
      return g.repo;
    case 'aws':
      return g.role;
    case 'static':
    case 'apt_sign':
      return g.name;
  }
}

/** "contents=write, statuses=read", sorted by permission. */
export function formatPermissions(perms: Readonly<Record<string, string>>): string {
  return Object.entries(perms)
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([perm, level]) => `${perm}=${level}`)
    .join(', ');
}

/** One line per identity: "<issuer> <subject> (claim=value, …)", "aws <arn>", "key <public key>". */
export function federationLabel(f: Federation): string {
  switch (f.type) {
    case 'oidc': {
      const claims = Object.entries(f.claims ?? {})
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([k, v]) => `${k}=${v}`);
      const workflow = f.workflow ? ` workflow ${f.workflow}` : '';
      return `${f.issuer} ${f.subject}${claims.length ? ` (${claims.join(', ')})` : ''}${workflow}`;
    }
    case 'aws':
      return `aws ${f.role_arn}`;
    case 'key':
      return `key ${f.public_key}`;
  }
}

export function matchesSearch(c: Client, q: string | undefined): boolean {
  if (!q) return true;
  const needle = q.toLowerCase();
  const haystack = [
    c.name,
    c.owner ?? '',
    c.kind === 'operator' ? c.headscale_login : '',
    ...(c.kind === 'workload' ? c.federation.map(federationLabel) : []),
    ...c.allow.map(grantTarget),
  ];
  return haystack.some((s) => s.toLowerCase().includes(needle));
}

/** Where an attention item is fixed: the material status, the secrets page, or the client named by `label`. */
export interface Attention {
  readonly where: 'material' | 'secrets' | 'client';
  readonly label: string;
  readonly detail: string;
}

/** Everything an operator should act on, worst first. */
export function attention(reg: Registry): Attention[] {
  const out: Attention[] = [];
  if (!reg.app_key_loaded)
    out.push({
      where: 'material',
      label: 'GitHub App key',
      detail: 'not loaded: no token can be minted',
    });
  if (!reg.aws_key_loaded)
    out.push({ where: 'material', label: 'AWS key', detail: 'not loaded: no role can be assumed' });
  const entries = [
    ...reg.static_secrets.map((s) => ({ ...s, what: 'static secret' })),
    ...reg.registered.map((r) => ({ ...r, what: 'registered credential' })),
  ];
  for (const e of entries) {
    if (rotation(e.rotate_by, e.breached, reg.generated_at).status === 'breached')
      out.push({
        where: 'secrets',
        label: e.name,
        detail: `${e.what}: rotate_by ${e.rotate_by} has passed`,
      });
  }
  for (const s of reg.static_secrets) {
    if (!s.loaded)
      out.push({ where: 'secrets', label: s.name, detail: 'static secret: no value loaded' });
  }
  for (const c of reg.clients) {
    if ((c.kind === 'ci-repo' || c.kind === 'ci-repo-pr') && !c.handle_loaded)
      out.push({ where: 'client', label: c.name, detail: 'CI client: no handle issued' });
  }
  return out;
}
