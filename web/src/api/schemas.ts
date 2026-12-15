// Zod schemas of everything crossing the broker boundary. Inbound responses are parsed
// from `unknown` with strict objects: the UI ships inside the broker binary, so a field
// it does not know is a contract break, not a forward-compatible addition. The Go golden
// tests write web/src/api/fixtures, and contract.test.ts parses them with these schemas.
import { z } from 'zod';

/** RFC 3339 timestamp on the wire, Date in the app. */
const timestamp = z.codec(z.iso.datetime({ offset: true }), z.date(), {
  decode: (iso) => new Date(iso),
  encode: (date) => date.toISOString(),
});

/** Calendar day (YYYY-MM-DD, UTC), as the registry's rotate_by. */
const day = z.iso.date();

const name = z.string().min(1);

const permissionLevelSchema = z.enum(['read', 'write']);
const permissions = z.record(z.string().min(1), permissionLevelSchema);

/** The registry's wildcard: a grant on every repository, role or secret. */
export const WILDCARD = '*';

/**
 * Set on an operator's break_glass entries: granted only to a request signed by a step-up key.
 * from_role marks an entry the operator's role gives rather than its own registry entry.
 */
const breakGlass = {
  break_glass: z.literal(true).optional(),
  from_role: z.literal(true).optional(),
};

/** An operator's preset of grants: reader, user (the daily scope) or admin (user plus break-glass). */
const operatorRoleSchema = z.enum(['reader', 'user', 'admin']);
export type OperatorRole = z.output<typeof operatorRoleSchema>;

const grantSchema = z.discriminatedUnion('type', [
  z.strictObject({ type: z.literal('github'), repo: name, permissions, ...breakGlass }),
  z.strictObject({ type: z.literal('aws'), role: name, ...breakGlass }),
  z.strictObject({ type: z.literal('static'), name, ...breakGlass }),
  // The broker signs apt Release files of these suites with the gpg-key static secret `name`.
  z.strictObject({
    type: z.literal('apt_sign'),
    name,
    suites: z.array(name).min(1),
    ...breakGlass,
  }),
]);
export type Grant = z.output<typeof grantSchema>;

/** One identity a workload proves on the public listener. */
const federationSchema = z.discriminatedUnion('type', [
  z.strictObject({
    type: z.literal('oidc'),
    issuer: name,
    subject: name,
    claims: z.record(name, name).optional(),
    workflow: name.optional(),
  }),
  z.strictObject({ type: z.literal('aws'), role_arn: name }),
  z.strictObject({ type: z.literal('key'), public_key: name }),
]);
export type Federation = z.output<typeof federationSchema>;

export const clientKindSchema = z.enum(['ci-repo', 'ci-repo-pr', 'operator', 'workload']);
export type ClientKind = z.output<typeof clientKindSchema>;

const clientBase = { name, owner: z.string().min(1).optional(), allow: z.array(grantSchema) };

/**
 * An operator is a person on the tailnet; a CI client is a repository's broker handle; a
 * workload proves itself on the public listener.
 */
const clientSchema = z.discriminatedUnion('kind', [
  z.strictObject({
    ...clientBase,
    kind: z.literal('operator'),
    headscale_login: name,
    role: operatorRoleSchema.optional(),
    // The devices the operator is pinned to ("nodekey:<hex>"); empty means refused everywhere.
    node_keys: z.array(name).optional(),
    // SHA256 fingerprints of the hardware-held keys that unlock break_glass.
    step_up_keys: z.array(name).optional(),
  }),
  z.strictObject({
    ...clientBase,
    kind: z.enum(['ci-repo', 'ci-repo-pr']),
    handle_events: z.array(name).min(1),
    handle_loaded: z.boolean(),
  }),
  z.strictObject({
    ...clientBase,
    kind: z.literal('workload'),
    federation: z.array(federationSchema).min(1),
  }),
]);
export type Client = z.output<typeof clientSchema>;

const staticSecretSchema = z.strictObject({
  name,
  // The registry does not require kind, owner or scopes of a static secret: the broker
  // sends "" and [] for what is missing, and the UI must still render it.
  kind: z.string(),
  scopes: z.array(z.string()),
  owner: z.string(),
  rotate_by: day,
  breached: z.boolean(),
  loaded: z.boolean(),
  rotated_at: timestamp.optional(),
});

const awsRoleSchema = z.strictObject({
  name,
  max_session_seconds: z.int().min(900).max(3600),
});

const registeredSchema = z.strictObject({
  name,
  kind: name,
  material: name,
  rotate_by: day,
  breached: z.boolean(),
});

/** GET /v1/registry: what the broker holds, never a credential. */
export const registrySchema = z.strictObject({
  generated_at: timestamp,
  snapshot: z.string(),
  app_key_loaded: z.boolean(),
  aws_key_loaded: z.boolean(),
  app_permissions: permissions,
  clients: z.array(clientSchema),
  static_secrets: z.array(staticSecretSchema),
  aws_roles: z.array(awsRoleSchema),
  registered: z.array(registeredSchema),
});
export type Registry = z.output<typeof registrySchema>;

const peer = {
  addr: z.string(),
  node: z.string(),
  node_key: z.string().optional(),
  // A person's node has no tags: Go encodes the nil slice as null.
  tags: z
    .array(name)
    .nullable()
    .transform((tags) => tags ?? []),
  login: z.string(),
};

/** GET /v1/whoami: how the broker sees the caller, and why it would refuse it. */
export const whoamiSchema = z
  .union([z.strictObject({ ...peer, client: name }), z.strictObject({ ...peer, denied: name })])
  .transform(({ addr, node, node_key, tags, login, ...verdict }) => {
    const self = { addr, node, node_key, tags, login };
    return 'client' in verdict
      ? { status: 'admitted' as const, self, client: verdict.client }
      : { status: 'denied' as const, self, reason: verdict.denied };
  });
export type WhoAmI = z.output<typeof whoamiSchema>;

/** Every refusal the broker writes: {"error": "<reason>"}. */
export const apiErrorSchema = z.strictObject({ error: name });

/** Search parameters of the clients page, parsed from the URL. Bad values fall back. */
export const clientsSearchSchema = z.object({
  q: z.string().trim().max(200).optional().catch(undefined),
  kind: clientKindSchema.optional().catch(undefined),
});
