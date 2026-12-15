// The broker's Go tests write these fixtures from real handler output
// (internal/server/registry_view_test.go); parsing them here proves both sides agree.
import { describe, expect, it } from 'vitest';
import registry from './fixtures/registry.json';
import registryBreakGlass from './fixtures/registry-break-glass.json';
import registryDenied from './fixtures/registry-denied.json';
import whoamiDenied from './fixtures/whoami-denied.json';
import whoamiOperator from './fixtures/whoami-operator.json';
import { apiErrorSchema, registrySchema, whoamiSchema } from './schemas';

describe('broker contract', () => {
  it('parses GET /v1/registry', () => {
    const reg = registrySchema.parse(registry);
    expect(reg.generated_at).toEqual(new Date('2027-06-15T09:30:00Z'));
    expect(reg.clients.map((c) => c.kind)).toEqual([
      'ci-repo',
      'ci-repo',
      'ci-repo',
      'ci-repo-pr',
      'operator',
      'workload',
    ]);
    const operator = reg.clients.find((c) => c.kind === 'operator');
    expect(operator).toMatchObject({ name: 'loup', headscale_login: 'loup' });
    expect(reg.static_secrets.find((s) => s.name === 'macos-signing-p12')?.rotated_at).toEqual(
      new Date('2026-12-12T10:00:00Z'),
    );
  });

  it("parses an operator's role and marks the grants it gives", () => {
    const reg = registrySchema.parse(registryBreakGlass);
    const anna = reg.clients.find((c) => c.name === 'anna');
    expect(anna).toMatchObject({ kind: 'operator', role: 'reader' });
    expect(anna?.allow.map((g) => g.from_role ?? false)).toEqual([true, false]);
  });

  it('parses apt_sign grants, break_glass entries and step-up fingerprints', () => {
    const reg = registrySchema.parse(registryBreakGlass);
    const mimic = reg.clients.find((c) => c.name === 'mimic');
    expect(mimic?.allow[0]).toEqual({
      type: 'apt_sign',
      name: 'apt-signing-key',
      suites: ['mimic'],
    });
    const operator = reg.clients.find((c) => c.kind === 'operator');
    expect(operator).toMatchObject({
      step_up_keys: ['SHA256:4Fd3bwAMeDippXQWBFd6Da+MPQl5Fa4AeaEzrPNYrZk'],
    });
    expect(operator?.allow.filter((g) => g.break_glass)).toHaveLength(3);
  });

  it('parses a refusal', () => {
    expect(apiErrorSchema.parse(registryDenied).error).toMatch(/only an operator/);
  });

  it('parses GET /v1/whoami, admitted and denied, with Go null tags', () => {
    expect(whoamiSchema.parse(whoamiOperator)).toEqual({
      status: 'admitted',
      client: 'loup',
      self: {
        addr: '100.64.0.20:40000',
        node: 'loup-laptop.',
        node_key: 'nodekey:41a2aef0edb2533d56636dd40a3d2c1f8c5f52eb9f98d68d5a09e25f28dc3122',
        tags: [],
        login: 'loup',
      },
    });
    expect(whoamiSchema.parse(whoamiDenied)).toMatchObject({
      status: 'denied',
      reason: 'login "denis" is not a registered operator',
    });
  });

  it('rejects a field the UI does not know', () => {
    expect(registrySchema.safeParse({ ...registry, surprise: 1 }).success).toBe(false);
  });

  it('rejects a CI client without its handle fields', () => {
    const broken = Object.fromEntries(
      Object.entries(registry.clients[0] ?? {}).filter(([key]) => key !== 'handle_loaded'),
    );
    expect(registrySchema.safeParse({ ...registry, clients: [broken] }).success).toBe(false);
  });

  it('accepts a static secret the registry lets through without kind, owner or scopes', () => {
    const bare = { ...registry.static_secrets[0], kind: '', owner: '', scopes: [] };
    expect(registrySchema.safeParse({ ...registry, static_secrets: [bare] }).success).toBe(true);
  });

  it('round-trips timestamps through the codec', () => {
    const reg = registrySchema.parse(registry);
    expect(registrySchema.encode(reg).generated_at).toBe('2027-06-15T09:30:00.000Z');
  });
});
