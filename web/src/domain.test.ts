import { describe, expect, it } from 'vitest';
import registry from './api/fixtures/registry.json';
import { registrySchema } from './api/schemas';
import {
  attention,
  clientsWithRole,
  clientsWithStatic,
  federationLabel,
  matchesSearch,
  rotation,
} from './domain';

const reg = registrySchema.parse(registry);
const now = new Date('2027-06-15T23:59:00Z');

describe('rotation', () => {
  it('trusts the broker for a breach and counts UTC days', () => {
    expect(rotation('2027-06-01', true, now)).toEqual({ status: 'breached', days: -14 });
    expect(rotation('2027-06-15', false, now)).toEqual({ status: 'due', days: 0 });
    expect(rotation('2027-07-15', false, now)).toEqual({ status: 'due', days: 30 });
    expect(rotation('2027-07-16', false, now)).toEqual({ status: 'ok', days: 31 });
  });
});

describe('grants', () => {
  it('counts the operator wildcard as reaching every secret and role', () => {
    expect(clientsWithStatic(reg.clients, 'github-packages-read').map((c) => c.name)).toEqual([
      'sherpas-api',
      'sherpas-api:pr',
      'loup',
      'deploy-bot',
    ]);
    expect(clientsWithRole(reg.clients, 'ecr-push').map((c) => c.name)).toEqual(['loup']);
  });

  it('searches name, login and grant targets case-insensitively', () => {
    const names = (q: string) => reg.clients.filter((c) => matchesSearch(c, q)).map((c) => c.name);
    expect(names('HOMEBREW')).toEqual(['oh-my-pi']);
    expect(names('loup')).toHaveLength(6); // every client's owner is loup-peluso
    expect(names('apt-pub')).toEqual(['oh-my-pi']);
    expect(names('80389571')).toEqual(['deploy-bot']); // a workload's federation claims
  });
});

describe('federationLabel', () => {
  it('names each identity on one line, claims sorted', () => {
    expect(
      federationLabel({ type: 'oidc', issuer: 'gha', subject: 's', claims: { b: '2', a: '1' } }),
    ).toBe('gha s (a=1, b=2)');
    expect(
      federationLabel({
        type: 'oidc',
        issuer: 'gha',
        subject: 'repo:o/r:environment:release',
        workflow: '.github/workflows/release.yml',
      }),
    ).toBe('gha repo:o/r:environment:release workflow .github/workflows/release.yml');
    expect(federationLabel({ type: 'aws', role_arn: 'arn:aws:iam::1:role/r' })).toBe(
      'aws arn:aws:iam::1:role/r',
    );
    expect(federationLabel({ type: 'key', public_key: 'ed25519:x' })).toBe('key ed25519:x');
  });
});

describe('attention', () => {
  it('lists breaches, missing values and missing handles', () => {
    expect(attention(reg).map((a) => [a.where, a.label])).toEqual([
      ['secrets', 'github-packages-read'],
      ['secrets', 'github-packages-write'],
      ['secrets', 'github-packages-write'],
      ['client', 'sherpas-api'],
    ]);
  });

  it('puts unloaded root keys first', () => {
    const bare = { ...reg, app_key_loaded: false, aws_key_loaded: false };
    expect(
      attention(bare)
        .slice(0, 2)
        .map((a) => a.label),
    ).toEqual(['GitHub App key', 'AWS key']);
  });
});
