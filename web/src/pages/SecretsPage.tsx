import { useSuspenseQuery } from '@tanstack/react-query';
import { registryQuery } from '../api/queries';
import {
  Badge,
  ClientLink,
  Empty,
  Loaded,
  PageHeader,
  RotationBadge,
  Section,
  Table,
  Td,
  Time,
} from '../components/ui';
import { clientsWithStatic } from '../domain';

export function SecretsPage() {
  const { data: reg } = useSuspenseQuery(registryQuery);
  const now = reg.generated_at;
  return (
    <>
      <PageHeader title="Secrets" />

      <Section title="Static secrets (custodied by the broker)">
        {reg.static_secrets.length === 0 ? (
          <Empty>None.</Empty>
        ) : (
          <Table columns={['Name', 'Kind', 'Scopes', 'Owner', 'Value', 'Rotate by', 'Clients']}>
            {reg.static_secrets.map((s) => (
              <tr key={s.name} id={s.name} className="target:bg-amber-50 dark:target:bg-amber-950">
                <Td mono>{s.name}</Td>
                <Td>{s.kind}</Td>
                <Td>
                  <div className="flex flex-wrap gap-1">
                    {s.scopes.length === 0 ? (
                      <span className="text-zinc-400">—</span>
                    ) : (
                      s.scopes.map((sc) => <Badge key={sc}>{sc}</Badge>)
                    )}
                  </div>
                </Td>
                <Td>{s.owner}</Td>
                <Td>
                  <Loaded loaded={s.loaded} />
                  {s.rotated_at && (
                    <div className="mt-1 text-xs text-zinc-500">
                      set <Time date={s.rotated_at} />
                    </div>
                  )}
                </Td>
                <Td>
                  <div className="font-mono text-xs">{s.rotate_by}</div>
                  <RotationBadge rotateBy={s.rotate_by} breached={s.breached} now={now} />
                </Td>
                <Td>
                  <ul className="space-y-0.5">
                    {clientsWithStatic(reg.clients, s.name).map((c) => (
                      <li key={c.name}>
                        <ClientLink name={c.name} />
                      </li>
                    ))}
                  </ul>
                </Td>
              </tr>
            ))}
          </Table>
        )}
      </Section>

      <Section title="Registered credentials (held elsewhere, tracked for rotation)">
        {reg.registered.length === 0 ? (
          <Empty>None.</Empty>
        ) : (
          <Table columns={['Name', 'Kind', 'Material', 'Rotate by']}>
            {reg.registered.map((r) => (
              <tr key={r.name} id={r.name} className="target:bg-amber-50 dark:target:bg-amber-950">
                <Td mono>{r.name}</Td>
                <Td>{r.kind}</Td>
                <Td>{r.material}</Td>
                <Td>
                  <div className="font-mono text-xs">{r.rotate_by}</div>
                  <RotationBadge rotateBy={r.rotate_by} breached={r.breached} now={now} />
                </Td>
              </tr>
            ))}
          </Table>
        )}
      </Section>
    </>
  );
}
