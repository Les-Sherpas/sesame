import { useSuspenseQuery } from '@tanstack/react-query';
import { registryQuery } from '../api/queries';
import { ClientLink, Empty, PageHeader, Table, Td } from '../components/ui';
import { clientsWithRole } from '../domain';

export function AwsRolesPage() {
  const { data: reg } = useSuspenseQuery(registryQuery);
  return (
    <>
      <PageHeader title="AWS roles" />
      {reg.aws_roles.length === 0 ? (
        <Empty>None.</Empty>
      ) : (
        <Table columns={['Role', 'Max session', 'Clients']}>
          {reg.aws_roles.map((r) => (
            <tr key={r.name} id={r.name} className="target:bg-amber-50 dark:target:bg-amber-950">
              <Td mono>/sesame/{r.name}</Td>
              <Td>{r.max_session_seconds / 60} min</Td>
              <Td>
                <ul className="space-y-0.5">
                  {clientsWithRole(reg.clients, r.name).map((c) => (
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
    </>
  );
}
