import type { QueryClient } from '@tanstack/react-query';
import {
  createRootRouteWithContext,
  createRoute,
  createRouter,
  type RouterHistory,
} from '@tanstack/react-router';
import { registryQuery, whoamiQuery } from './api/queries';
import { clientsSearchSchema, type WhoAmI } from './api/schemas';
import { Layout, NotFound, RouteError } from './pages/Layout';
import { AwsRolesPage } from './pages/AwsRolesPage';
import { ClientPage } from './pages/ClientPage';
import { ClientsPage } from './pages/ClientsPage';
import { OverviewPage } from './pages/OverviewPage';
import { SecretsPage } from './pages/SecretsPage';

interface RouterContext {
  queryClient: QueryClient;
}

const rootRoute = createRootRouteWithContext<RouterContext>()({
  // Every page needs to know who is looking: a refused visitor sees why, not a 403.
  beforeLoad: async ({ context }) => ({
    whoami: await context.queryClient.query(whoamiQuery),
  }),
  component: Layout,
  errorComponent: RouteError,
  notFoundComponent: NotFound,
});

/** Child pages read the registry, which the broker serves to an admitted operator only. */
async function loadRegistry({ context }: { context: RouterContext & { whoami: WhoAmI } }) {
  if (context.whoami.status === 'admitted') await context.queryClient.query(registryQuery);
}

const indexRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/',
  loader: loadRegistry,
  component: OverviewPage,
});

const clientsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/clients',
  validateSearch: clientsSearchSchema,
  loader: loadRegistry,
  component: ClientsPage,
});

const clientRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/clients/$name',
  loader: loadRegistry,
  component: ClientPage,
});

const secretsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/secrets',
  loader: loadRegistry,
  component: SecretsPage,
});

const awsRolesRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/aws-roles',
  loader: loadRegistry,
  component: AwsRolesPage,
});

const routeTree = rootRoute.addChildren([
  indexRoute,
  clientsRoute,
  clientRoute,
  secretsRoute,
  awsRolesRoute,
]);

export function createAppRouter(queryClient: QueryClient, history?: RouterHistory) {
  return createRouter({
    routeTree,
    context: { queryClient },
    // vite.config.ts builds for the same base; Vitest runs with base '/'.
    basepath: '/ui',
    defaultPreload: 'intent',
    // The query cache owns freshness; the router always asks it.
    defaultPreloadStaleTime: 0,
    scrollRestoration: true,
    ...(history ? { history } : {}),
  });
}

declare module '@tanstack/react-router' {
  interface Register {
    router: ReturnType<typeof createAppRouter>;
  }
}
