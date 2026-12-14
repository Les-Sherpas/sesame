import '@testing-library/jest-dom/vitest';
import { cleanup } from '@testing-library/react';
import { afterEach } from 'vitest';

afterEach(cleanup);

// The router restores scroll on navigation; jsdom does not implement scrolling.
window.scrollTo = () => undefined;
