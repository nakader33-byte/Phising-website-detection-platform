import { createBackendApp } from './app.ts';
import { env } from './config/env.ts';

const app = createBackendApp();
const port = Number(process.env.BACKEND_PORT || env.port || 4000);

app.listen(port, '0.0.0.0', () => {
  console.log(`PhishGuard backend API running on http://0.0.0.0:${port}`);
});
