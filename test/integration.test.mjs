// Runs against a real instance, only when asked:
//   MLAB_INTEGRATION_URL=http://localhost:8080 MLAB_API_KEY=... npm run test:integration
// Read-only calls only: nothing here launches a scan or spends a domain/file quota.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { MlabClient, AuthenticationError } from '../dist/esm/index.js';

const baseUrl = process.env.MLAB_INTEGRATION_URL;
const skip = baseUrl ? false : 'set MLAB_INTEGRATION_URL (and MLAB_API_KEY) to run';

test('whoami answers with the organization of the key', { skip }, async () => {
  const me = await new MlabClient({ baseUrl }).whoami();
  assert.ok(me.organization || me.auth === 'api_key');
});

test('a bogus key is a 401 AuthenticationError', { skip }, async () => {
  await assert.rejects(new MlabClient({ baseUrl, apiKey: 'mlab_not_a_real_key' }).lookupIp('8.8.8.8'), AuthenticationError);
});

test('limits and an IP lookup', { skip }, async () => {
  const c = new MlabClient({ baseUrl });
  const limits = await c.getLimits();
  assert.equal(typeof limits.ip.remaining, 'number');
  const ip = await c.lookupIp('8.8.8.8');
  assert.equal(ip.ip, '8.8.8.8');
});
