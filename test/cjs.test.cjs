// The CommonJS build loads through `require` and shares the same error classes.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { MlabClient, AuthenticationError, MlabError } = require('@mlabsh/mlab-sh');

test('require() gets a working client', async () => {
  const fetch = async () => new Response('{"error":"Unauthorized"}', { status: 401 });
  const err = await new MlabClient({ apiKey: 'k', fetch }).lookupIp('1.1.1.1').catch((e) => e);
  assert.ok(err instanceof AuthenticationError);
  assert.ok(err instanceof MlabError);
});
