import test from 'node:test';
import assert from 'node:assert/strict';

import { exportPCAP } from './api.ts';

test('exportPCAP supplies the CSRF token and returns the PCAP blob', async () => {
  const expected = new Uint8Array([0xd4, 0xc3, 0xb2, 0xa1]);
  let requestedURL;
  let requestedInit;
  const fetcher = async (url, init) => {
    requestedURL = url;
    requestedInit = init;
    return new Response(expected, { status: 200 });
  };

  const blob = await exportPCAP({
    namespace: 'shop',
    session: 'session id',
    generation: 7,
    from: '2026-11-30T00:00:00Z',
    to: '2026-11-30T00:01:00Z',
  }, 'csrf-secret', fetcher);

  assert.equal(requestedInit.method, 'GET');
  assert.equal(requestedInit.credentials, 'same-origin');
  assert.equal(requestedInit.referrerPolicy, 'same-origin');
  assert.equal(requestedInit.headers['X-CSRF-Token'], 'csrf-secret');
  assert.equal(Object.hasOwn(requestedInit.headers, 'Origin'), false);
  const browserRequest = new Request(new URL(requestedURL, 'https://kubecap.test'), requestedInit);
  assert.equal(browserRequest.headers.get('Origin'), null);
  assert.equal(browserRequest.referrerPolicy, 'same-origin');
  const url = new URL(requestedURL, 'https://kubecap.test');
  assert.equal(url.pathname, '/api/v1/export.pcap');
  assert.equal(url.searchParams.get('namespace'), 'shop');
  assert.equal(url.searchParams.get('session'), 'session id');
  assert.equal(url.searchParams.get('generation'), '7');
  assert.deepEqual(new Uint8Array(await blob.arrayBuffer()), expected);
});

test('exportPCAP rejects an unsuccessful response before returning data', async () => {
  const fetcher = async () => new Response('denied', { status: 403 });
  await assert.rejects(
    exportPCAP({ namespace: 'shop', session: 's', from: '1', to: '2' }, 'csrf-secret', fetcher),
    /export failed with status 403/,
  );
});
