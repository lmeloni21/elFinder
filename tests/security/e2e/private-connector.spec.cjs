const { test, expect, request: playwrightRequest } = require('@playwright/test');

const filename = 'private-note.txt';
const contents = 'A private text fixture.\n';

async function open(request, endpoint, target, init = '0') {
  const response = await request.get(endpoint, { params: { cmd: 'open', init, target } });
  expect(response.status()).toBe(200);
  const body = await response.json();
  expect(body.error).toBeUndefined();
  return body;
}

async function upload(request, endpoint, target, token, name, buffer) {
  const response = await request.post(endpoint, {
    headers: { 'X-elFinder-CSRF': token },
    multipart: {
      cmd: 'upload',
      target,
      'upload[]': { name, mimeType: 'text/plain', buffer }
    }
  });
  expect(response.status()).toBe(200);
  return response.json();
}

async function mutate(request, endpoint, token, form) {
  const response = await request.post(endpoint, { headers: { 'X-elFinder-CSRF': token }, form });
  expect(response.status()).toBe(200);
  return response.json();
}

function download(request, endpoint, target) {
  return request.get(endpoint, { params: { cmd: 'file', download: '1', target } });
}

for (const variant of ['minimal', 'maximal']) {
  test.describe(`distributed ${variant} connector`, () => {
    const endpoint = `/private/${variant}`;
    let alpha;
    let beta;

    test.beforeEach(async ({ baseURL }) => {
      alpha = await playwrightRequest.newContext({
        baseURL, httpCredentials: { username: 'alpha', password: 'fixture-only', send: 'always' }
      });
      beta = await playwrightRequest.newContext({
        baseURL, httpCredentials: { username: 'beta', password: 'fixture-only', send: 'always' }
      });
    });

    test.afterEach(async () => {
      await alpha.dispose();
      await beta.dispose();
    });

    test('rejects anonymous access and storage inside the document root', async ({ request }) => {
      const params = { cmd: 'open', init: '1' };
      expect((await request.get(endpoint, { params })).status()).toBe(401);
      expect((await alpha.get(`${endpoint}/unsafe`, { params })).status()).toBe(503);
    });

    test('supports private upload, listing, download, trash and restore', async () => {
      const owner = await open(alpha, endpoint, '', '1');
      const other = await open(beta, endpoint, '', '1');
      expect(owner.csrf).toMatch(/^[a-f0-9]{64}$/);
      expect(other.csrf).toMatch(/^[a-f0-9]{64}$/);
      expect(owner.netDrivers).toEqual([]);
      expect(owner.options.disabled).toEqual(expect.arrayContaining(['archive', 'extract', 'zipdl', 'url', 'chmod']));
      const root = owner.cwd.hash;
      const trash = owner.options.trashHash;
      expect(trash).toBeTruthy();

      const uploaded = await upload(alpha, endpoint, root, owner.csrf, filename, Buffer.from(contents));
      expect(uploaded.error || uploaded.warning).toBeUndefined();
      const file = uploaded.added.find(item => item.name === filename);
      expect(file).toBeDefined();
      expect((await open(alpha, endpoint, root)).files).toContainEqual(expect.objectContaining({ hash: file.hash }));
      expect((await open(beta, endpoint, other.cwd.hash)).files).not.toContainEqual(expect.objectContaining({ name: filename }));

      const response = await download(alpha, endpoint, file.hash);
      expect(response.status()).toBe(200);
      expect(response.headers()['cache-control']).toBe('private, no-store');
      expect(await response.text()).toBe(contents);
      expect((await download(beta, endpoint, file.hash)).status()).toBe(404);
      const rename = await mutate(beta, endpoint, other.csrf, { cmd: 'rename', target: file.hash, name: 'renamed.txt' });
      expect(rename.error || rename.warning).toBeTruthy();
      expect(await (await download(alpha, endpoint, file.hash)).text()).toBe(contents);

      const move = { cmd: 'paste', dst: trash, 'targets[]': file.hash, cut: '1' };
      const trashed = await mutate(alpha, endpoint, owner.csrf, move);
      expect(trashed.error || trashed.warning).toBeFalsy();
      expect(trashed.removed).toContain(file.hash);
      const trashedFile = trashed.added.find(item => item.name === filename);
      expect(trashedFile).toBeDefined();
      expect((await download(alpha, endpoint, file.hash)).status()).toBe(404);
      expect((await open(alpha, endpoint, trashedFile.phash)).files).toContainEqual(expect.objectContaining({ hash: trashedFile.hash }));
      expect((await download(beta, endpoint, trashedFile.hash)).status()).toBe(404);

      const restore = { ...move, dst: other.cwd.hash, 'targets[]': trashedFile.hash };
      const blocked = await mutate(beta, endpoint, other.csrf, restore);
      expect(blocked.error || blocked.warning).toBeTruthy();
      expect(blocked.added || []).toHaveLength(0);
      const restored = await mutate(alpha, endpoint, owner.csrf, { ...restore, dst: root });
      expect(restored.error || restored.warning).toBeFalsy();
      expect(restored.added).toContainEqual(expect.objectContaining({ hash: file.hash }));
    });

    test('rejects disallowed content, oversized files and mutation without CSRF', async () => {
      const { cwd, csrf } = await open(alpha, endpoint, '', '1');
      const excluded = await upload(alpha, endpoint, cwd.hash, csrf, 'excluded.txt',
        Buffer.from('%PDF-1.4\n%%EOF\n'));
      expect(excluded.error || excluded.warning).toContain('errUploadMime');
      const oversized = await upload(alpha, endpoint, cwd.hash, csrf, 'oversized.txt',
        Buffer.alloc(16 * 1024 * 1024 + 1, contents));
      expect(oversized.error || oversized.warning).toContain('errUploadFileSize');

      const noToken = await alpha.post(endpoint, { form: { cmd: 'mkdir', target: cwd.hash, name: 'no-csrf' } });
      expect(noToken.status()).toBe(403);
      expect((await noToken.json()).csrfReload).toBe(true);
      const names = (await open(alpha, endpoint, cwd.hash)).files.map(item => item.name);
      for (const name of ['excluded.txt', 'oversized.txt', 'no-csrf']) {
        expect(names).not.toContain(name);
      }
    });
  });
}
