const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { chromium } = require(process.env.ML_PLAYWRIGHT_MODULE || 'playwright');

(async () => {
    const api = process.env.ML_BROWSER_URL;
    const frontend = process.env.PASSKEYS_ORIGIN;
    const browser = await chromium.launch({ executablePath: process.env.ML_CHROMIUM_PATH });
    try {
        const context = await browser.newContext({ ignoreHTTPSErrors: true });
        const page = await context.newPage();
        page.on('requestfailed', request => console.error(new URL(request.url()).pathname, request.failure()?.errorText));
        await page.goto(frontend);
        const cdp = await context.newCDPSession(page);
        await cdp.send('WebAuthn.enable');
        await cdp.send('WebAuthn.addVirtualAuthenticator', { options: {
            protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true,
            isUserVerified: true, automaticPresenceSimulation: true,
        } });
        const call = async (path, body, token) => page.evaluate(async ({ api, path, body, token }) => {
            const headers = { 'Content-Type': 'application/json' };
            if (token) headers.Authorization = `Bearer ${token}`;
            const response = await fetch(`${api}/api/v2/auth/passkeys/${path}`, {
                method: 'POST', headers, credentials: 'omit', body: JSON.stringify(body),
            });
            return { status: response.status, body: await response.json(), cache: response.headers.get('cache-control') };
        }, { api, path, body, token });
        const credential = (publicKey, enroll) => page.evaluate(async ({ publicKey, enroll }) => {
            const decode = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
            const encode = buffer => btoa(String.fromCharCode(...new Uint8Array(buffer))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
            publicKey.challenge = decode(publicKey.challenge);
            if (publicKey.user) publicKey.user.id = decode(publicKey.user.id);
            for (const descriptor of publicKey.excludeCredentials || publicKey.allowCredentials || []) descriptor.id = decode(descriptor.id);
            const result = enroll ? await navigator.credentials.create({ publicKey }) : await navigator.credentials.get({ publicKey });
            const fields = enroll ? ['clientDataJSON', 'attestationObject'] : ['clientDataJSON', 'authenticatorData', 'signature', 'userHandle'];
            return { id: result.id, ...Object.fromEntries(fields.filter(key => result.response[key]).map(key => [key, encode(result.response[key])])) };
        }, { publicKey, enroll });
        const login = async email => {
            const response = await call('login/options', { email });
            assert.equal(response.status, 200, JSON.stringify(response.body));
            assert.equal(response.cache, 'no-store');
            return response.body.data;
        };
        // The CLI fixture mints two managed families using the existing password flow.
        const command = (action, input) => execFileSync('php', ['tests/Browser/passkeys-api-db.php', action], { encoding: 'utf8', input });
        const { first, second } = JSON.parse(command('tokens'));
        const email = 'member@example.test';
        const password = 'fixture-password';
        assert.equal((await call('enroll/options', { password })).status, 401);
        assert.equal((await call('enroll/options', { password: 'incorrect' }, first)).status, 401);
        const enrollment = await call('enroll/options', { password }, first);
        assert.equal(enrollment.status, 200, JSON.stringify(enrollment.body));
        const e = enrollment.body.data;
        const attestation = await credential(e.publicKey, true);
        const enrollFinish = { ticket: e.ticket, credential: attestation };
        assert.equal((await call('enroll/finish', enrollFinish, second)).status, 401);
        const added = await call('enroll/finish', enrollFinish, first);
        assert.equal(added.status, 200, JSON.stringify(added.body));
        assert.equal((await call('enroll/finish', enrollFinish, first)).status, 401);
        assert.deepEqual((await call('list', { password }, first)).body.data, [added.body.data]);
        const existing = await login(email);
        const absent = await login('absent@example.test');
        assert.equal(absent.publicKey.allowCredentials.length, 1);
        const assertion = await credential(existing.publicKey, false);
        const decoded = JSON.parse(Buffer.from(assertion.clientDataJSON, 'base64url'));
        const wrongOrigin = { ...assertion, clientDataJSON: Buffer.from(JSON.stringify({ ...decoded, origin: 'https://other.example.test' })).toString('base64url') };
        const framed = { ...assertion, clientDataJSON: Buffer.from(JSON.stringify({ ...decoded, crossOrigin: true })).toString('base64url') };
        assert.equal((await call('login/finish', { ticket: existing.ticket, credential: wrongOrigin })).status, 422);
        assert.equal((await call('login/finish', { ticket: existing.ticket, credential: framed })).status, 422);
        assert.equal((await call('login/finish', { ticket: absent.ticket, credential: assertion })).status, 401);
        const payload = { ticket: existing.ticket, credential: assertion };
        command('break-sql');
        try {
            const unavailable = await call('login/finish', payload);
            assert.equal(unavailable.status, 503);
            assert.equal(unavailable.body.data, undefined);
        } finally {
            command('restore-sql');
        }
        const results = await Promise.all([call('login/finish', payload), call('login/finish', payload)]);
        assert.deepEqual(results.map(r => r.status).sort(), [200, 401], JSON.stringify(results));
        const tokens = results.find(r => r.status === 200).body.data.tokens;
        assert.equal(await context.cookies(api).then(cookies => cookies.length), 0);
        const rotated = JSON.parse(command('rotate', tokens.refresh_token));
        assert.notEqual(rotated.refresh_token, tokens.refresh_token);
        const atCapacity = await login(email);
        const capacityProof = { ticket: atCapacity.ticket, credential: await credential(atCapacity.publicKey, false) };
        const filler = command('fill-families');
        const full = await call('login/finish', capacityProof);
        assert.equal(full.status, 503);
        assert.equal(full.body.data, undefined);
        command('revoke-filler', filler);
        assert.equal((await call('login/finish', capacityProof)).status, 401);
        const inFlight = await login(email);
        const pending = await credential(inFlight.publicKey, false);
        assert.equal((await call('remove', { password, id: added.body.data.id }, tokens.access_token)).status, 200);
        assert.equal((await call('list', { password }, first)).status, 401);
        command('rejected-refresh', rotated.refresh_token);
        assert.equal((await call('login/finish', { ticket: inFlight.ticket, credential: pending })).status, 401);
        const empty = await login(email);
        assert.equal(empty.publicKey.allowCredentials.length, 1);
        assert.equal((await call('login/finish', { ticket: empty.ticket, credential: assertion })).status, 401);
        const { first: newer } = JSON.parse(command('tokens'));
        const setup = (await call('enroll/options', { password }, newer)).body.data;
        assert.equal((await call('enroll/finish', { ticket: setup.ticket, credential: await credential(setup.publicKey, true) }, newer)).status, 200);
        const transition = await login(email);
        const proof = await credential(transition.publicKey, false);
        command('enable-totp');
        assert.equal((await call('login/finish', { ticket: transition.ticket, credential: proof })).status, 401);
        command('delete');
        console.log('API passkeys: cross-origin enrollment, family binding, replay, managed JWT rotation, removal, TOTP transition passed.');
    } finally {
        await browser.close();
    }
})().catch(error => { console.error(error.message); process.exitCode = 1; });
