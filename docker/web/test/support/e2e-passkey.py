# End-to-end check with Chrome's virtual authenticator (Playwright for Python).
# Run fake-dns.js on 5399 and the server (PORT=4749 CLAU_PUBLIC_PORT=4750
# CLAU_RESOLVER=127.0.0.1:5399 CLAU_DATA=<dir>), write <dir> to /tmp/clau-dir,
# set the hostname to id.localhost, then: python3 test/support/e2e-passkey.py
import asyncio, json, base64, re, urllib.request, os
from playwright.async_api import async_playwright
D = open('/tmp/clau-dir').read().strip()
BASE = 'http://id.localhost:4750'
def admin(path, body):
    req = urllib.request.Request('http://127.0.0.1:4749' + path, data=json.dumps(body).encode(), method='POST',
        headers={'Content-Type': 'application/json', 'X-Clau': '1'})
    return json.load(urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req))
async def main():
    async with async_playwright() as p:
        b = await p.chromium.launch(executable_path='/usr/bin/google-chrome', args=['--no-proxy-server'])
        ctx = await b.new_context(viewport={'width': 600, 'height': 900})
        pg = await ctx.new_page()
        cdp = await ctx.new_cdp_session(pg)
        await cdp.send('WebAuthn.enable')
        await cdp.send('WebAuthn.addVirtualAuthenticator', {'options': {'protocol': 'ctap2', 'transport': 'internal',
            'hasResidentKey': True, 'hasUserVerification': True, 'isUserVerified': True, 'automaticPresenceSimulation': True}})
        nav = []
        pg.on('framenavigated', lambda f: nav.append(f.url))
        # 1. register
        await pg.goto(BASE + '/#/register?name=galetaire')
        await pg.click('#create')
        await pg.wait_for_selector('#recheck')
        value = await pg.inner_text('.record code.value')
        owner = re.search(r'Full name: (\S+)', await pg.inner_text('.record .note:last-child')).group(1)
        print('record', owner, len(value), value[:60] + '...')
        await pg.screenshot(path='/tmp/clau-publish.png')
        # not yet published
        await pg.click('#recheck'); await pg.wait_for_timeout(500)
        print('before publishing:', await pg.inner_text('#status'))
        # 2. publish
        json.dump({'_idmanager.galetaire': ['v=0;url=' + BASE], owner: [value]}, open(D + '/records.json', 'w'))
        await pg.click('#recheck'); await pg.wait_for_selector('text=Ready')
        print('after publishing: Ready')
        # 3. test sign-in started from the setup page
        url = admin('/api/test', {'name': 'galetaire'})['url']
        frag = url.split('#', 1)[1]
        q = dict(part.split('=', 1) for part in frag.split('?', 1)[1].split('&'))
        cb = base64.b64decode(q['callbackUrl']).decode().replace('https://id.localhost', BASE)
        q['callbackUrl'] = base64.b64encode(cb.encode()).decode()
        url = BASE + '/#/login?' + '&'.join(f'{k}={v}' for k, v in q.items())
        await pg.goto(url)
        await pg.wait_for_selector('#go')
        await pg.screenshot(path='/tmp/clau-login.png')
        print('login page:', ' | '.join((await pg.inner_text('#app')).split('\n')[:4]))
        await pg.click('#go')
        await pg.wait_for_selector('text=It works', timeout=10000)
        print('result:', await pg.inner_text('#app'))
        await pg.screenshot(path='/tmp/clau-check.png')
        resp = [u for u in nav if '/check?' in u][0]
        open('/tmp/clau-response.json', 'w').write(json.dumps({'url': resp, 'challenge': base64.b64decode(q['state']).decode(),
            'records': json.load(open(D + '/records.json'))}))
        # 4. a second registration on the same authenticator is refused
        await pg.goto(BASE + '/#/register?name=galetaire'); await pg.wait_for_timeout(300)
        await pg.evaluate("localStorage.clear()"); await pg.reload(); await pg.wait_for_selector('#create')
        print('already registered warning:', 'replace' in (await pg.inner_text('#app')))
        await pg.click('#create'); await pg.wait_for_selector('.error')
        print('second passkey:', await pg.inner_text('.error'))
        await b.close()
asyncio.run(main())
