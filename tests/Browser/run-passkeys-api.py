#!/usr/bin/env python3
"""Run the Chromium passkey test against API with loopback TLS and a disposable database."""
import argparse
import base64
from contextlib import ExitStack
import os
from pathlib import Path
import secrets
import signal
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
from urllib.request import urlopen

REPO = Path(__file__).resolve().parents[2]


def database_config(root, engine, stack):
    if engine == 'sqlite':
        return dict(DB_CONNECTION='sqlite', DB_DATABASE=str(root / 'users.sqlite'))

    name = 'ml-api-passkeys-' + secrets.token_hex(6)
    password = secrets.token_hex(24)
    subprocess.run(['docker', 'run', '--rm', '-d', '--name', name, '-e', 'MYSQL_ROOT_PASSWORD',
                    '-e', 'MYSQL_DATABASE=passkey_fixture', '-p', '127.0.0.1::3306', 'mysql:8.4'],
                   env=dict(os.environ, MYSQL_ROOT_PASSWORD=password), check=True, stdout=subprocess.DEVNULL, timeout=120)
    stack.callback(subprocess.run, ['docker', 'rm', '-f', name], stdout=subprocess.DEVNULL, check=True, timeout=20)
    port = subprocess.check_output(['docker', 'port', name, '3306/tcp'], text=True).strip().rsplit(':', 1)[1]
    return dict(DB_CONNECTION='mysql', DB_HOST='127.0.0.1', DB_PORT=port, DB_DATABASE='passkey_fixture',
                DB_USERNAME='root', DB_PASSWORD=password)


def run(root, proxy, engine):
    # Never read or overwrite the checkout's cache, sessions, or local environment file.
    app = root / 'app'
    app.mkdir()
    for name in ('app', 'config', 'database', 'public', 'resources', 'src', 'tests', 'vendor'):
        shutil.copytree(REPO / name, app / name)
    for name in ('bootstrap.php', 'composer.json', 'server.php'):
        shutil.copy2(REPO / name, app / name)
    (app / 'var').mkdir()
    (app / 'storage').mkdir()

    with socket.socket() as public, socket.socket() as upstream, socket.socket() as frontend:
        for listener in (public, upstream, frontend):
            listener.bind(('127.0.0.1', 0))
        public_port, php_port, frontend_port = (listener.getsockname()[1] for listener in (public, upstream, frontend))
    origin = f'https://localhost:{public_port}'
    frontend_origin = f'https://localhost:{frontend_port}'
    cert, key = root / 'cert.pem', root / 'key.pem'
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=localhost',
                    '-keyout', str(key), '-out', str(cert)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    env = dict(os.environ, APP_ENV='testing', APP_DEBUG='false', APP_URL=origin,
               APP_KEY='base64:' + base64.b64encode(os.urandom(32)).decode(),
               JWT_SECRET=secrets.token_hex(32), SESSION_DRIVER='file', PASSKEYS_ENABLED='true',
               AUTH_DEVICE_SESSIONS_ENABLED='true', PASSKEYS_ORIGIN=frontend_origin,
               PASSKEYS_RP_NAME='API Fixture', PASSKEYS_TENANT_ID='local', ML_BROWSER_URL=origin)
    with ExitStack() as stack:
        # Use real shared auth state even in testing.
        redis = 'ml-api-passkeys-redis-' + secrets.token_hex(6)
        subprocess.run(['docker', 'run', '--rm', '-d', '--name', redis, '-p', '127.0.0.1::6379',
                        'redis:7-alpine@sha256:7f7d30b7fdd09467bac58198a1f166dd69789d348d4fe859cccb20e0cf287fbe',
                        'redis-server', '--save', ''], check=True, stdout=subprocess.DEVNULL, timeout=120)
        stack.callback(subprocess.run, ['docker', 'rm', '-f', redis], stdout=subprocess.DEVNULL, check=True, timeout=20)
        redis_port = subprocess.check_output(['docker', 'port', redis, '6379/tcp'], text=True).strip().rsplit(':', 1)[1]
        env.update(database_config(root, engine, stack), ML_API_FIXTURE_DIR=str(root),
                   REDIS_HOST='127.0.0.1', REDIS_PORT=redis_port, REDIS_PASSWORD='', QUEUE_DEFAULT='null')
        subprocess.run(['php', 'tests/Browser/passkeys-api-db.php', 'initialize'], cwd=app, env=env, check=True, timeout=65)

        def start(name, *args):
            log = stack.enter_context((root / f'{name}.log').open('wb'))
            process = subprocess.Popen(args, cwd=app, env=env, stdout=log, stderr=log, start_new_session=True)

            def stop():
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGTERM)
                    try:
                        process.wait(5)
                    except subprocess.TimeoutExpired:
                        os.killpg(process.pid, signal.SIGKILL)
                        process.wait()

            stack.callback(stop)

        config = app / 'config/cors.mlc'
        config.write_text(config.read_text().replace('allow_origin      = []', f'allow_origin      = ["{frontend_origin}"]'))
        auth_config = app / 'config/auth.mlc'
        auth_config.write_text(auth_config.read_text().replace('auth {', 'auth {\n    state {\n        driver = "redis"\n    }', 1))
        env['PHP_CLI_SERVER_WORKERS'] = '3'
        start('php', 'php', '-d', 'variables_order=EGPCS', '-S', f'127.0.0.1:{php_port}', '-t', 'public', 'server.php')
        start('proxy', 'node', str(proxy), str(public_port), str(php_port), str(key), str(cert), str(frontend_port))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE  # disposable loopback certificate only
        for _ in range(50):
            try:
                with urlopen(origin, context=context, timeout=1):
                    break
            except OSError:
                time.sleep(.2)
        else:
            raise RuntimeError('API did not become ready over loopback TLS')
        subprocess.run(['node', 'tests/Browser/passkeys-api.cjs'], cwd=app, env=env, check=True, timeout=65)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--database', choices=('sqlite', 'mysql'), default='sqlite')
    args = parser.parse_args()
    root = Path(tempfile.mkdtemp(prefix='ml-api-passkeys-'))
    print(f'Disposable test artifacts: {root}', flush=True)
    run(root, Path(__file__).resolve().with_name('loopback-proxy.cjs'), args.database)
