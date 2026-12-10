# PHP compatibility and regression tests

The distributed connectors support PHP 8.3, 8.4, and 8.5. Enable `fileinfo` for upload inspection and `mbstring` for multibyte handling. Composer also declares `json`, which is built into these PHP releases. Configure PHP sessions and web-server authentication as described in the [deployment guide](SECURITY_INTEGRATION.md).

The regression environment also enables `curl`, `gd`, `mysqli`, `zip`, `intl`, and `ftp` for optional features. Install MariaDB, OpenSSL, Python 3, and Node.js 24 to run the CI suite locally.

Run the following on each supported PHP series. Rector targets PHP 8.3 regardless of the runtime executing it.

```sh
export PHP_BINARY="$(php -r 'echo PHP_BINARY;')"
composer validate --strict
composer install --no-interaction --prefer-dist
composer check-platform-reqs
composer audit --locked
composer rector:check -- --no-progress-bar
python3 tests/security/run.py
npm ci
npm audit
npm run test:build
npx playwright install --with-deps chromium
npm run test:browser
```

The Python runner lints both `.php` files and `.php-dist` templates and runs the PHP regression suites. The Playwright HTTP project runs both distributed connectors with temporary private storage and two fixture identities. Production web-server authentication, session settings, and proxy caching require deployment checks.
