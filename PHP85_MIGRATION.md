# PHP 8.5

The connector requires PHP 8.5 and mbstring. Use fileinfo for upload inspection, curl for URL import, and the extensions required by each enabled storage driver. The regression environment includes GD, mysqli, ZIP, FTP and intl.

Install development dependencies with Composer and npm using the committed lockfiles. Run `composer validate --strict`, `composer audit --locked` and `composer rector:check -- --no-progress-bar`. If PHP_BINARY is exported, set it to the absolute path reported by `php -r 'echo PHP_BINARY;'`.

Run `python3 tests/security/run.py` with MariaDB and OpenSSL installed. Run `npm ci`, `npm audit`, `npm run test:build`, `npx playwright install --with-deps chromium` and `npm run test:browser`. Both distribution variants include this guide and the security integration guide.
