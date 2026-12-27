import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

const require = createRequire(import.meta.url);
const shimPath = new URL('../aether/bin/aether.js', import.meta.url).pathname;
const { PLATFORM_PACKAGES, resolveBinaryPath } = require(shimPath);

test('resolveBinaryPath maps all 5 OS/arch targets cleanly', () => {
  const prev = process.env.AETHER_CLI_BINARY;
  delete process.env.AETHER_CLI_BINARY;
  try {
    for (const [key, entry] of Object.entries(PLATFORM_PACKAGES)) {
      const [platform, arch] = key.split(':');
      const resolved = resolveBinaryPath(
        platform,
        arch,
        (id) => `/fake/node_modules/${id}`,
      );
      assert.equal(resolved, `/fake/node_modules/${entry.pkg}/bin/${entry.bin}`);
    }
    assert.throws(
      () => resolveBinaryPath('freebsd', 'arm64', () => { throw new Error('missing'); }),
      /Unsupported platform freebsd\/arm64/,
    );
    assert.throws(
      () => resolveBinaryPath('darwin', 'arm64', () => { throw new Error('missing'); }),
      /install\.sh/,
    );
  } finally {
    if (prev !== undefined) process.env.AETHER_CLI_BINARY = prev;
  }
});

test('shim forwards stdout and preserves deterministic exit codes', () => {
  const dir = mkdtempSync(join(tmpdir(), 'aether-shim-'));
  try {
    const fakeBin = join(dir, 'fake-aether.sh');
    writeFileSync(
      fakeBin,
      '#!/bin/sh\nif [ "$1" = "fail4" ]; then echo "missing" >&2; exit 4; fi\necho "args:$*"\n',
    );
    chmodSync(fakeBin, 0o755);

    const out = execFileSync(process.execPath, [shimPath, 'doctor', '--json'], {
      env: { ...process.env, AETHER_CLI_BINARY: fakeBin },
      encoding: 'utf8',
    });
    assert.equal(out.trim(), 'args:doctor --json');

    assert.throws(
      () =>
        execFileSync(process.execPath, [shimPath, 'fail4'], {
          env: { ...process.env, AETHER_CLI_BINARY: fakeBin },
          stdio: 'pipe',
        }),
      (err) => err.status === 4,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
