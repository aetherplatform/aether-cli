import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  chmodSync,
  cpSync,
  mkdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const cliRoot = resolve(fileURLToPath(new URL('..', import.meta.url)));

const ALL_TARGETS = [
  { goos: 'darwin', goarch: 'arm64', npmOs: 'darwin', npmCpu: 'arm64', ext: '', archive: 'tar.gz' },
  { goos: 'darwin', goarch: 'amd64', npmOs: 'darwin', npmCpu: 'x64', ext: '', archive: 'tar.gz' },
  { goos: 'linux', goarch: 'arm64', npmOs: 'linux', npmCpu: 'arm64', ext: '', archive: 'tar.gz' },
  { goos: 'linux', goarch: 'amd64', npmOs: 'linux', npmCpu: 'x64', ext: '', archive: 'tar.gz' },
  { goos: 'windows', goarch: 'amd64', npmOs: 'win32', npmCpu: 'x64', ext: '.exe', archive: 'zip' },
];

function parseArgs(argv) {
  const opts = {
    version: '',
    commit: 'none',
    repo: 'aetherplatform/aether-cli',
    out: join(cliRoot, 'dist'),
    targets: null,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const next = () => {
      if (i + 1 >= argv.length) throw new Error(`missing value for ${arg}`);
      i += 1;
      return argv[i];
    };
    if (arg === '--version') opts.version = next().replace(/^v/, '').trim();
    else if (arg === '--commit') opts.commit = next().trim() || 'none';
    else if (arg === '--repo') opts.repo = next().trim();
    else if (arg === '--out') opts.out = resolve(next());
    else if (arg === '--targets') {
      opts.targets = new Set(
        next()
          .split(',')
          .map((t) => t.trim())
          .filter(Boolean),
      );
    } else {
      throw new Error(`unknown argument: ${arg}`);
    }
  }
  if (!opts.version) {
    throw new Error('usage: node scripts/build-release.mjs --version <semver> [--commit <sha>] [--repo <owner/repo>] [--out <dir>] [--targets <os/arch,...>]');
  }
  return opts;
}

function sha256File(filePath) {
  return createHash('sha256').update(readFileSync(filePath)).digest('hex');
}

function makeZip(zipPath, srcDir, fileName) {
  try {
    execFileSync('zip', ['-q', '-j', zipPath, join(srcDir, fileName)], { stdio: 'inherit' });
  } catch {
    execFileSync(
      'python3',
      [
        '-c',
        'import sys, zipfile; z = zipfile.ZipFile(sys.argv[1], "w", zipfile.ZIP_DEFLATED); z.write(sys.argv[2], sys.argv[3]); z.close()',
        zipPath,
        join(srcDir, fileName),
        fileName,
      ],
      { stdio: 'inherit' },
    );
  }
}

function renderHomebrewFormula({ version, repo, checksums }) {
  const urlFor = (os, arch) =>
    `https://github.com/${repo}/releases/download/v${version}/aether_${version}_${os}_${arch}.tar.gz`;
  const sha = (os, arch) => checksums.get(`aether_${version}_${os}_${arch}.tar.gz`) ?? 'PLACEHOLDER_SHA256';

  return `class Aether < Formula
  desc "Unified CLI for the Aether Developer Cloud"
  homepage "https://useaether.co"
  version "${version}"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "${urlFor('darwin', 'arm64')}"
      sha256 "${sha('darwin', 'arm64')}"
    else
      url "${urlFor('darwin', 'amd64')}"
      sha256 "${sha('darwin', 'amd64')}"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "${urlFor('linux', 'arm64')}"
      sha256 "${sha('linux', 'arm64')}"
    else
      url "${urlFor('linux', 'amd64')}"
      sha256 "${sha('linux', 'amd64')}"
    end
  end

  def install
    bin.install "aether"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/aether version")
  end
end
`;
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const buildDate = new Date().toISOString();
  const targets = opts.targets
    ? ALL_TARGETS.filter((t) => opts.targets.has(`${t.goos}/${t.goarch}`))
    : ALL_TARGETS;
  if (targets.length === 0) {
    throw new Error('no matching build targets selected');
  }

  rmSync(opts.out, { recursive: true, force: true });
  mkdirSync(join(opts.out, 'npm'), { recursive: true });
  mkdirSync(join(opts.out, 'homebrew'), { recursive: true });

  const ldflags = [
    '-s -w',
    `-X github.com/aetherplatform/aether-cli/internal/cli.Version=${opts.version}`,
    `-X github.com/aetherplatform/aether-cli/internal/cli.Commit=${opts.commit}`,
    `-X github.com/aetherplatform/aether-cli/internal/cli.BuildDate=${buildDate}`,
  ].join(' ');

  const checksums = new Map();
  const checksumLines = [];

  for (const target of targets) {
    const binName = `aether${target.ext}`;
    const stageDir = join(opts.out, '_stage', `${target.goos}_${target.goarch}`);
    mkdirSync(stageDir, { recursive: true });
    const binPath = join(stageDir, binName);

    execFileSync(
      'go',
      ['build', '-trimpath', '-ldflags', ldflags, '-o', binPath, '.'],
      {
        cwd: cliRoot,
        env: {
          ...process.env,
          CGO_ENABLED: '0',
          GOOS: target.goos,
          GOARCH: target.goarch,
        },
        stdio: 'inherit',
      },
    );

    const archiveName = `aether_${opts.version}_${target.goos}_${target.goarch}.${target.archive}`;
    const archivePath = join(opts.out, archiveName);
    if (target.archive === 'tar.gz') {
      execFileSync('tar', ['-czf', archivePath, '-C', stageDir, binName], { stdio: 'inherit' });
    } else {
      makeZip(archivePath, stageDir, binName);
    }

    const digest = sha256File(archivePath);
    checksums.set(archiveName, digest);
    checksumLines.push(`${digest}  ${archiveName}`);

    // Stage matching npm platform binary package.
    const pkgSlug = `cli-${target.npmOs}-${target.npmCpu}`;
    const pkgDir = join(opts.out, 'npm', pkgSlug);
    mkdirSync(join(pkgDir, 'bin'), { recursive: true });
    cpSync(binPath, join(pkgDir, 'bin', binName));
    if (target.ext === '') {
      chmodSync(join(pkgDir, 'bin', binName), 0o755);
    }
    writeFileSync(
      join(pkgDir, 'package.json'),
      `${JSON.stringify(
        {
          name: `@aetherplatform/${pkgSlug}`,
          version: opts.version,
          description: `Prebuilt Aether CLI binary for ${target.goos}/${target.goarch}`,
          license: 'MIT',
          os: [target.npmOs],
          cpu: [target.npmCpu],
          files: ['bin'],
          publishConfig: { access: 'public' },
        },
        null,
        2,
      )}\n`,
      'utf8',
    );
  }

  rmSync(join(opts.out, '_stage'), { recursive: true, force: true });

  // Stage wrapper npm package with synced version & pinned optionalDependencies.
  const wrapperDest = join(opts.out, 'npm', 'aether');
  cpSync(join(cliRoot, 'npm', 'aether'), wrapperDest, { recursive: true });
  chmodSync(join(wrapperDest, 'bin', 'aether.js'), 0o755);
  const wrapperPkgPath = join(wrapperDest, 'package.json');
  const wrapperPkg = JSON.parse(readFileSync(wrapperPkgPath, 'utf8'));
  wrapperPkg.version = opts.version;
  wrapperPkg.optionalDependencies = Object.fromEntries(
    ALL_TARGETS.map((t) => [`@aetherplatform/cli-${t.npmOs}-${t.npmCpu}`, opts.version]),
  );
  writeFileSync(wrapperPkgPath, `${JSON.stringify(wrapperPkg, null, 2)}\n`, 'utf8');

  writeFileSync(join(opts.out, 'checksums.txt'), `${checksumLines.join('\n')}\n`, 'utf8');
  const formulaPath = join(opts.out, 'homebrew', 'aether.rb');
  mkdirSync(dirname(formulaPath), { recursive: true });
  writeFileSync(
    formulaPath,
    renderHomebrewFormula({ version: opts.version, repo: opts.repo, checksums }),
    'utf8',
  );

  console.log(`Built ${targets.length} target(s) for aether ${opts.version} in ${opts.out}`);
}

main();
