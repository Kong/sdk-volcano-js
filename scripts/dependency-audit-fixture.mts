import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { TestContext } from 'node:test';
import { promisify } from 'node:util';
import { gunzipSync } from 'node:zlib';
import { record, stringValue } from './values.mts';

// oxlint-disable-next-line typescript/strict-void-return -- promisify's custom overload resolves execFile's { stdout, stderr }.
const run = promisify(execFile);
const manifest = record(JSON.parse(await readFile(new URL('../package.json', import.meta.url), 'utf8')));
const auditScript = await readFile(new URL('audit-dependencies.mjs', import.meta.url), 'utf8');
const valueScript = await readFile(new URL('values.mjs', import.meta.url), 'utf8');
interface AuditRequest {
  url: string | undefined;
  body: unknown;
}
export interface AuditResult {
  code: number;
  stdout: string;
  requests: AuditRequest[];
}
export const cleanReport = {
  actions: [],
  advisories: {},
  muted: [],
  metadata: {
    vulnerabilities: { info: 0, low: 0, moderate: 0, high: 0, critical: 0 },
    dependencies: 1,
    totalDependencies: 1,
  },
};
export const vulnerableReport = {
  ...cleanReport,
  advisories: {
    1: {
      id: 1,
      github_advisory_id: 'GHSA-fixture',
      module_name: 'quality-fixture',
      title: 'Fixture vulnerability',
      severity: 'low',
      vulnerable_versions: '<2.0.0',
      patched_versions: '>=2.0.0',
      url: 'https://example.test/advisory',
      findings: [{ version: '1.0.0', paths: ['.>quality-fixture'] }],
    },
  },
  metadata: {
    ...cleanReport.metadata,
    vulnerabilities: { ...cleanReport.metadata.vulnerabilities, low: 1 },
  },
};

export function auditException(scope: string): Record<string, string> {
  return {
    rule: 'pnpm audit',
    scope,
    rationale: 'Fixture approval for a development-only advisory without a fix.',
    evidence: 'Fixture evidence recorded for the dependency audit policy tests.',
  };
}

async function writeDependency(directory: string, version: string): Promise<void> {
  await writeFile(
    join(directory, 'package.json'),
    JSON.stringify({
      packageManager: manifest['packageManager'],
      scripts: { audit: 'node .quality-tools/audit-dependencies.mjs' },
      devDependencies: { 'quality-fixture': version },
    }),
  );
  await writeFile(
    join(directory, 'pnpm-lock.yaml'),
    `lockfileVersion: '9.0'
importers:
  .:
    devDependencies:
      quality-fixture:
        specifier: ${version}
        version: ${version}
packages:
  quality-fixture@${version}:
    resolution: {integrity: sha512-fixture}
snapshots:
  quality-fixture@${version}: {}
`,
  );
}

async function writeAuditProject(directory: string, exceptions: readonly unknown[], version: string): Promise<void> {
  await mkdir(join(directory, '.quality-tools'));
  await writeFile(join(directory, '.quality-tools/audit-dependencies.mjs'), auditScript);
  await writeFile(join(directory, '.quality-tools/values.mjs'), valueScript);
  await writeFile(join(directory, 'quality-exceptions.json'), JSON.stringify(exceptions));
  await writeDependency(directory, version);
}

// The registry's status and report for the requested fixture version.
export type Reply = (version: string) => [number, unknown];

function requestedVersion(body: unknown): string {
  const dependencies = record(record(record(body)['dependencies'])['.'])['dependencies'];
  return stringValue(record(record(dependencies)['quality-fixture'])['version']);
}

async function startRegistry(context: TestContext, reply: Reply, requests: AuditRequest[]): Promise<number> {
  const server = createServer((request, response) => {
    const chunks: Buffer[] = [];
    request.on('data', (chunk: unknown) => {
      assert.ok(Buffer.isBuffer(chunk));
      chunks.push(chunk);
    });
    request.on('end', () => {
      const bytes = Buffer.concat(chunks);
      const body = request.headers['content-encoding'] === 'gzip' ? gunzipSync(bytes) : bytes;
      const parsed: unknown = JSON.parse(body.toString());
      requests.push({ url: request.url, body: parsed });
      const [status, report] = reply(requestedVersion(parsed));
      response.writeHead(status, { 'Content-Type': 'application/json' });
      response.end(JSON.stringify(report));
    });
  });
  context.after(
    () =>
      new Promise<void>((resolve, reject) => {
        server.close((error) => {
          if (error === undefined) {
            resolve();
          } else {
            reject(error);
          }
        });
      }),
  );
  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', resolve);
  });
  const address = server.address();
  assert.ok(address !== null && typeof address === 'object');
  return address.port;
}

async function writeRegistryConfig(directory: string, port: number): Promise<void> {
  await writeFile(
    join(directory, '.npmrc'),
    `registry=http://127.0.0.1:${String(port)}\nfetch-retries=0\nverify-deps-before-run=false\n`,
  );
}

async function runAudit(
  directory: string,
  port: number,
  requests: AuditRequest[],
  auditBase?: string,
): Promise<AuditResult> {
  await writeRegistryConfig(directory, port);
  const options = {
    cwd: directory,
    env: {
      ...Object.fromEntries(Object.entries(process.env).filter(([name]) => name !== 'AUDIT_BASE')),
      ...(auditBase === undefined ? {} : { AUDIT_BASE: auditBase }),
      npm_config_registry: `http://127.0.0.1:${String(port)}`,
      npm_config_fetch_retries: '0',
    },
    timeout: 15_000,
  };
  try {
    const result = await run('pnpm', ['run', 'audit'], options);
    return { code: 0, stdout: result.stdout, requests };
  } catch (error) {
    const failure = record(error);
    const code = failure['code'];
    assert.ok(typeof code === 'number', String(error));
    return {
      code,
      stdout: stringValue(failure['stdout']) + stringValue(failure['stderr']),
      requests,
    };
  }
}

export async function auditFixture(
  context: TestContext,
  status: number,
  report: unknown,
  exceptions: readonly unknown[] = [],
): Promise<AuditResult> {
  const directory = await mkdtemp(join(tmpdir(), 'volcano-audit-policy-'));
  context.after(() => rm(directory, { recursive: true, force: true }));
  await writeAuditProject(directory, exceptions, '1.0.0');
  const requests: AuditRequest[] = [];
  const port = await startRegistry(context, () => [status, report], requests);
  return runAudit(directory, port, requests);
}

interface BaseFixture {
  baseVersion: string;
  headVersion: string;
  reply: Reply;
  auditBase?: string;
  exceptions?: readonly unknown[];
  // Replaces the base's approvals at head.
  headExceptions?: readonly unknown[];
}

function git(directory: string, ...args: string[]): Promise<{ stdout: string }> {
  return run(
    'git',
    ['-c', 'user.name=Audit fixture', '-c', 'user.email=audit@example.test', '-c', 'commit.gpgsign=false', ...args],
    { cwd: directory },
  );
}

// Commits the base version, then audits the head version against that commit.
// The base worktree needs the committed registry configuration.
export async function baseAuditFixture(context: TestContext, fixture: BaseFixture): Promise<AuditResult> {
  const directory = await mkdtemp(join(tmpdir(), 'volcano-audit-policy-'));
  context.after(() => rm(directory, { recursive: true, force: true }));
  const requests: AuditRequest[] = [];
  const port = await startRegistry(context, fixture.reply, requests);
  await writeAuditProject(directory, fixture.exceptions ?? [], fixture.baseVersion);
  await writeRegistryConfig(directory, port);
  await git(directory, 'init', '--quiet');
  await git(directory, 'add', '.');
  await git(directory, 'commit', '--quiet', '--no-verify', '--message', 'Base');
  await writeDependency(directory, fixture.headVersion);
  if (fixture.headExceptions !== undefined) {
    await writeFile(join(directory, 'quality-exceptions.json'), JSON.stringify(fixture.headExceptions));
  }
  const result = await runAudit(directory, port, requests, fixture.auditBase ?? 'HEAD');
  const { stdout } = await git(directory, 'worktree', 'list', '--porcelain');
  assert.equal(stdout.match(/^worktree /gmu)?.length, 1, 'The base worktree is removed');
  return result;
}

export function vulnerableAt(version: string): typeof vulnerableReport {
  return {
    ...vulnerableReport,
    advisories: { 1: { ...vulnerableReport.advisories[1], findings: [{ version, paths: ['.>quality-fixture'] }] } },
  };
}

// Answers each requested fixture version's registry reply.
export function registryReplies(replies: Readonly<Record<string, [number, unknown]>>): Reply {
  return (version) => replies[version] ?? assert.fail(`unexpected quality-fixture@${version}`);
}

export const countedReport = {
  ...cleanReport,
  metadata: {
    ...cleanReport.metadata,
    vulnerabilities: { ...cleanReport.metadata.vulnerabilities, info: 1 },
  },
};
