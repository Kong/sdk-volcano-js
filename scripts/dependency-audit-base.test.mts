import assert from 'node:assert/strict';
import test from 'node:test';
import { readFile } from 'node:fs/promises';
import {
  auditException,
  baseAuditFixture,
  cleanReport,
  countedReport,
  registryReplies,
  vulnerableAt,
  vulnerableReport,
} from './dependency-audit-fixture.mts';

await test('dependency audit with an empty AUDIT_BASE rejects every advisory', async (context) => {
  const result = await baseAuditFixture(context, {
    baseVersion: '2.0.0',
    headVersion: '1.0.0',
    reply: registryReplies({ '1.0.0': [200, vulnerableReport], '2.0.0': [200, cleanReport] }),
    auditBase: '',
  });
  assert.equal(result.code, 1, result.stdout);
  assert.match(result.stdout, /zero advisories at every severity/u);
  assert.equal(result.requests.length, 1);
});

await test('dependency audit warns about an advisory the base already has', async (context) => {
  const result = await baseAuditFixture(context, {
    baseVersion: '1.0.0',
    headVersion: '1.0.0',
    reply: () => [200, vulnerableReport],
  });
  assert.equal(result.code, 0, result.stdout);
  assert.match(
    result.stdout,
    /^::warning::GHSA-fixture in quality-fixture \(low\) is pre-existing at HEAD; it does not block this change\.$/mu,
  );
  assert.equal(result.requests.length, 2);
});

await test('dependency audit rejects an advisory the base lacks', async (context) => {
  const result = await baseAuditFixture(context, {
    baseVersion: '2.0.0',
    headVersion: '1.0.0',
    reply: registryReplies({ '1.0.0': [200, vulnerableReport], '2.0.0': [200, cleanReport] }),
  });
  assert.equal(result.code, 1, result.stdout);
  assert.match(result.stdout, /^::error::GHSA-fixture in quality-fixture \(low\) is new since HEAD\.$/mu);
  assert.match(result.stdout, /no advisories absent from HEAD/u);
  assert.doesNotMatch(result.stdout, /::warning::/u);
});

await test('dependency audit matches a base advisory at another version', async (context) => {
  const result = await baseAuditFixture(context, {
    baseVersion: '1.0.0',
    headVersion: '1.1.0',
    reply: (version) => [200, vulnerableAt(version)],
  });
  assert.equal(result.code, 0, result.stdout);
  assert.match(result.stdout, /::warning::GHSA-fixture in quality-fixture \(low\) is pre-existing/u);
});

await test('dependency audit rejects an advisory the base approves at another version', async (context) => {
  const result = await baseAuditFixture(context, {
    baseVersion: '1.0.0',
    headVersion: '1.0.1',
    reply: (version) => [200, vulnerableAt(version)],
    exceptions: [auditException('GHSA-fixture:quality-fixture@1.0.0')],
    headExceptions: [],
  });
  assert.equal(result.code, 1, result.stdout);
  assert.match(result.stdout, /^::error::GHSA-fixture in quality-fixture \(low\) is new since HEAD\.$/mu);
  assert.doesNotMatch(result.stdout, /::warning::/u);
});

await test('dependency audit still rejects stale approvals against a base', async (context) => {
  const result = await baseAuditFixture(context, {
    baseVersion: '1.0.0',
    headVersion: '1.0.0',
    reply: () => [200, vulnerableReport],
    exceptions: [auditException('GHSA-fixture:quality-fixture@0.9.0')],
  });
  assert.equal(result.code, 1, result.stdout);
  assert.match(result.stdout, /::warning::GHSA-fixture in quality-fixture \(low\) is pre-existing/u);
  assert.match(result.stdout, /no longer reports: GHSA-fixture:quality-fixture@0\.9\.0/u);
});

await test('dependency audit fails closed when the base commit is unknown', async (context) => {
  const result = await baseAuditFixture(context, {
    baseVersion: '1.0.0',
    headVersion: '1.0.0',
    reply: () => [200, vulnerableReport],
    auditBase: 'missing-base',
  });
  assert.equal(result.code, 1, result.stdout);
  assert.match(result.stdout, /^::error::Could not audit dependencies at AUDIT_BASE missing-base;/mu);
  assert.match(result.stdout, /zero advisories at every severity/u);
  assert.equal(result.requests.length, 1);
});

await test('dependency audit fails closed when the base audit fails', async (context) => {
  const result = await baseAuditFixture(context, {
    baseVersion: '1.0.0',
    headVersion: '1.1.0',
    reply: registryReplies({
      '1.0.0': [503, { error: 'Fixture registry unavailable' }],
      '1.1.0': [200, vulnerableAt('1.1.0')],
    }),
  });
  assert.equal(result.code, 1, result.stdout);
  assert.match(result.stdout, /^::error::Could not audit dependencies at AUDIT_BASE HEAD;/mu);
  assert.match(result.stdout, /zero advisories at every severity/u);
});

await test('dependency audit warns about counted advisories the base already has', async (context) => {
  const result = await baseAuditFixture(context, {
    baseVersion: '1.0.0',
    headVersion: '1.0.0',
    reply: () => [200, countedReport],
  });
  assert.equal(result.code, 0, result.stdout);
  assert.match(
    result.stdout,
    /^::warning::1 info advisories pnpm counts without details are pre-existing at HEAD; they do not block this change\.$/mu,
  );
});

await test('dependency audit rejects counted advisories the base lacks', async (context) => {
  const result = await baseAuditFixture(context, {
    baseVersion: '2.0.0',
    headVersion: '1.0.0',
    reply: registryReplies({ '1.0.0': [200, countedReport], '2.0.0': [200, cleanReport] }),
  });
  assert.equal(result.code, 1, result.stdout);
  assert.match(result.stdout, /^::error::pnpm counts 1 info advisories without details, more than 0 at HEAD\.$/mu);
});

await test('CI audits pull requests and merge groups against their base', async () => {
  const workflow = await readFile(new URL('../.github/workflows/ci.yml', import.meta.url), 'utf8');
  const checks = /\n {2}checks:\n(?<job>[\s\S]*?)\n {2}mutation:\n/u.exec(workflow)?.groups?.['job'];
  assert.ok(checks !== undefined);
  assert.match(checks, /\n {10}fetch-depth: 0\n/u);
  assert.match(
    checks,
    /\n {8}env:\n {10}AUDIT_BASE: \$\{\{ github\.event\.pull_request\.base\.sha \|\| github\.event\.merge_group\.base_sha \}\}\n {8}run: pnpm quality:policy && pnpm quality:checks\n/u,
  );
});
