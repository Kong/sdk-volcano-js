import assert from 'node:assert/strict';
import test from 'node:test';
import { auditException, auditFixture, cleanReport, vulnerableReport } from './dependency-audit-fixture.mts';
import { record } from './values.mts';

await test('dependency audit accepts a clean registry result', async (context) => {
  const result = await auditFixture(context, 200, cleanReport);
  assert.equal(result.code, 0, result.stdout);
  assert.equal(result.requests.length, 1);
  const request = result.requests[0];
  assert.ok(request !== undefined);
  assert.equal(request.url, '/-/npm/v1/security/audits/quick');
  assert.deepEqual(
    record(record(record(record(request.body)['dependencies'])['.'])['dependencies'])['quality-fixture'],
    {
      dev: true,
      integrity: 'sha512-fixture',
      version: '1.0.0',
    },
  );
});

await test('dependency audit rejects even low-severity development advisories', async (context) => {
  const result = await auditFixture(context, 200, vulnerableReport);
  assert.equal(result.code, 1, result.stdout);
  assert.match(result.stdout, /Fixture vulnerability/u);
});

await test('dependency audit rejects informational development advisories', async (context) => {
  const report = {
    ...vulnerableReport,
    advisories: { 1: { ...vulnerableReport.advisories[1], severity: 'info' } },
    metadata: {
      ...cleanReport.metadata,
      vulnerabilities: { ...cleanReport.metadata.vulnerabilities, info: 1 },
    },
  };
  const result = await auditFixture(context, 200, report);
  assert.equal(result.code, 1, result.stdout);
  assert.match(result.stdout, /zero advisories at every severity/u);
});

await test('dependency audit accepts an approved advisory at its approved version', async (context) => {
  const result = await auditFixture(context, 200, vulnerableReport, [
    auditException('GHSA-fixture:quality-fixture@1.0.0'),
  ]);
  assert.equal(result.code, 0, result.stdout);
});

await test('dependency audit rejects an approved advisory at another version', async (context) => {
  const result = await auditFixture(context, 200, vulnerableReport, [
    auditException('GHSA-fixture:quality-fixture@0.9.0'),
  ]);
  assert.equal(result.code, 1, result.stdout);
  assert.match(result.stdout, /zero advisories at every severity/u);
});

await test('dependency audit rejects an approval when the advisory spans versions', async (context) => {
  const report = {
    ...vulnerableReport,
    advisories: {
      1: {
        ...vulnerableReport.advisories[1],
        findings: [
          { version: '1.0.0', paths: ['.>quality-fixture'] },
          { version: '1.1.0', paths: ['.>quality-wrapper>quality-fixture'] },
        ],
      },
    },
  };
  const result = await auditFixture(context, 200, report, [auditException('GHSA-fixture:quality-fixture@1.0.0')]);
  assert.equal(result.code, 1, result.stdout);
  assert.match(result.stdout, /zero advisories at every severity/u);
});

await test('dependency audit rejects an approval it no longer needs', async (context) => {
  const result = await auditFixture(context, 200, cleanReport, [auditException('GHSA-fixture:quality-fixture@1.0.0')]);
  assert.equal(result.code, 1, result.stdout);
  assert.match(result.stdout, /no longer reports: GHSA-fixture:quality-fixture@1\.0\.0/u);
});

await test('dependency audit rejects an incomplete registry report', async (context) => {
  const report = { ...cleanReport, metadata: { vulnerabilities: { low: 0 } } };
  const result = await auditFixture(context, 200, report);
  assert.equal(result.code, 1, result.stdout);
  assert.match(result.stdout, /zero advisories at every severity/u);
});

await test('dependency audit fails when the registry is unavailable', async (context) => {
  const result = await auditFixture(context, 503, { error: 'Fixture registry unavailable' });
  assert.notEqual(result.code, 0);
  assert.match(result.stdout, /503/u);
});
