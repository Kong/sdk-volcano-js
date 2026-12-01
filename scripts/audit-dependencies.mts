import { execFile } from 'node:child_process';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { array, isRecord, record, stringValue } from './values.mts';

// oxlint-disable-next-line typescript/strict-void-return -- promisify's custom overload resolves execFile's { stdout, stderr }.
const run = promisify(execFile);
const exceptionRule = 'pnpm audit';
const severities = ['info', 'low', 'moderate', 'high', 'critical'];
// Pull requests and merge groups fail only on advisories their base lacks.
const base = process.env['AUDIT_BASE'] === '' ? undefined : process.env['AUDIT_BASE'];

type Advisory = Record<string, unknown>;

interface Audit {
  advisories: Advisory[];
  // pnpm omits informational advisories from its list but retains their count.
  countOnly: Map<string, number>;
}

interface BaseAudit {
  keys: Set<string>;
  countOnly: Map<string, number>;
}

// pnpm's auditConfig.ignoreGhsas cannot replace approvals: it drops an advisory
// from the list but keeps it in the severity counts, which must account for
// every listed advisory.
function parseAudit(stdout: string): Audit | undefined {
  const report: unknown = JSON.parse(stdout);
  const advisories = isRecord(report) ? report['advisories'] : undefined;
  const metadata = isRecord(report) ? report['metadata'] : undefined;
  const counts = isRecord(metadata) ? metadata['vulnerabilities'] : undefined;
  if (!isRecord(advisories) || !isRecord(counts)) {
    return undefined;
  }
  const list = Object.values(advisories).map((value) => record(value));
  const countOnly = new Map<string, number>();
  for (const severity of severities) {
    const count = counts[severity];
    const listed = list.filter((advisory) => advisory['severity'] === severity).length;
    if (typeof count !== 'number' || !Number.isInteger(count) || count < listed) {
      return undefined;
    }
    countOnly.set(severity, count - listed);
  }
  return list.every((advisory) => severities.includes(String(advisory['severity'])))
    ? { advisories: list, countOnly }
    : undefined;
}

function failureOutput(error: unknown): string | undefined {
  if (error instanceof Error && 'stdout' in error && typeof error.stdout === 'string' && error.stdout !== '') {
    return error.stdout;
  }
  return undefined;
}

function errorOutput(error: unknown): string {
  return failureOutput(error) ?? String(error);
}

// pnpm exits nonzero whenever it lists an advisory, including an approved one.
async function auditReport(cwd: string): Promise<string> {
  try {
    const { stdout } = await run('pnpm', ['audit', '--audit-level=low', '--json'], { cwd });
    return stdout;
  } catch (error) {
    const stdout = failureOutput(error);
    if (stdout === undefined) {
      throw error;
    }
    return stdout;
  }
}

async function approvedScopes(directory: string): Promise<Set<string>> {
  const exceptions = array(JSON.parse(await readFile(join(directory, 'quality-exceptions.json'), 'utf8')));
  return new Set(
    exceptions
      .map((item) => record(item))
      .filter((item) => item['rule'] === exceptionRule)
      .map((item) => stringValue(item['scope'])),
  );
}

// A scope names one advisory at one version, so the same advisory reached
// through another version of the package is still reported.
function advisoryScope(advisory: Advisory): string | undefined {
  const versions = new Set(array(advisory['findings']).map((finding) => stringValue(record(finding)['version'])));
  const [version] = versions;
  if (versions.size !== 1 || version === undefined) {
    return undefined;
  }
  return `${stringValue(advisory['github_advisory_id'])}:${stringValue(advisory['module_name'])}@${version}`;
}

// The base comparison ignores versions, so moving between two vulnerable
// releases of a package does not count as a new advisory.
function advisoryKey(advisory: Advisory): string {
  return `${stringValue(advisory['github_advisory_id'])} in ${stringValue(advisory['module_name'])}`;
}

// Deletes each matched scope from unused, leaving only stale approvals there.
function approvedAdvisories(advisories: readonly Advisory[], unused: Set<string>): Advisory[] {
  if (unused.size === 0) {
    return [];
  }
  return advisories.filter((advisory) => {
    const scope = advisoryScope(advisory);
    return scope !== undefined && unused.delete(scope);
  });
}

async function removeWorktree(directory: string): Promise<void> {
  try {
    await run('git', ['worktree', 'remove', '--force', directory]);
  } catch {
    // git never registered the worktree when adding it failed.
  }
  await rm(directory, { recursive: true, force: true });
}

// Audits the base commit's lockfile in a temporary worktree; pnpm audit reads
// the lockfile and needs no installed dependencies. Only advisories the base
// leaves unapproved, which already fail its full audit, are excused; an
// approval covers one version, so moving to another version is new.
async function auditBase(ref: string): Promise<BaseAudit> {
  const { stdout } = await run('git', ['rev-parse', '--verify', '--quiet', '--end-of-options', `${ref}^{commit}`]);
  const directory = await mkdtemp(join(tmpdir(), 'volcano-audit-base-'));
  try {
    await run('git', ['worktree', 'add', '--detach', '--quiet', directory, stdout.trim()]);
    const audit = parseAudit(await auditReport(directory));
    if (audit === undefined) {
      throw new Error(`pnpm audit returned an incomplete report for ${ref}.`);
    }
    const approved = approvedAdvisories(audit.advisories, await approvedScopes(directory));
    const unapproved = audit.advisories.filter((advisory) => !approved.includes(advisory));
    return { keys: new Set(unapproved.map((advisory) => advisoryKey(advisory))), countOnly: audit.countOnly };
  } finally {
    await removeWorktree(directory);
  }
}

// Reports each advisory the base already has as a warning and answers the
// errors for the rest. Counted advisories without details cannot be matched,
// so a severity whose count grows since the base fails.
function newSinceBase(ref: string, head: Audit, blocking: readonly Advisory[], baseAudit: BaseAudit): string[] {
  const added: string[] = [];
  for (const advisory of blocking) {
    const key = advisoryKey(advisory);
    const name = `${key} (${String(advisory['severity'])})`;
    if (baseAudit.keys.has(key)) {
      process.stdout.write(`::warning::${name} is pre-existing at ${ref}; it does not block this change.\n`);
    } else {
      added.push(`${name} is new since ${ref}.`);
    }
  }
  for (const [severity, count] of head.countOnly) {
    const baseCount = baseAudit.countOnly.get(severity) ?? 0;
    if (count > baseCount) {
      added.push(
        `pnpm counts ${String(count)} ${severity} advisories without details, more than ${String(baseCount)} at ${ref}.`,
      );
    } else if (count > 0) {
      process.stdout.write(
        `::warning::${String(count)} ${severity} advisories pnpm counts without details are pre-existing at ${ref}; they do not block this change.\n`,
      );
    }
  }
  return added;
}

// Answers undefined, failing on every unapproved advisory, without a base or
// when the base cannot be audited.
async function advisoriesSinceBase(head: Audit, blocking: readonly Advisory[]): Promise<string[] | undefined> {
  if (base === undefined) {
    return undefined;
  }
  let baseAudit: BaseAudit;
  try {
    baseAudit = await auditBase(base);
  } catch (error) {
    process.stdout.write(
      `::error::Could not audit dependencies at AUDIT_BASE ${base}; failing on every unapproved advisory.\n`,
    );
    process.stderr.write(`${errorOutput(error)}\n`);
    return undefined;
  }
  return newSinceBase(base, head, blocking, baseAudit);
}

try {
  const stdout = await auditReport('.');
  process.stdout.write(stdout.endsWith('\n') ? stdout : `${stdout}\n`);
  const head = parseAudit(stdout);
  const unused = await approvedScopes('.');
  const approved = approvedAdvisories(head?.advisories ?? [], unused);
  if (head === undefined) {
    throw new Error('Dependency audit must report zero advisories at every severity.');
  }
  const blocking = head.advisories.filter((advisory) => !approved.includes(advisory));
  if (blocking.length > 0 || [...head.countOnly.values()].some((count) => count > 0)) {
    const added = await advisoriesSinceBase(head, blocking);
    if (added === undefined) {
      throw new Error('Dependency audit must report zero advisories at every severity.');
    }
    if (added.length > 0) {
      process.stdout.write(added.map((message) => `::error::${message}\n`).join(''));
      throw new Error(`Dependency audit must report no advisories absent from ${String(base)}.`);
    }
  }
  if (unused.size > 0) {
    throw new Error(`Remove audit exceptions pnpm no longer reports: ${[...unused].join(', ')}.`);
  }
} catch (error) {
  process.stderr.write(errorOutput(error));
  process.exitCode = 1;
}
