#!/usr/bin/env node
/**
 * reset_admin_password.mjs — rotate the SOC admin credential safely.
 *
 * The SOC reads the admin password once, at boot, from the first source that
 * exists (see src/api/secrets.py):
 *
 *   1. Docker secret  secrets/soc_admin_password  → mounted at /run/secrets/
 *   2. Environment    SOC_ADMIN_PASSWORD          → .env / exported variable
 *   3. Fallback       "admin123"                  → insecure default
 *
 * This tool writes a policy-compliant password to (1) and/or (2), atomically
 * and with owner-only permissions, records the rotation in an audit log, and
 * never stores the previous value. A running server keeps the old hash until
 * it is restarted, so restart it after a successful reset.
 *
 * Usage:
 *   node reset_admin_password.mjs                        # generate + auto-target
 *   node reset_admin_password.mjs --target both          # secrets file + .env
 *   node reset_admin_password.mjs --password-stdin       # pipe a password in
 *   node reset_admin_password.mjs --length 32 --dry-run  # preview only
 *   node reset_admin_password.mjs --json                 # machine-readable
 *
 * Exit codes: 0 success, 1 I/O or usage error, 2 password rejected by policy.
 */
import { createHash, randomInt } from 'node:crypto';
import {
  appendFileSync,
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { hostname, userInfo } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = dirname(fileURLToPath(import.meta.url));
const SECRET_FILE = join(ROOT, 'secrets', 'soc_admin_password');
const ENV_FILE = join(ROOT, '.env');
const AUDIT_LOG = join(ROOT, 'logs', 'admin_password_reset.jsonl');
const SECRET_NAME = 'soc_admin_password';
const ENV_KEY = 'SOC_ADMIN_PASSWORD';

// Mirrors src/api/hardening.py::PasswordPolicy, with a stricter admin floor.
const POLICY = {
  minLength: 12,
  maxLength: 128,
  requireUppercase: true,
  requireLowercase: true,
  requireDigit: true,
  requireSpecial: true,
};
const SPECIAL_CHARS = "!@#$%^&*()_+-=[]{}|;':\",./<>?";
const COMMON_PASSWORDS = [
  'password', 'password1', '12345678', '123456789', 'qwerty', 'admin123',
  'letmein', 'welcome', 'changeme', 'change-me', 'admin', 'socadmin',
];

// Ambiguous characters (I/l/0/1) are omitted so the secret can be typed once
// from a password manager without transcription errors.
const CHARSETS = {
  upper: 'ABCDEFGHJKLMNPQRSTUVWXYZ',
  lower: 'abcdefghijkmnopqrstuvwxyz',
  digit: '23456789',
  special: '!@#$%^&*()-_=+[]{}:,.?',
};

class UsageError extends Error {}
class PolicyError extends Error {
  constructor(errors) {
    super('password rejected by policy');
    this.errors = errors;
  }
}

// ── Argument parsing ────────────────────────────────────────────────────────

function parseArgs(argv) {
  const opts = {
    target: 'auto',
    file: null,
    password: null,
    passwordStdin: false,
    length: 24,
    minLength: POLICY.minLength,
    username: process.env.SOC_ADMIN_USERNAME || 'admin',
    dryRun: false,
    force: false,
    quiet: false,
    json: false,
    audit: true,
    lengthOverride: false,
    help: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    const next = () => {
      const value = argv[++i];
      if (value === undefined || value.startsWith('--')) {
        throw new UsageError(`missing value for ${arg}`);
      }
      return value;
    };

    switch (arg) {
      case '--target':
        opts.target = next();
        if (!['auto', 'secrets', 'env', 'both'].includes(opts.target)) {
          throw new UsageError('--target must be auto, secrets, env or both');
        }
        break;
      case '--file':
        opts.file = next();
        break;
      case '--password':
        opts.password = next();
        break;
      case '--password-stdin':
        opts.passwordStdin = true;
        break;
      case '--length': {
        const n = Number(next());
        if (!Number.isInteger(n) || n < 8 || n > POLICY.maxLength) {
          throw new UsageError('--length must be an integer between 8 and 128');
        }
        opts.length = n;
        opts.lengthOverride = true;
        break;
      }
      case '--min-length': {
        const n = Number(next());
        if (!Number.isInteger(n) || n < 8 || n > POLICY.maxLength) {
          throw new UsageError('--min-length must be an integer between 8 and 128');
        }
        opts.minLength = n;
        break;
      }
      case '--username':
        opts.username = next();
        break;
      case '--dry-run':
        opts.dryRun = true;
        break;
      case '--force':
        opts.force = true;
        break;
      case '--quiet':
        opts.quiet = true;
        break;
      case '--json':
        opts.json = true;
        break;
      case '--no-audit':
        opts.audit = false;
        break;
      case '--help':
      case '-h':
        opts.help = true;
        break;
      default:
        throw new UsageError(`unknown option: ${arg}`);
    }
  }

  // Generating fewer characters than the floor can never satisfy the policy.
  if (opts.lengthOverride && opts.length < opts.minLength) {
    throw new UsageError('--length must be >= --min-length');
  }
  if (opts.length < opts.minLength) opts.length = opts.minLength;
  if (opts.password && opts.passwordStdin) {
    throw new UsageError('use --password or --password-stdin, not both');
  }
  return opts;
}

function printHelp() {
  console.log(
    `Rotate the SOC admin password.

Usage: node reset_admin_password.mjs [options]

Options:
  --target <auto|secrets|env|both>  Where to write (default: auto)
                                    auto = secrets/soc_admin_password when a
                                    secrets/ dir exists, otherwise .env when it
                                    exists, otherwise create the secrets file.
  --file <path>                     Write to an explicit file instead.
  --password <value>                Use this password (visible in shell
                                    history and process list — prefer stdin).
  --password-stdin                  Read the password from stdin.
  --length <n>                      Generated password length (default: 24).
  --min-length <n>                  Policy floor (default: ${POLICY.minLength}).
  --username <name>                 Reject passwords containing this name
                                    (default: admin / SOC_ADMIN_USERNAME).
  --force                           Write even if the value is unchanged.
  --dry-run                         Validate and report without writing.
  --json                            Emit a machine-readable result.
  --quiet                           Do not print the generated password.
  --no-audit                        Skip the audit-log entry.
  -h, --help                        Show this help.

A generated password is printed once. Store it in your password manager now:
it is not recoverable from the project.

The write is atomic (temp file + rename) with mode 0600. Restart the SOC
afterwards; existing sessions and the in-memory password hash stay valid
until restart.
`
  );
}

// ── Password generation and policy ──────────────────────────────────────────

function generatePassword(length) {
  const classes = Object.values(CHARSETS);
  const all = classes.join('');
  for (let attempt = 0; attempt < 100; attempt++) {
    const chars = classes.map((set) => set[randomInt(set.length)]);
    while (chars.length < length) chars.push(all[randomInt(all.length)]);
    for (let i = chars.length - 1; i > 0; i--) {
      const j = randomInt(i + 1);
      [chars[i], chars[j]] = [chars[j], chars[i]];
    }
    const candidate = chars.join('');
    // Reject the astronomically unlikely case of a rejected value.
    if (validatePassword(candidate, { username: '', minLength: POLICY.minLength }).length === 0) {
      return candidate;
    }
  }
  throw new Error('could not generate a policy-compliant password');
}

function validatePassword(password, opts) {
  const errors = [];
  if (password.length < opts.minLength) {
    errors.push(`must be at least ${opts.minLength} characters`);
  }
  if (password.length > POLICY.maxLength) {
    errors.push(`must be at most ${POLICY.maxLength} characters`);
  }
  if (/\s/.test(password)) errors.push('must not contain whitespace');
  if (/[\u0000-\u001f\u007f]/.test(password)) errors.push('must not contain control characters');
  if (POLICY.requireUppercase && !/[A-Z]/.test(password)) {
    errors.push('must contain an uppercase letter');
  }
  if (POLICY.requireLowercase && !/[a-z]/.test(password)) {
    errors.push('must contain a lowercase letter');
  }
  if (POLICY.requireDigit && !/[0-9]/.test(password)) {
    errors.push('must contain a digit');
  }
  if (POLICY.requireSpecial && ![...SPECIAL_CHARS].some((c) => password.includes(c))) {
    errors.push('must contain a special character');
  }
  if (opts.username && password.toLowerCase().includes(opts.username.toLowerCase())) {
    errors.push(`must not contain the username "${opts.username}"`);
  }
  const lower = password.toLowerCase();
  if (COMMON_PASSWORDS.includes(lower)) errors.push('is a well-known default password');
  if (lower.includes('admin123')) errors.push('must not contain "admin123"');
  return errors;
}

function strengthScore(password) {
  let score = 0;
  if (password.length >= 12) score += 30;
  if (password.length >= 16) score += 10;
  if (password.length >= 24) score += 10;
  if (/[A-Z]/.test(password)) score += 12;
  if (/[a-z]/.test(password)) score += 12;
  if (/[0-9]/.test(password)) score += 13;
  if ([...SPECIAL_CHARS].some((c) => password.includes(c))) score += 13;
  return Math.min(100, score);
}

function fingerprint(password) {
  return createHash('sha256').update(password).digest('hex').slice(0, 12);
}

// ── Filesystem ──────────────────────────────────────────────────────────────

function resolveTargets(opts) {
  if (opts.file) {
    const path = resolve(ROOT, opts.file);
    const kind = basename(path).startsWith('.env') ? 'env' : 'secrets';
    return [{ kind, path }];
  }

  const secretsDir = join(ROOT, 'secrets');
  let mode = opts.target;
  if (mode === 'auto') {
    if (existsSync(secretsDir)) mode = 'secrets';
    else if (existsSync(ENV_FILE)) mode = 'env';
    else mode = 'secrets';
  }

  const targets = [];
  if (mode === 'secrets' || mode === 'both') {
    targets.push({ kind: 'secrets', path: SECRET_FILE });
  }
  if (mode === 'env' || mode === 'both') {
    targets.push({ kind: 'env', path: ENV_FILE });
  }
  return targets;
}

function readCurrent(target) {
  try {
    if (target.kind === 'secrets') {
      const value = readFileSync(target.path, 'utf8').trim();
      return value || null;
    }
    const line = readFileSync(target.path, 'utf8')
      .split(/\r?\n/)
      .find((l) => /^\s*(export\s+)?SOC_ADMIN_PASSWORD\s*=/.test(l));
    if (!line) return null;
    return unquote(line.slice(line.indexOf('=') + 1).trim());
  } catch {
    return null;
  }
}

function unquote(value) {
  if (
    value.length >= 2 &&
    ((value.startsWith('"') && value.endsWith('"')) ||
      (value.startsWith("'") && value.endsWith("'")))
  ) {
    const inner = value.slice(1, -1);
    return value.startsWith('"') ? inner.replace(/\\(["\\$`])/g, '$1') : inner;
  }
  return value;
}

function quoteValue(value) {
  if (/^[A-Za-z0-9_@%+=:,./-]+$/.test(value)) return value;
  return `"${value.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
}

function writeSecretFile(path, value) {
  const dir = dirname(path);
  mkdirSync(dir, { recursive: true });
  const tmp = join(dir, `.${basename(path)}.tmp-${process.pid}-${Date.now()}`);
  try {
    writeFileSync(tmp, `${value}\n`, { encoding: 'utf8', mode: 0o600 });
    try {
      chmodSync(tmp, 0o600);
    } catch {
      // Windows only maps the owner-write bit; the write still succeeds.
    }
    renameSync(tmp, path);
  } catch (err) {
    try {
      unlinkSync(tmp);
    } catch {
      /* best-effort cleanup */
    }
    throw err;
  }
}

function updateEnvFile(path, value) {
  const rendered = `${ENV_KEY}=${quoteValue(value)}`;
  let lines = [];
  if (existsSync(path)) {
    lines = readFileSync(path, 'utf8').split(/\r?\n/);
  }
  let replaced = false;
  let out = lines.map((line) => {
    if (/^\s*(export\s+)?SOC_ADMIN_PASSWORD\s*=/.test(line)) {
      replaced = true;
      return rendered;
    }
    return line;
  });
  if (!replaced) {
    if (out.length && out[out.length - 1] === '') out.pop();
    out.push(rendered, '');
  }
  writeSecretFile(path, out.join('\n').replace(/\n+$/, ''));
}

function writeTarget(target, value) {
  if (target.kind === 'env') updateEnvFile(target.path, value);
  else writeSecretFile(target.path, value);
}

// ── Audit ───────────────────────────────────────────────────────────────────

function recordAudit(entry) {
  const dir = dirname(AUDIT_LOG);
  mkdirSync(dir, { recursive: true });
  appendFileSync(AUDIT_LOG, `${JSON.stringify(entry)}\n`, { encoding: 'utf8', mode: 0o600 });
  try {
    chmodSync(AUDIT_LOG, 0o600);
  } catch {
    /* no-op on filesystems without POSIX modes */
  }
}

function actor() {
  try {
    return `${userInfo().username}@${hostname()}`;
  } catch {
    return 'unknown';
  }
}

// ── Main ────────────────────────────────────────────────────────────────────

function readPasswordFromStdin() {
  const value = readFileSync(0, 'utf8');
  return value.replace(/\r?\n$/, '');
}

function run(argv) {
  const opts = parseArgs(argv);
  if (opts.help) {
    printHelp();
    return 0;
  }

  let password;
  let source;
  if (opts.passwordStdin) {
    password = readPasswordFromStdin();
    source = 'stdin';
  } else if (opts.password) {
    password = opts.password;
    source = 'argument';
    if (!opts.quiet) {
      console.error(
        'warning: --password is visible in shell history and the process list; use --password-stdin instead'
      );
    }
  } else {
    password = generatePassword(opts.length);
    source = 'generated';
  }

  const errors = validatePassword(password, opts);
  if (errors.length) throw new PolicyError(errors);

  const targets = resolveTargets(opts);
  if (!targets.length) throw new UsageError('no write target resolved');

  const current = targets.map((t) => ({ target: t, value: readCurrent(t) }));
  const unchanged = current.every(({ value }) => value === password);
  if (unchanged && !opts.force) {
    throw new UsageError(
      'the new password is identical to the current one (pass --force to write it anyway)'
    );
  }

  const score = strengthScore(password);
  const fp = fingerprint(password);

  if (!opts.dryRun) {
    for (const target of targets) writeTarget(target, password);

    if (opts.audit) {
      recordAudit({
        ts: new Date().toISOString(),
        action: 'admin_password_reset',
        actor: actor(),
        target: targets.map((t) => ({ kind: t.kind, path: t.path })),
        source,
        fingerprint: fp,
        length: password.length,
        strength: score,
        replaced_insecure_default: current.some(
          ({ value }) => value === 'admin123' || value === null
        ),
      });
    }
  }

  const result = {
    status: opts.dryRun ? 'dry-run' : 'ok',
    targets: targets.map((t) => t.path),
    generated: source === 'generated',
    length: password.length,
    strength: score,
    fingerprint: fp,
  };
  if (source === 'generated' && !opts.quiet) result.password = password;

  if (opts.json) {
    console.log(JSON.stringify(result, null, 2));
    return 0;
  }

  const wasDefault = current.some(({ value }) => value === 'admin123' || value === null);
  console.log(
    `${opts.dryRun ? 'Dry run — no files written.' : 'Admin password rotated.'}`
  );
  console.log(`  targets    : ${targets.map((t) => t.path).join(', ')}`);
  console.log(`  strength   : ${score}/100 (${password.length} characters)`);
  console.log(`  fingerprint: sha256:${fp} (first 12 hex; safe to quote in tickets)`);
  if (wasDefault) console.log('  note       : replaced a missing/insecure default (admin123)');
  if (opts.dryRun) console.log('  note       : re-run without --dry-run to apply');

  if (source === 'generated' && !opts.quiet) {
    console.log('');
    console.log(`  New password: ${password}`);
    console.log('  Store it now — this value is not recoverable from the project.');
  }

  console.log('');
  console.log('Next steps:');
  console.log('  1. Restart the SOC so it hashes the new password at boot.');
  console.log('  2. Existing sessions stay valid until that restart; sign in again after.');
  console.log('  3. If SOC_ADMIN_PASSWORD is exported in the current shell it still wins');
  console.log('     over the secrets file for non-Docker runs — unset or update it.');
  if (targets.some((t) => t.kind === 'secrets')) {
    console.log('  4. Docker Compose mounts secrets/soc_admin_password at /run/secrets/.');
  }
  return 0;
}

try {
  process.exitCode = run(process.argv.slice(2));
} catch (err) {
  if (err instanceof PolicyError) {
    console.error(`Password rejected (${err.errors.length} problem${err.errors.length === 1 ? '' : 's'}):`);
    for (const e of err.errors) console.error(`  - ${e}`);
    process.exitCode = 2;
  } else if (err instanceof UsageError) {
    console.error(`error: ${err.message}`);
    console.error('Run with --help for usage.');
    process.exitCode = 1;
  } else {
    console.error(`error: ${err.message}`);
    process.exitCode = 1;
  }
}
