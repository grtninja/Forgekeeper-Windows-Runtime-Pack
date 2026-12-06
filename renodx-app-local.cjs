// SPDX-License-Identifier: MIT
// Offline file staging only. This module never loads an addon or feature DLL.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const RECEIPT = 'renodx-runtime-stage.json';
const LICENSE_DIR = 'renodx-runtime-licenses';
const FILE_NAMES = Object.freeze({
  reshade: 'dxgi.dll',
  renodx: 'renodx-dlss5.addon64',
  nr: 'nvngx_dlssnr.dll',
  config: 'ReShade.ini',
  preset: 'ReShadePreset.ini',
});
const REQUIRED = ['reshade', 'renodx', 'nr'];
const binary = (role) => !['config', 'preset'].includes(role);
const sha = (value) =>
  typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const nonempty = (value) =>
  typeof value === 'string' && value.trim().length > 0;

function safePath(value) {
  if (typeof value !== 'string' || !path.isAbsolute(value))
    throw new Error('An absolute local path is required');
  const result = path.resolve(value);
  for (let cursor = result; ; cursor = path.dirname(cursor)) {
    const stat = fs.lstatSync(cursor, { throwIfNoEntry: false });
    if (stat?.isSymbolicLink())
      throw new Error('Runtime paths cannot use symlinks or junctions');
    if (path.dirname(cursor) === cursor) break;
  }
  return result;
}

function regular(value, maximum = 4 * 1024 ** 3) {
  const result = safePath(value);
  const stat = fs.lstatSync(result);
  if (!stat.isFile() || stat.size > maximum)
    throw new Error('Expected a bounded regular runtime input');
  return { path: result, bytes: stat.size };
}

function hashFile(value) {
  const hash = crypto.createHash('sha256');
  const fd = fs.openSync(value, 'r');
  const buffer = Buffer.alloc(1024 * 1024);
  try {
    let size;
    while ((size = fs.readSync(fd, buffer, 0, buffer.length, null)))
      hash.update(buffer.subarray(0, size));
  } finally {
    fs.closeSync(fd);
  }
  return hash.digest('hex');
}

function jsonFile(value) {
  return JSON.parse(fs.readFileSync(regular(value, 1024 * 1024).path, 'utf8'));
}

function assertX64Dll(file) {
  const fd = fs.openSync(file.path, 'r');
  try {
    const dos = Buffer.alloc(64);
    if (
      fs.readSync(fd, dos, 0, 64, 0) !== 64 ||
      dos.toString('ascii', 0, 2) !== 'MZ'
    )
      throw new Error('Expected an x64 PE DLL');
    const offset = dos.readUInt32LE(60);
    const header = Buffer.alloc(26);
    if (
      offset < 64 ||
      offset + 26 > file.bytes ||
      fs.readSync(fd, header, 0, 26, offset) !== 26 ||
      header.readUInt32LE(0) !== 0x4550 ||
      header.readUInt16LE(4) !== 0x8664 ||
      !(header.readUInt16LE(22) & 0x2000) ||
      header.readUInt16LE(24) !== 0x20b ||
      offset + 24 + header.readUInt16LE(20) > file.bytes
    )
      throw new Error('Expected an x64 PE DLL');
  } finally {
    fs.closeSync(fd);
  }
}

function prepareRuntime(
  manifestPath,
  purpose,
  { requireSettings = false } = {},
) {
  if (!['local-install', 'package-private'].includes(purpose))
    throw new Error('Unknown runtime staging purpose');
  const manifest = jsonFile(manifestPath);
  if (
    manifest.schema !== 'vrm-sandbox.renodx-runtime.v1' ||
    !Array.isArray(manifest.files) ||
    manifest.files.length < 3 ||
    manifest.files.length > 5
  )
    throw new Error('Invalid app-local runtime manifest');
  const roles = new Set();
  const assets = [];
  let total = 0;
  for (const item of manifest.files) {
    if (
      !Object.hasOwn(FILE_NAMES, item.role) ||
      roles.has(item.role) ||
      !sha(item.sha256) ||
      !Number.isSafeInteger(item.bytes) ||
      item.bytes < (binary(item.role) ? 64 : 0) ||
      !nonempty(item.version)
    )
      throw new Error('Invalid or duplicate runtime role/pin');
    roles.add(item.role);
    const input = regular(
      item.source,
      binary(item.role) ? 512 * 1024 ** 2 : 1024 ** 2,
    );
    if (input.bytes !== item.bytes || hashFile(input.path) !== item.sha256)
      throw new Error('Runtime input differs from its exact pin: ' + item.role);
    total += input.bytes;
    if (total > 1024 ** 3)
      throw new Error('Runtime input closure exceeds 1 GiB');
    const metadata = {
      role: item.role,
      name: FILE_NAMES[item.role],
      bytes: item.bytes,
      sha256: item.sha256,
      version: item.version,
    };
    if (binary(item.role)) {
      assertX64Dll(input);
      const proof = item.provenance;
      if (
        !proof ||
        !nonempty(proof.source) ||
        !nonempty(proof.licenseId) ||
        !sha(proof.licenseSha256) ||
        !sha(proof.reviewSha256)
      )
        throw new Error(
          'License and provenance review evidence is required: ' + item.role,
        );
      const license = regular(proof.licenseFile, 256 * 1024);
      const review = regular(proof.reviewFile, 1024 * 1024);
      if (
        !license.bytes ||
        hashFile(license.path) !== proof.licenseSha256 ||
        hashFile(review.path) !== proof.reviewSha256
      )
        throw new Error('License/review evidence pin differs');
      const decision = jsonFile(review.path);
      if (
        decision.schema !== 'vrm-sandbox.runtime-license-review.v1' ||
        decision.verified !== true ||
        decision.artifactSha256 !== item.sha256 ||
        decision.licenseSha256 !== proof.licenseSha256 ||
        decision.licenseId !== proof.licenseId ||
        decision.source !== proof.source ||
        decision.version !== item.version ||
        !Array.isArray(decision.allowedUses) ||
        !decision.allowedUses.includes(purpose) ||
        (purpose === 'package-private' &&
          decision.redistributionEstablished !== true)
      )
        throw new Error(
          'Runtime license/provenance review does not authorize this exact use: ' +
            item.role,
        );
      Object.assign(metadata, {
        licenseId: proof.licenseId,
        licenseSha256: proof.licenseSha256,
        reviewSha256: proof.reviewSha256,
      });
      assets.push({
        source: license.path,
        metadata: {
          name: `${LICENSE_DIR}/${item.role}.txt`,
          bytes: license.bytes,
          sha256: proof.licenseSha256,
        },
      });
    }
    assets.push({ source: input.path, metadata });
  }
  if (REQUIRED.some((role) => !roles.has(role)))
    throw new Error(
      'Required app-local ReShade, RenoDX and NR inputs are missing',
    );
  if (requireSettings && (!roles.has('config') || !roles.has('preset')))
    throw new Error(
      'Enrolled setup requires exact config and preset settings inputs',
    );
  return { manifestSha256: hashFile(manifestPath), assets };
}

function target(appDirectory) {
  const root = safePath(appDirectory);
  if (!fs.lstatSync(root).isDirectory())
    throw new Error('Expected an offline Sandbox application directory');
  regular(path.join(root, 'VRM Sandbox.exe'));
  const asar = regular(path.join(root, 'resources', 'app.asar'));
  return { root, appAsarSha256: hashFile(asar.path) };
}

function ownedFile(root, name) {
  const allowed =
    Object.values(FILE_NAMES).includes(name) ||
    /^renodx-runtime-licenses\/(reshade|renodx|nr)\.txt$/.test(name);
  if (!allowed) throw new Error('Unrecognized runtime receipt path');
  return safePath(path.join(root, name));
}

function readReceipt(root) {
  const value = jsonFile(path.join(root, RECEIPT));
  if (
    value.schema !== 'vrm-sandbox.renodx-stage.v1' ||
    !Array.isArray(value.createdFiles) ||
    !nonempty(value.stageId) ||
    !sha(value.appAsarSha256)
  )
    throw new Error('Invalid runtime stage receipt');
  const names = new Set();
  for (const file of value.createdFiles) {
    ownedFile(root, file.name);
    if (names.has(file.name.toLowerCase()) || !sha(file.sha256))
      throw new Error('Invalid runtime receipt pins');
    names.add(file.name.toLowerCase());
  }
  return value;
}

function saveReceipt(root, receipt, first = false) {
  if (!first && readReceipt(root).stageId !== receipt.stageId)
    throw new Error('Runtime receipt ownership changed');
  fs.writeFileSync(
    path.join(root, RECEIPT),
    JSON.stringify(receipt, null, 2) + '\n',
    first ? { flag: 'wx' } : undefined,
  );
}

function stageRuntime(
  manifestPath,
  appDirectory,
  {
    purpose = 'local-install',
    requireSettings = false,
    carryForward = null,
  } = {},
) {
  const prepared = prepareRuntime(manifestPath, purpose, { requireSettings });
  const destination = target(appDirectory);
  const existing = new Set(
    fs.readdirSync(destination.root).map((name) => name.toLowerCase()),
  );
  for (const name of [
    ...Object.values(FILE_NAMES),
    RECEIPT,
    LICENSE_DIR,
    'nvngx_dlss.dll',
    'd3d11.dll',
    'd3d12.dll',
    'd3d9.dll',
    'opengl32.dll',
    'vulkan-1.dll',
  ]) {
    if (existing.has(name.toLowerCase()))
      throw new Error('Existing runtime/config/proxy collision: ' + name);
  }
  const receipt = {
    schema: 'vrm-sandbox.renodx-stage.v1',
    stageId: crypto.randomUUID(),
    status: 'staging',
    purpose,
    manifestSha256: prepared.manifestSha256,
    settingsRequired: requireSettings,
    carryForward,
    appAsarSha256: destination.appAsarSha256,
    stagedAt: new Date().toISOString(),
    createdFiles: [],
    createdLicenseDirectory: false,
    runtimeLoaded: false,
    nativeFrameProven: false,
  };
  saveReceipt(destination.root, receipt, true);
  try {
    fs.mkdirSync(path.join(destination.root, LICENSE_DIR));
    receipt.createdLicenseDirectory = true;
    saveReceipt(destination.root, receipt);
    for (const asset of prepared.assets) {
      const file = ownedFile(destination.root, asset.metadata.name);
      fs.copyFileSync(asset.source, file, fs.constants.COPYFILE_EXCL);
      receipt.createdFiles.push(asset.metadata);
      saveReceipt(destination.root, receipt);
      if (hashFile(file) !== asset.metadata.sha256)
        throw new Error('Staged runtime bytes changed during copy');
    }
    receipt.status = 'staged';
    saveReceipt(destination.root, receipt);
    return inspectRuntime(destination.root);
  } catch (error) {
    receipt.status = 'failed';
    receipt.recoveryConflicts = [];
    for (const file of [...receipt.createdFiles].reverse()) {
      try {
        const location = ownedFile(destination.root, file.name);
        if (hashFile(location) !== file.sha256)
          throw new Error('changed', { cause: error });
        fs.unlinkSync(location);
      } catch {
        receipt.recoveryConflicts.push(file.name);
      }
    }
    if (receipt.createdLicenseDirectory) {
      try {
        fs.rmdirSync(path.join(destination.root, LICENSE_DIR));
      } catch {
        /* Preserve nonempty or changed directories. */
      }
    }
    receipt.error = error.code ?? 'runtime-stage-failed';
    saveReceipt(destination.root, receipt);
    throw error;
  }
}

function inspectRuntime(appDirectory) {
  const destination = target(appDirectory);
  const receiptPath = path.join(destination.root, RECEIPT);
  const missing = REQUIRED.filter(
    (role) => !fs.existsSync(path.join(destination.root, FILE_NAMES[role])),
  ).map((role) => FILE_NAMES[role]);
  const receipt = fs.existsSync(receiptPath)
    ? readReceipt(destination.root)
    : null;
  let inputs = missing.length ? 'missing-inputs' : 'present-unmanaged';
  const modified = [];
  if (receipt) {
    if (
      receipt.status !== 'staged' ||
      receipt.appAsarSha256 !== destination.appAsarSha256
    )
      inputs = 'stage-not-valid';
    else {
      for (const file of receipt.createdFiles) {
        const location = ownedFile(destination.root, file.name);
        if (!fs.existsSync(location)) {
          if (!missing.includes(file.name)) missing.push(file.name);
        } else if (hashFile(regular(location).path) !== file.sha256)
          modified.push(file.name);
      }
      inputs = missing.length
        ? 'missing-inputs'
        : modified.length
          ? 'hash-mismatch'
          : 'hash-verified';
    }
  }
  const validStage =
    receipt?.status === 'staged' &&
    receipt.appAsarSha256 === destination.appAsarSha256;
  const pinned = (name) =>
    !!receipt?.createdFiles.some((file) => file.name === name);
  const binaryNames = REQUIRED.map((role) => FILE_NAMES[role]);
  const binaryInputs = binaryNames.some((name) => missing.includes(name))
    ? 'missing-inputs'
    : binaryNames.some((name) => modified.includes(name))
      ? 'hash-mismatch'
      : validStage && binaryNames.every(pinned)
        ? 'hash-verified'
        : 'not-verified';
  const settingsNames = [FILE_NAMES.config, FILE_NAMES.preset];
  const settingsCount = settingsNames.filter(pinned).length;
  const settingsMissing = settingsNames.some((name) => missing.includes(name));
  const settingsModified = settingsNames.some((name) =>
    modified.includes(name),
  );
  const settingsPreserved =
    validStage && settingsCount === 2 && !settingsMissing && !settingsModified;
  const settings = {
    status: !settingsCount
      ? 'not-carried'
      : settingsCount < 2
        ? 'partially-carried'
        : !validStage
          ? 'not-verified'
          : settingsMissing
            ? 'missing-inputs'
            : settingsModified
              ? 'hash-mismatch'
              : 'preserved-bytes',
    preserved: settingsPreserved,
    overlaySaveVerified: false,
  };
  if (inputs === 'hash-verified')
    inputs =
      binaryInputs !== 'hash-verified'
        ? 'stage-not-valid'
        : settingsPreserved
          ? 'setup-bytes-verified'
          : 'binary-only-verified';
  let addon = 'not-recorded';
  const log = path.join(destination.root, 'ReShade.log');
  if (
    fs.existsSync(log) &&
    (!receipt || fs.statSync(log).mtimeMs >= Date.parse(receipt.stagedAt))
  ) {
    const events = [
      ...fs
        .readFileSync(regular(log, 8 * 1024 ** 2).path, 'utf8')
        .matchAll(
          /(Registered|Unregistered) add-on "DLSS 5 Neural Rendering"/g,
        ),
    ];
    if (events.length)
      addon =
        events.at(-1)[1] === 'Registered'
          ? 'registration-recorded'
          : 'unregistration-recorded';
  }
  return {
    inputs,
    missing,
    modified,
    binaryInputs,
    settings,
    addon,
    stageId: receipt?.stageId ?? null,
    nativeFrame: {
      proven: false,
      status:
        'requires-correlated-native-evaluation-copy-and-visible-frame-evidence',
    },
  };
}

function rollbackRuntime(appDirectory) {
  const destination = target(appDirectory);
  const receipt = readReceipt(destination.root);
  if (receipt.status === 'rolled-back') return receipt;
  if (receipt.appAsarSha256 !== destination.appAsarSha256)
    throw new Error('Rollback target application changed');
  const present = receipt.createdFiles.filter((file) =>
    fs.existsSync(ownedFile(destination.root, file.name)),
  );
  for (const file of present) {
    if (
      hashFile(regular(ownedFile(destination.root, file.name)).path) !==
      file.sha256
    )
      throw new Error('Rollback refuses a modified runtime file: ' + file.name);
  }
  // Preflight every owned file before removing any; unrelated files stay intact.
  receipt.status = 'rollback-in-progress';
  saveReceipt(destination.root, receipt);
  try {
    for (const file of [...present].reverse())
      fs.unlinkSync(ownedFile(destination.root, file.name));
    const directory = path.join(destination.root, LICENSE_DIR);
    if (
      receipt.createdLicenseDirectory &&
      fs.existsSync(directory) &&
      fs.readdirSync(safePath(directory)).length === 0
    )
      fs.rmdirSync(directory);
  } catch (error) {
    receipt.status = 'rollback-incomplete';
    saveReceipt(destination.root, receipt);
    throw error;
  }
  receipt.status = 'rolled-back';
  receipt.rolledBackAt = new Date().toISOString();
  saveReceipt(destination.root, receipt);
  return receipt;
}

const PROJECT_ENROLLMENT = '.renodx-carry-forward.json';

function enrollmentPath(scope, projectDirectory, env) {
  if (scope === 'project') {
    const root = safePath(projectDirectory);
    if (!fs.lstatSync(root).isDirectory())
      throw new Error('Enrollment needs an existing project directory');
    return path.join(root, PROJECT_ENROLLMENT);
  }
  if (scope !== 'user')
    throw new Error('Enrollment scope must be project or user');
  if (!nonempty(env.LOCALAPPDATA))
    throw new Error('Per-user enrollment requires explicit LOCALAPPDATA');
  return path.join(
    safePath(env.LOCALAPPDATA),
    'VRM-Sandbox',
    'packaging',
    'renodx-carry-forward.json',
  );
}

function readEnrollment(recordPath, scope) {
  const record = jsonFile(recordPath);
  if (
    record.schema !== 'vrm-sandbox.renodx-enrollment.v1' ||
    record.scope !== scope ||
    record.settingsRequired !== true ||
    !sha(record.manifestSha256)
  )
    throw new Error('Invalid RenoDX carry-forward enrollment');
  const manifestPath = regular(record.manifestPath, 1024 * 1024).path;
  if (hashFile(manifestPath) !== record.manifestSha256)
    throw new Error(
      'Enrolled RenoDX manifest changed; preserve and explicitly refresh enrollment',
    );
  return { ...record, manifestPath };
}

function enrollRuntime(
  manifestPath,
  { scope, projectDirectory, env = process.env } = {},
) {
  const recordPath = enrollmentPath(scope, projectDirectory, env);
  const manifest = regular(manifestPath, 1024 * 1024).path;
  const prepared = prepareRuntime(manifest, 'package-private', {
    requireSettings: true,
  });
  if (fs.lstatSync(recordPath, { throwIfNoEntry: false })) {
    const existing = readEnrollment(recordPath, scope);
    if (
      path.relative(existing.manifestPath, manifest) ||
      existing.manifestSha256 !== prepared.manifestSha256
    )
      throw new Error(
        'Existing enrollment differs; preserve it before an explicit replacement',
      );
    return { scope, recordPath, manifestSha256: existing.manifestSha256 };
  }
  fs.mkdirSync(safePath(path.dirname(recordPath)), { recursive: true });
  fs.writeFileSync(
    recordPath,
    JSON.stringify(
      {
        schema: 'vrm-sandbox.renodx-enrollment.v1',
        scope,
        manifestPath: manifest,
        manifestSha256: prepared.manifestSha256,
        settingsRequired: true,
      },
      null,
      2,
    ) + '\n',
    { flag: 'wx' },
  );
  return { scope, recordPath, manifestSha256: prepared.manifestSha256 };
}

function resolveCarryForward(projectDirectory, env) {
  const candidates = [
    {
      scope: 'project',
      recordPath: enrollmentPath('project', projectDirectory, env),
    },
  ];
  if (nonempty(env.LOCALAPPDATA))
    candidates.push({
      scope: 'user',
      recordPath: enrollmentPath('user', projectDirectory, env),
    });
  const explicit = env.VRM_SANDBOX_RENODX_MANIFEST;
  for (const candidate of candidates) {
    if (!fs.lstatSync(candidate.recordPath, { throwIfNoEntry: false }))
      continue;
    try {
      const record = readEnrollment(candidate.recordPath, candidate.scope);
      if (explicit && path.relative(safePath(explicit), record.manifestPath))
        throw new Error('Explicit manifest conflicts with selected enrollment');
      return {
        manifestPath: record.manifestPath,
        options: {
          requireSettings: true,
          carryForward: {
            scope: candidate.scope,
            enrollmentSha256: hashFile(candidate.recordPath),
          },
        },
      };
    } catch (error) {
      throw new Error(
        'Enrolled RenoDX carry-forward failed (' +
          candidate.scope +
          '): ' +
          error.message,
        { cause: error },
      );
    }
  }
  return explicit ? { manifestPath: safePath(explicit), options: {} } : null;
}

function afterPackRenoDx(context, env = process.env) {
  if (context.electronPlatformName !== 'win32') return null;
  const selected = resolveCarryForward(context.packager?.projectDir, env);
  if (!selected) return null;
  try {
    return stageRuntime(selected.manifestPath, context.appOutDir, {
      purpose: 'package-private',
      ...selected.options,
    });
  } catch (error) {
    if (!selected.options.requireSettings) throw error;
    throw new Error(
      'Enrolled RenoDX carry-forward staging failed: ' + error.message,
      { cause: error },
    );
  }
}

module.exports = {
  FILE_NAMES,
  RECEIPT,
  hashFile,
  prepareRuntime,
  stageRuntime,
  inspectRuntime,
  rollbackRuntime,
  afterPackRenoDx,
  enrollRuntime,
  resolveCarryForward,
};

if (require.main === module) {
  try {
    const [operation, first, second, purpose, ...extra] = process.argv.slice(2);
    if (
      extra.length ||
      !first ||
      (operation === 'enroll'
        ? !['project', 'user'].includes(second) ||
          (second === 'project' ? !purpose : !!purpose)
        : operation === 'stage'
          ? !second
          : second || purpose)
    )
      throw new Error(
        'Usage: enroll MANIFEST project PROJECT_DIR | enroll MANIFEST user | stage MANIFEST APP_DIR [local-install|package-private] | inspect APP_DIR | rollback APP_DIR',
      );
    const result =
      operation === 'enroll'
        ? enrollRuntime(first, { scope: second, projectDirectory: purpose })
        : operation === 'stage'
          ? stageRuntime(first, second, { purpose: purpose ?? 'local-install' })
          : operation === 'inspect'
            ? inspectRuntime(first)
            : operation === 'rollback'
              ? rollbackRuntime(first)
              : null;
    if (!result) throw new Error('Unknown runtime operation');
    console.log(JSON.stringify(result, null, 2));
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
