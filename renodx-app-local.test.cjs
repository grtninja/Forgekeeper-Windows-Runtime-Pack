// SPDX-License-Identifier: MIT
// Disposable byte fixtures test file policy; no fixture represents GPU output.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const test = require('node:test');
const runtime = require('./renodx-app-local.cjs');

const hash = (bytes) => crypto.createHash('sha256').update(bytes).digest('hex');
const writeJson = (file, value) =>
  fs.writeFileSync(file, JSON.stringify(value));
function fixture(t, { redistribution = true } = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'vrm-renodx-fixture-'));
  t.after(() => {
    const resolved = fs.realpathSync(root);
    assert.equal(
      path.dirname(resolved).toLowerCase(),
      fs.realpathSync(os.tmpdir()).toLowerCase(),
    );
    assert.match(path.basename(resolved), /^vrm-renodx-fixture-/);
    fs.rmSync(resolved, { recursive: true, force: true });
  });
  const app = path.join(root, 'app');
  const inputs = path.join(root, 'inputs');
  fs.mkdirSync(path.join(app, 'resources'), { recursive: true });
  fs.mkdirSync(inputs);
  fs.writeFileSync(
    path.join(app, 'VRM Sandbox.exe'),
    'fixture application identity; never executed',
  );
  fs.writeFileSync(
    path.join(app, 'resources/app.asar'),
    'fixture code identity; never imported',
  );
  const files = [];
  for (const [index, role] of ['reshade', 'renodx', 'nr'].entries()) {
    const bytes = Buffer.alloc(512);
    bytes.write('MZ');
    bytes.writeUInt32LE(128, 60);
    bytes.writeUInt32LE(0x4550, 128);
    bytes.writeUInt16LE(0x8664, 132);
    bytes.writeUInt16LE(240, 148);
    bytes.writeUInt16LE(0x2000, 150);
    bytes.writeUInt16LE(0x20b, 152);
    bytes[500] = index;
    const source = path.join(inputs, runtime.FILE_NAMES[role]);
    const license = path.join(inputs, `${role}-license.txt`);
    const review = path.join(inputs, `${role}-review.json`);
    fs.writeFileSync(source, bytes);
    fs.writeFileSync(
      license,
      'Fixture license only; no third-party runtime rights asserted.',
    );
    const licenseSha256 = runtime.hashFile(license);
    const decision = {
      schema: 'vrm-sandbox.runtime-license-review.v1',
      verified: true,
      artifactSha256: hash(bytes),
      source: 'fixture-source-v1',
      version: 'fixture-v1',
      licenseId: 'LicenseRef-TestFixture',
      licenseSha256,
      allowedUses: ['local-install', 'package-private'],
      redistributionEstablished: redistribution,
    };
    writeJson(review, decision);
    files.push({
      role,
      source,
      bytes: bytes.length,
      sha256: hash(bytes),
      version: 'fixture-v1',
      provenance: {
        source: decision.source,
        licenseId: decision.licenseId,
        licenseFile: license,
        licenseSha256,
        reviewFile: review,
        reviewSha256: runtime.hashFile(review),
      },
    });
  }
  const manifest = { schema: 'vrm-sandbox.renodx-runtime.v1', files };
  const manifestPath = path.join(inputs, 'runtime.json');
  const save = () => writeJson(manifestPath, manifest);
  save();
  return { root, app, inputs, manifest, manifestPath, save };
}

test('complete required inputs stage beside EXE with sanitized receipt and owned rollback', (t) => {
  const f = fixture(t);
  for (const [role, contents] of [
    ['config', '[GENERAL]\nFixture=unchanged\n'],
    ['preset', ''],
  ]) {
    const source = path.join(f.inputs, runtime.FILE_NAMES[role]);
    fs.writeFileSync(source, contents);
    f.manifest.files.push({
      role,
      source,
      bytes: Buffer.byteLength(contents),
      sha256: hash(contents),
      version: 'operator-fixture',
    });
  }
  f.save();
  fs.writeFileSync(path.join(f.app, 'keep-user-file.txt'), 'preserve');
  const result = runtime.stageRuntime(f.manifestPath, f.app);
  assert.equal(result.inputs, 'setup-bytes-verified');
  assert.equal(result.settings.preserved, true);
  assert.equal(result.nativeFrame.proven, false);
  for (const item of f.manifest.files)
    assert.equal(
      runtime.hashFile(path.join(f.app, runtime.FILE_NAMES[item.role])),
      item.sha256,
    );
  const receiptText = fs.readFileSync(
    path.join(f.app, runtime.RECEIPT),
    'utf8',
  );
  assert.ok(!receiptText.includes(f.inputs));
  const receipt = JSON.parse(receiptText);
  assert.equal(receipt.createdFiles.length, 8);
  assert.equal(receipt.runtimeLoaded, false);
  assert.equal(runtime.rollbackRuntime(f.app).status, 'rolled-back');
  assert.equal(runtime.rollbackRuntime(f.app).status, 'rolled-back');
  assert.equal(
    fs.readFileSync(path.join(f.app, 'keep-user-file.txt'), 'utf8'),
    'preserve',
  );
  assert.equal(fs.existsSync(path.join(f.app, 'dxgi.dll')), false);
  assert.ok(fs.existsSync(f.manifest.files[0].source));
});

test('packaging requires exact rights review while local-install permission stays separate', (t) => {
  const f = fixture(t, { redistribution: false });
  assert.throws(
    () =>
      runtime.afterPackRenoDx(
        {
          electronPlatformName: 'win32',
          appOutDir: f.app,
          packager: { projectDir: f.root },
        },
        { VRM_SANDBOX_RENODX_MANIFEST: f.manifestPath },
      ),
    /authorize this exact use/,
  );
  assert.equal(fs.existsSync(path.join(f.app, runtime.RECEIPT)), false);
  assert.equal(
    runtime.stageRuntime(f.manifestPath, f.app).inputs,
    'binary-only-verified',
  );
});

test('missing, unreviewed, changed and non-x64 inputs fail before any destination write', (t) => {
  for (const kind of [
    'missing-role',
    'missing-review',
    'changed',
    'wrong-machine',
  ]) {
    const f = fixture(t);
    if (kind === 'missing-role') f.manifest.files.pop();
    if (kind === 'missing-review') delete f.manifest.files[0].provenance;
    if (kind === 'changed')
      fs.appendFileSync(f.manifest.files[0].source, 'changed');
    if (kind === 'wrong-machine') {
      const item = f.manifest.files[0];
      const bytes = fs.readFileSync(item.source);
      bytes.writeUInt16LE(0x14c, 132);
      fs.writeFileSync(item.source, bytes);
      item.sha256 = hash(bytes);
    }
    f.save();
    assert.throws(() => runtime.stageRuntime(f.manifestPath, f.app));
    assert.equal(fs.existsSync(path.join(f.app, runtime.RECEIPT)), false, kind);
    assert.equal(fs.existsSync(path.join(f.app, 'dxgi.dll')), false, kind);
  }
});

test('existing proxy, addon, config, case collision or receipt is preserved', (t) => {
  for (const name of [
    'dxgi.dll',
    'DXGI.DLL',
    'renodx-dlss5.addon64',
    'ReShade.ini',
    'd3d11.dll',
    runtime.RECEIPT,
  ]) {
    const f = fixture(t);
    fs.writeFileSync(path.join(f.app, name), 'existing owner');
    assert.throws(
      () => runtime.stageRuntime(f.manifestPath, f.app),
      /collision/,
    );
    assert.equal(
      fs.readFileSync(path.join(f.app, name), 'utf8'),
      'existing owner',
    );
  }
});

test('copy failure removes only this stage unchanged files and preserves rollback receipt', (t) => {
  const f = fixture(t);
  const original = fs.copyFileSync;
  let calls = 0;
  fs.copyFileSync = (...args) => {
    if (++calls === 3) throw new Error('fixture copy failure');
    return original(...args);
  };
  try {
    assert.throws(
      () => runtime.stageRuntime(f.manifestPath, f.app),
      /fixture copy failure/,
    );
  } finally {
    fs.copyFileSync = original;
  }
  const receipt = JSON.parse(
    fs.readFileSync(path.join(f.app, runtime.RECEIPT), 'utf8'),
  );
  assert.equal(receipt.status, 'failed');
  assert.equal(fs.existsSync(path.join(f.app, 'dxgi.dll')), false);
  assert.equal(runtime.rollbackRuntime(f.app).status, 'rolled-back');
});

test('rollback preflights all hashes and refuses application or input replacement', (t) => {
  const f = fixture(t);
  runtime.stageRuntime(f.manifestPath, f.app);
  fs.appendFileSync(path.join(f.app, 'nvngx_dlssnr.dll'), 'new owner');
  assert.throws(() => runtime.rollbackRuntime(f.app), /modified runtime file/);
  assert.ok(fs.existsSync(path.join(f.app, 'dxgi.dll')));
  assert.equal(runtime.inspectRuntime(f.app).inputs, 'hash-mismatch');
  fs.writeFileSync(path.join(f.app, 'resources/app.asar'), 'new application');
  assert.throws(() => runtime.rollbackRuntime(f.app), /application changed/);
});

test('missing input, addon registration and neural frame evidence remain separate', (t) => {
  const f = fixture(t);
  assert.equal(runtime.inspectRuntime(f.app).inputs, 'missing-inputs');
  runtime.stageRuntime(f.manifestPath, f.app);
  fs.writeFileSync(
    path.join(f.app, 'ReShade.log'),
    'Registered add-on "DLSS 5 Neural Rendering"\nNR active: true\ninline feature 18 evaluation succeeded\n',
  );
  const logTime = new Date(Date.now() + 1000);
  fs.utimesSync(path.join(f.app, 'ReShade.log'), logTime, logTime);
  const registered = runtime.inspectRuntime(f.app);
  assert.equal(registered.addon, 'registration-recorded');
  assert.equal(
    registered.nativeFrame.proven,
    false,
    'log statements never substitute for completed/correlated/presented frames',
  );
  fs.appendFileSync(
    path.join(f.app, 'ReShade.log'),
    'Unregistered add-on "DLSS 5 Neural Rendering".\n',
  );
  fs.utimesSync(path.join(f.app, 'ReShade.log'), logTime, logTime);
  assert.equal(runtime.inspectRuntime(f.app).addon, 'unregistration-recorded');
  fs.unlinkSync(path.join(f.app, 'nvngx_dlssnr.dll'));
  assert.equal(runtime.inspectRuntime(f.app).inputs, 'missing-inputs');
});

test('non-Windows and unenrolled builds are inert; explicit Windows staging verifies inputs', (t) => {
  const f = fixture(t);
  assert.equal(
    runtime.afterPackRenoDx(
      { electronPlatformName: 'linux', appOutDir: f.app },
      { VRM_SANDBOX_RENODX_MANIFEST: f.manifestPath },
    ),
    null,
  );
  assert.equal(
    runtime.afterPackRenoDx(
      {
        electronPlatformName: 'win32',
        appOutDir: f.app,
        packager: { projectDir: f.root },
      },
      {},
    ),
    null,
  );
  assert.equal(
    runtime.afterPackRenoDx(
      {
        electronPlatformName: 'win32',
        appOutDir: f.app,
        packager: { projectDir: f.root },
      },
      { VRM_SANDBOX_RENODX_MANIFEST: f.manifestPath },
    ).inputs,
    'binary-only-verified',
  );
});

test('runtime inputs and target reject redirects before staging', (t) => {
  const f = fixture(t);
  const linked = path.join(f.root, 'redirect');
  fs.symlinkSync(
    f.app,
    linked,
    process.platform === 'win32' ? 'junction' : 'dir',
  );
  assert.throws(
    () => runtime.stageRuntime(f.manifestPath, linked),
    /symlinks or junctions/,
  );
});

test('the standalone Windows after-pack helper carries enrolled settings', async (t) => {
  const f = fixture(t);
  supplySettings(f);
  runtime.enrollRuntime(f.manifestPath, {
    scope: 'project',
    projectDirectory: f.root,
  });
  const afterPack = runtime.afterPackRenoDx;
  const context = {
    electronPlatformName: 'win32',
    appOutDir: f.app,
    packager: { projectDir: f.root },
  };
  const previous = {
    mode: process.env.VRM_SANDBOX_PACKAGE_MODE,
    manifest: process.env.VRM_SANDBOX_RENODX_MANIFEST,
    native: process.env.VRM_SANDBOX_REQUIRE_NATIVE_HOST,
    localAppData: process.env.LOCALAPPDATA,
  };
  try {
    process.env.VRM_SANDBOX_PACKAGE_MODE = 'signed';
    delete process.env.VRM_SANDBOX_RENODX_MANIFEST;
    process.env.VRM_SANDBOX_REQUIRE_NATIVE_HOST = '0';
    process.env.LOCALAPPDATA = f.root;
    await afterPack(context);
    const result = runtime.inspectRuntime(f.app);
    assert.equal(result.inputs, 'setup-bytes-verified');
    assert.equal(result.settings.preserved, true);
    assert.equal(result.settings.overlaySaveVerified, false);
    assert.equal(result.nativeFrame.proven, false);
  } finally {
    for (const [key, value] of [
      ['VRM_SANDBOX_PACKAGE_MODE', previous.mode],
      ['VRM_SANDBOX_RENODX_MANIFEST', previous.manifest],
      ['VRM_SANDBOX_REQUIRE_NATIVE_HOST', previous.native],
      ['LOCALAPPDATA', previous.localAppData],
    ]) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
});

function supplySettings(f) {
  for (const [role, contents] of [
    ['config', '[GENERAL]\nKeepThisSetting=1\n'],
    ['preset', ''],
  ]) {
    const source = path.join(f.inputs, runtime.FILE_NAMES[role]);
    fs.writeFileSync(source, contents);
    f.manifest.files.push({
      role,
      source,
      bytes: Buffer.byteLength(contents),
      sha256: hash(contents),
      version: 'fixture-settings',
    });
  }
  f.save();
}

function enrolledFixture(f, scope = 'project') {
  const localAppData = path.join(f.root, 'fixture-localappdata');
  fs.mkdirSync(localAppData, { recursive: true });
  const record =
    scope === 'project'
      ? path.join(f.root, '.renodx-carry-forward.json')
      : path.join(
          localAppData,
          'VRM-Sandbox',
          'packaging',
          'renodx-carry-forward.json',
        );
  fs.mkdirSync(path.dirname(record), { recursive: true });
  writeJson(record, {
    schema: 'vrm-sandbox.renodx-enrollment.v1',
    scope,
    manifestPath: f.manifestPath,
    manifestSha256: runtime.hashFile(f.manifestPath),
    settingsRequired: true,
  });
  return {
    record,
    env: { LOCALAPPDATA: localAppData },
    context: {
      electronPlatformName: 'win32',
      appOutDir: f.app,
      packager: { projectDir: f.root },
    },
  };
}

test('ordinary enrolled build reuses project setup without the one-shot environment variable', (t) => {
  const f = fixture(t);
  supplySettings(f);
  const enrolled = enrolledFixture(f);
  const result = runtime.afterPackRenoDx(enrolled.context, enrolled.env);
  assert.equal(result?.inputs, 'setup-bytes-verified');
  assert.equal(result?.settings.preserved, true);
  assert.equal(result?.binaryInputs, 'hash-verified');
  assert.equal(result?.settings.overlaySaveVerified, false);
  assert.equal(result?.nativeFrame.proven, false);
  const receipt = JSON.parse(
    fs.readFileSync(path.join(f.app, runtime.RECEIPT), 'utf8'),
  );
  assert.equal(receipt.carryForward.scope, 'project');
  assert.ok(!JSON.stringify(receipt).includes(f.manifestPath));
});

test('binary-only staging never claims the existing settings were preserved', (t) => {
  const f = fixture(t);
  const result = runtime.stageRuntime(f.manifestPath, f.app);
  assert.equal(result.inputs, 'binary-only-verified');
  assert.equal(result.binaryInputs, 'hash-verified');
  assert.equal(result.settings.preserved, false);
  assert.equal(result.settings.status, 'not-carried');
});

test('ordinary build resolves per-user enrollment while project enrollment has deterministic precedence', (t) => {
  const f = fixture(t);
  supplySettings(f);
  const user = enrolledFixture(f, 'user');
  assert.equal(
    runtime.afterPackRenoDx(user.context, user.env)?.settings.preserved,
    true,
  );
  const g = fixture(t);
  supplySettings(g);
  const project = enrolledFixture(g);
  const invalidUser = path.join(
    project.env.LOCALAPPDATA,
    'VRM-Sandbox',
    'packaging',
  );
  fs.mkdirSync(invalidUser, { recursive: true });
  fs.writeFileSync(
    path.join(invalidUser, 'renodx-carry-forward.json'),
    '{ invalid lower priority record',
  );
  assert.equal(
    runtime.afterPackRenoDx(project.context, project.env)?.settings.preserved,
    true,
  );
});

test('broken selected enrollment fails visibly and cannot silently fall back or be bypassed', (t) => {
  for (const kind of [
    'invalid-record',
    'missing-manifest',
    'changed-manifest',
    'missing-required-input',
    'missing-settings',
    'conflicting-environment',
  ]) {
    const f = fixture(t);
    if (kind !== 'missing-settings') supplySettings(f);
    const enrolled = enrolledFixture(f);
    if (kind === 'invalid-record') fs.writeFileSync(enrolled.record, '{}');
    if (kind === 'missing-manifest') fs.unlinkSync(f.manifestPath);
    if (kind === 'changed-manifest') fs.appendFileSync(f.manifestPath, ' ');
    if (kind === 'missing-required-input')
      fs.unlinkSync(f.manifest.files[2].source);
    if (kind === 'conflicting-environment')
      enrolled.env.VRM_SANDBOX_RENODX_MANIFEST = path.join(
        f.root,
        'different.json',
      );
    assert.throws(
      () => runtime.afterPackRenoDx(enrolled.context, enrolled.env),
      /enroll|Enrol|carry-forward/i,
      kind,
    );
    assert.equal(fs.existsSync(path.join(f.app, runtime.RECEIPT)), false, kind);
  }
});

test('explicit enrollment validates complete setup and preserves an existing record', (t) => {
  const f = fixture(t);
  assert.throws(
    () =>
      runtime.enrollRuntime(f.manifestPath, {
        scope: 'project',
        projectDirectory: f.root,
      }),
    /settings|config|preset/i,
  );
  assert.equal(
    fs.existsSync(path.join(f.root, '.renodx-carry-forward.json')),
    false,
  );
  supplySettings(f);
  const record = runtime.enrollRuntime(f.manifestPath, {
    scope: 'project',
    projectDirectory: f.root,
  });
  const before = fs.readFileSync(record.recordPath, 'utf8');
  assert.equal(
    runtime.enrollRuntime(f.manifestPath, {
      scope: 'project',
      projectDirectory: f.root,
    }).manifestSha256,
    record.manifestSha256,
  );
  fs.appendFileSync(f.manifestPath, ' ');
  assert.throws(
    () =>
      runtime.enrollRuntime(f.manifestPath, {
        scope: 'project',
        projectDirectory: f.root,
      }),
    /existing|changed|preserve/i,
  );
  assert.equal(fs.readFileSync(record.recordPath, 'utf8'), before);
});

test('per-user enrollment derives only the explicit LOCALAPPDATA root and requires it', (t) => {
  const f = fixture(t);
  supplySettings(f);
  assert.throws(
    () => runtime.enrollRuntime(f.manifestPath, { scope: 'user', env: {} }),
    /LOCALAPPDATA/,
  );
  const localAppData = path.join(f.root, 'explicit-user-root');
  fs.mkdirSync(localAppData);
  const result = runtime.enrollRuntime(f.manifestPath, {
    scope: 'user',
    env: { LOCALAPPDATA: localAppData },
  });
  assert.equal(
    result.recordPath,
    path.join(
      localAppData,
      'VRM-Sandbox',
      'packaging',
      'renodx-carry-forward.json',
    ),
  );
});

test('settings evidence distinguishes partial, missing and changed snapshots from verified binary bytes', (t) => {
  for (const kind of ['partial', 'missing', 'changed']) {
    const f = fixture(t);
    supplySettings(f);
    if (kind === 'partial') {
      f.manifest.files = f.manifest.files.filter(
        (item) => item.role !== 'preset',
      );
      f.save();
    }
    runtime.stageRuntime(f.manifestPath, f.app);
    const config = path.join(f.app, runtime.FILE_NAMES.config);
    if (kind === 'missing') fs.unlinkSync(config);
    if (kind === 'changed') fs.appendFileSync(config, 'changed');
    const result = runtime.inspectRuntime(f.app);
    assert.equal(result.binaryInputs, 'hash-verified', kind);
    assert.equal(result.settings.preserved, false, kind);
    assert.equal(
      result.settings.status,
      {
        partial: 'partially-carried',
        missing: 'missing-inputs',
        changed: 'hash-mismatch',
      }[kind],
    );
    assert.equal(result.settings.overlaySaveVerified, false, kind);
    assert.equal(result.nativeFrame.proven, false, kind);
  }
});
