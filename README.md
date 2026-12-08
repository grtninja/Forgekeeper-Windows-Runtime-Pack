# Forgekeeper Offline Windows Runtime Pack

Offline Node.js CLI and reusable module for staging an operator-supplied
ReShade/RenoDX/neural-rendering runtime next to an eligible Windows application.
It validates expected SHA-256, version and local license-review records,
records ownership, and supports rollback. It does not load a DLL, install a
driver, certify license rights, or prove neural rendering. Use it only on an
application and files you control. No runtime binaries or game files are included.
### Try it without touching an installed app

Run the included Node.js tests first. They exercise staging, inspection, and rollback against local fixtures, without needing a game or downloading any vendor binaries. Then use the [quick start](#quick-start) with files you control.

This is a packaging and rollback tool. The tests check the offline workflow, not whether an installed runtime renders or performs as expected.

## Quick start

Use Node.js 20+ and absolute local paths for the manifest and target app directory.
See the test fixture for the local manifest and license-review schema. Fixture
bytes are not working binaries and cannot be used as runtime inputs.

```text
node renodx-app-local.cjs stage MANIFEST APP_DIR
node renodx-app-local.cjs inspect APP_DIR
node renodx-app-local.cjs rollback APP_DIR
node --test renodx-app-local.test.cjs
```

The default purpose is local installation. Private package staging is separate,
requires explicit input-specific permission records, and does not imply public
redistribution rights. Acquire your own files through authorized sources and
don't share local manifests, licenses or paths inadvertently. Tests cover
offline staging, not live rendering or a particular third-party release.

First-party tooling extracted from Forgekeeper's VRM Sandbox work under MIT.
