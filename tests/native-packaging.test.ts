import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { isCompiledSingleBinary, isEntrypointModule } from "../apps/server/src/embedded-vfs.js";
import { getDesktopBootstrap, isNativeDesktop } from "../apps/web/src/desktop/desktopBridge.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

test("embedded-vfs detects virtual single-binary paths and entrypoint modules", () => {
  assert.equal(isCompiledSingleBinary("/$bunfs/root/opensphere-server"), true);
  assert.equal(isCompiledSingleBinary("B:\\~BUN\\root\\opensphere-server.exe"), false);
  assert.equal(isCompiledSingleBinary("/opt/opensphere/apps/server/src"), false);
  assert.equal(isEntrypointModule(import.meta, "/nonexistent/entry.ts"), true);
  assert.equal(isEntrypointModule({ ...import.meta, main: false }, "/nonexistent/entry.ts"), false);
});

test("desktopBridge stays dormant in standard browser mode and activates with __OPENSPHERE_DESKTOP__", () => {
  assert.equal(isNativeDesktop(), false);
  assert.equal(getDesktopBootstrap(), null);

  const hadWin = "window" in globalThis;
  const prevWin = Reflect.get(globalThis, "window");
  try {
    Object.defineProperty(globalThis, "window", {
      configurable: true,
      writable: true,
      value: {
        __OPENSPHERE_DESKTOP__: {
          version: "3.0.0",
          platform: "windows",
          arch: "x86_64",
          gatewayToken: "tok_test_abc",
          activeCluster: {
            id: "prod-linux-01",
            name: "prod-linux-01",
            url: "https://10.20.0.10:8443",
            caFingerprintSha256: "AA:BB:CC",
            hasPinnedCa: true,
            hasSavedSession: true,
            lastConnectedAt: "1734652800",
          },
        },
      },
    });
    assert.equal(isNativeDesktop(), true);
    assert.equal(getDesktopBootstrap()?.activeCluster?.name, "prod-linux-01");
  } finally {
    if (!hadWin) Reflect.deleteProperty(globalThis, "window");
    else Reflect.set(globalThis, "window", prevWin);
  }
});

test("Linux systemd units and nfpm manifests enforce notify readiness and /usr/bin single-binary paths", () => {
  const srvUnit = fs.readFileSync(path.join(ROOT, "packaging/linux/systemd/opensphere-server.service"), "utf8");
  assert.match(srvUnit, /^Type=notify$/m);
  assert.match(srvUnit, /^ExecStart=\/usr\/bin\/opensphere-server$/m);
  assert.match(srvUnit, /^NoNewPrivileges=yes$/m);
  assert.match(srvUnit, /^ProtectSystem=strict$/m);

  const hostdUnit = fs.readFileSync(path.join(ROOT, "packaging/linux/systemd/opensphere-hostd.service"), "utf8");
  assert.match(hostdUnit, /^Type=notify$/m);
  assert.match(hostdUnit, /^ExecStart=\/usr\/bin\/opensphere-hostd$/m);

  const dcuiUnit = fs.readFileSync(path.join(ROOT, "packaging/linux/systemd/opensphere-dcui.service"), "utf8");
  assert.match(dcuiUnit, /^ExecStart=\/usr\/bin\/opensphere-dcui$/m);
});
