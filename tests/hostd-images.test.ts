import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { createHostdApp } from "../apps/hostd/src/index.js";

test("hostd image library: base_image / seed_iso by plain name only, kept on the VM record", async () => {
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), "hostd-images-"));
  fs.mkdirSync(path.join(stateDir, "images"), { recursive: true });
  fs.writeFileSync(path.join(stateDir, "images", "noble-cloudimg.img"), Buffer.alloc(1024));
  fs.writeFileSync(path.join(stateDir, "images", "seed-demo.iso"), Buffer.alloc(1024));
  const hostd = createHostdApp({ host: "127.0.0.1", port: 0, advertiseHost: "127.0.0.1", stateDir, token: "t" });
  const port = await hostd.listen();
  const post = async (body: Record<string, unknown>) => {
    const r = await fetch(`http://127.0.0.1:${port}/host/v1/vms`, { method: "POST", headers: { authorization: "Bearer t", "content-type": "application/json" }, body: JSON.stringify(body) });
    return { status: r.status, json: (await r.json()) as Record<string, any> };
  };
  try {
    for (const bad of ["../../etc/passwd", "/etc/shadow", "images/../x", ".hidden"]) {
      const r = await post({ name: "bad", base_image: bad, disk_gb: 1 });
      assert.ok(r.status >= 400, `${bad} must be refused`);
      assert.match(String(r.json.error ?? r.json.detail ?? ""), /plain file name/);
    }
    const missing = await post({ name: "missing", base_image: "nope.img", disk_gb: 1 });
    assert.ok(missing.status >= 400);
    assert.match(String(missing.json.error ?? ""), /not found/);

    const ok = await post({ name: "ubuntu-demo", base_image: "noble-cloudimg.img", seed_iso: "seed-demo.iso", disk_gb: 2 });
    assert.ok(ok.status < 300, JSON.stringify(ok.json));
    const vm = ok.json.vm ?? ok.json;
    assert.equal(path.basename(String(vm.base_image)), "noble-cloudimg.img");
    assert.equal(path.basename(String(vm.seed_iso)), "seed-demo.iso");
    assert.equal(path.dirname(String(vm.base_image)), path.join(stateDir, "images"), "resolved inside the image library");
  } finally {
    await hostd.close();
    fs.rmSync(stateDir, { recursive: true, force: true });
  }
});

test("hostd defaults to loopback and rejects unauthenticated remote binds", async () => {
  const keys = ["OPENSPHERE_HOSTD_HOST", "OPENSPHERE_HOSTD_VNC_BIND", "OPENSPHERE_HOSTD_TOKEN", "OPENSPHERE_HOSTD_ALLOW_INSECURE_NO_AUTH"] as const;
  const previous = keys.map((key) => process.env[key]);
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), "hostd-auth-"));
  for (const key of keys) delete process.env[key];
  try {
    const hostd = createHostdApp({ port: 0, stateDir });
    try {
      assert.equal(hostd.host, "127.0.0.1");
      assert.equal(hostd.vncBindHost, "127.0.0.1");
      const port = await hostd.listen();
      const address = hostd.server.address();
      assert.ok(address && typeof address === "object");
      assert.equal(address.address, "127.0.0.1");
      assert.ok(port > 0);
      await assert.rejects(hostd.listen(0, "0.0.0.0"), /requires OPENSPHERE_HOSTD_TOKEN/);
    } finally {
      await hostd.close();
    }
    for (const token of ["", "   "]) {
      assert.throws(() => createHostdApp({ host: "0.0.0.0", token, stateDir }), /requires OPENSPHERE_HOSTD_TOKEN/);
    }
    for (const host of ["127.0.0.1", "::1", "[::1]", "localhost"]) {
      const loopback = createHostdApp({ host, token: "", stateDir });
      assert.equal(loopback.vncBindHost, "127.0.0.1");
      await loopback.close();
    }
    const remote = createHostdApp({ host: "0.0.0.0", token: "secret", stateDir });
    assert.equal(remote.vncBindHost, "0.0.0.0");
    await remote.close();
    const optedIn = createHostdApp({ host: "0.0.0.0", token: "", allowUnauthenticatedRemote: true, stateDir });
    await optedIn.close();
    process.env.OPENSPHERE_HOSTD_ALLOW_INSECURE_NO_AUTH = "1";
    const envOptedIn = createHostdApp({ host: "0.0.0.0", token: "", stateDir });
    await envOptedIn.close();
  } finally {
    keys.forEach((key, index) => {
      if (previous[index] === undefined) delete process.env[key];
      else process.env[key] = previous[index];
    });
    fs.rmSync(stateDir, { recursive: true, force: true });
  }
});

test("hostd listens on a bracketed IPv6 loopback address", async (t) => {
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), "hostd-ipv6-"));
  const hostd = createHostdApp({ host: "[::1]", vncBindHost: "[::1]", port: 0, token: "", stateDir });
  try {
    assert.equal(hostd.host, "::1");
    assert.equal(hostd.vncBindHost, "::1");
    let port: number;
    try {
      port = await hostd.listen();
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EADDRNOTAVAIL") throw error;
      t.skip("IPv6 loopback is unavailable");
      return;
    }
    assert.equal((await fetch(`http://[::1]:${port}/host/v1/health`)).status, 200);
  } finally {
    await hostd.close();
    fs.rmSync(stateDir, { recursive: true, force: true });
  }
});

test("appliance hostd service supplies overridable network bind defaults", () => {
  const contents = fs.readFileSync(new URL("../appliance/opensphere-host/rootfs/systemd/opensphere-hostd.service", import.meta.url), "utf8");
  const lines = contents.split("\n");
  const envFile = lines.indexOf("EnvironmentFile=-/etc/opensphere/hostd.env");
  assert.ok(envFile >= 0);
  for (const setting of ["Environment=OPENSPHERE_HOSTD_HOST=0.0.0.0", "Environment=OPENSPHERE_HOSTD_VNC_BIND=0.0.0.0"]) {
    const index = lines.indexOf(setting);
    assert.ok(index >= 0 && index < envFile, `${setting} must precede EnvironmentFile`);
  }
  assert.ok(!contents.includes("\r"));
});

test("hostd authenticates remote API requests and keeps health public", async () => {
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), "hostd-auth-"));
  const hostd = createHostdApp({ host: "0.0.0.0", port: 0, token: "short-token", stateDir });
  try {
    const port = await hostd.listen();
    const url = `http://127.0.0.1:${port}`;
    assert.equal((await fetch(`${url}/host/v1/health`)).status, 200);
    for (const authorization of [undefined, "Bearer wrong", "Bearer short-toke", "Basic short-token"]) {
      const headers = new Headers();
      if (authorization) headers.set("authorization", authorization);
      assert.equal((await fetch(`${url}/`, { headers })).status, 401);
      assert.equal((await fetch(`${url}/host/v1/vms`, { headers })).status, 401);
      assert.equal((await fetch(`${url}/host/v1/vms`, { method: "POST", headers })).status, 401);
    }
    assert.equal((await fetch(`${url}/`, { headers: { authorization: "Bearer short-token" } })).status, 200);
    assert.equal((await fetch(`${url}/host/v1/vms`, { headers: { authorization: "Bearer short-token" } })).status, 200);
  } finally {
    await hostd.close();
    fs.rmSync(stateDir, { recursive: true, force: true });
  }
});

test("hostd advertises the VNC loopback address when explicitly bound locally", async () => {
  for (const [vncBindHost, expected] of [["127.0.0.1", "127.0.0.1"], ["::1", "[::1]"], ["[::1]", "[::1]"]]) {
    const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), "hostd-vnc-"));
    const hostd = createHostdApp({ host: "127.0.0.1", port: 0, token: "t", stateDir, advertiseHost: "192.0.2.1", vncBindHost });
    assert.equal(hostd.vncBindHost, vncBindHost === "[::1]" ? "::1" : vncBindHost);
    try {
      const port = await hostd.listen();
      const response = await fetch(`http://127.0.0.1:${port}/host/v1/vms`, {
        method: "POST",
        headers: { authorization: "Bearer t", "content-type": "application/json" },
        body: JSON.stringify({ name: "console-test", disk_gb: 1 }),
      });
      assert.equal(response.status, 201);
      const result = await response.json() as Record<string, any>;
      const vm = result.vm ?? result;
      assert.equal(vm.vnc_backend, `tcp://${expected}:${vm.vnc_port}`);
    } finally {
      await hostd.close();
      fs.rmSync(stateDir, { recursive: true, force: true });
    }
  }
});

test("appliance startup scripts use LF line endings", () => {
  for (const script of [
    "../appliance/opensphere-host/rootfs/opensphere-firstboot",
    "../appliance/lab/run-nest.sh",
    "../appliance/lab/run-e2e.sh",
  ]) {
    const contents = fs.readFileSync(new URL(script, import.meta.url), "utf8");
    assert.ok(contents.includes("\n"), `${script} must contain LF line endings`);
    assert.ok(!contents.includes("\r"), `${script} must not contain CR characters`);
  }
});
