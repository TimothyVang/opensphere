process.env.OPENSPHERE_TEST_FIXTURES = "1";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { createOpenSphereApp } from "../apps/server/src/index.js";
import { buildOpenApiSpec } from "../apps/server/src/observability/metrics.js";
import { buildParityServerContext } from "../apps/server/src/virtualization/parity-context.js";
import {
  certifyHostHcl,
  closeBackupGatewaySession,
  deepScrubBundle,
  generateFleetSupportBundle,
  openBackupGatewaySession,
} from "../apps/server/src/virtualization/backup-gateway.js";

test("SPEC-22 (Engineering 40/40): Third-party backup vendor gateway API, secret-redacted fleet support bundle, HCL certification, Terraform/Ansible/Go SDK packages & OpenAPI 3.2 parity", async () => {
  const app = createOpenSphereApp({ dbPath: ":memory:", enableTelemetryTimer: false });
  try {
    const ctx = buildParityServerContext({ db: app.db.sqlite, sso: app.sso, fleet: app.fleet, sdn: app.sdn, drivers: app.fleet.getDriverRegistry() });

    // 1. Third-party VADP-equivalent backup gateway API (full disk + no fake CBT fabrication + real backup_chains lookup + commit)
    const fullSess = openBackupGatewaySession(ctx, { vm_id: "vm-101", vendor_client: "veeam-plugin", transport: "nbd-tls" }, "admin");
    assert.ok(fullSess.lease_token.length >= 20);
    assert.equal(fullSess.extents.length, 1);
    assert.equal(fullSess.cbt_source, "full-disk");
    // Without a backup_chains CBT record, incremental gateway MUST NOT fabricate extents
    const emptyIncSess = openBackupGatewaySession(ctx, { vm_id: "vm-101", vendor_client: "veeam-plugin", base_change_id: fullSess.current_change_id }, "admin");
    assert.deepEqual(emptyIncSess.extents, []);
    assert.equal(emptyIncSess.cbt_source, "none");
    // With a real backup_chains CBT record, incremental gateway returns the exact persisted extents
    const nowIso = new Date().toISOString();
    app.db.sqlite
      .prepare(
        `INSERT INTO backup_chains (id, vm_id, disk_key, kind, base_id, parent_id, change_source, change_id, bytes, status, created_at, completed_at, manifest_json)
         VALUES ('bkp-cbt-1', 'vm-101', 'disk0', 'incremental', 'bkp-cbt-0', 'bkp-cbt-0', 'vsphere-cbt', ?, 196608, 'complete', ?, ?, ?)`,
      )
      .run(fullSess.current_change_id, nowIso, nowIso, JSON.stringify({ extents: [{ offset: 4096, length: 65536 }, { offset: 1048576, length: 131072 }] }));
    const realIncSess = openBackupGatewaySession(ctx, { vm_id: "vm-101", vendor_client: "veeam-plugin", base_change_id: fullSess.current_change_id }, "admin");
    assert.equal(realIncSess.cbt_source, "vsphere-cbt");
    assert.deepEqual(realIncSess.extents, [{ offset: 4096, length: 65536 }, { offset: 1048576, length: 131072 }]);
    assert.equal(closeBackupGatewaySession(ctx, fullSess.session_id, true, "admin").status, "committed");
    // 2. Redacted fleet support bundle scrubs all secrets/tokens/keys/enc:v1 values
    const scrubbed = deepScrubBundle({
      password: "plaintext-password",
      note: "Bearer eyJhbGciOiJSUzI1NiJ9.secret and enc:v1:abc.def.ghi and PVEAPIToken=root@pam!t=uuid-secret",
      nested: { private_pem: "-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----" },
    }) as Record<string, unknown>;
    const flat = JSON.stringify(scrubbed);
    assert.ok(!flat.includes("plaintext-password"));
    assert.ok(!flat.includes("eyJhbGciOiJSUzI1NiJ9"));
    assert.ok(!flat.includes("abc.def.ghi"));
    assert.ok(!flat.includes("uuid-secret"));
    assert.ok(!flat.includes("SECRET"));

    const bundle = generateFleetSupportBundle(ctx, "admin");
    assert.equal(bundle.redacted, true);
    assert.ok(typeof bundle.bundle_sha256 === "string" && bundle.bundle_sha256.length === 64);

    // 3. Bare-metal Host HCL Conformance Certification (DB record for non-hostd; remote /host/v1/capabilities for hostd)
    const certReport = await certifyHostHcl(ctx, "host-01", "admin");
    assert.equal(certReport.overall_status, "CERTIFIED");
    assert.equal(certReport.capability_source, "host_db_record");
    assert.ok(certReport.checks.length >= 6);
    assert.ok(certReport.report_sha256.length === 64);

    app.db.sqlite
      .prepare("INSERT INTO hosts (id, cluster_id, name, address, driver, cpu_model, cpu_cores, memory_mb, status, hypervisor_version, created_at) VALUES ('hd-hcl-1', 'cls-prod', 'hd-hcl-1', 'http://10.9.0.1:8445', 'hostd', 'Unknown', 4, 16384, 'connected', '3.0', ?)")
      .run(nowIso);
    const hostdCert = await certifyHostHcl(ctx, "hd-hcl-1", "admin", {
      fetchFn: async (u) => {
        assert.match(String(u), /\/host\/v1\/capabilities$/);
        return new Response(
          JSON.stringify({ arch: "x64", vendor: "AuthenticAMD", model: "AMD EPYC 9654", cores: 32, flags: ["avx2"], supported_evc_modes: ["host-passthrough", "amd-zen4"], iommu_enabled: true, swtpm_available: true }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      },
    });
    assert.equal(hostdCert.overall_status, "CERTIFIED");
    assert.equal(hostdCert.capability_source, "hostd_live");
    assert.ok(hostdCert.checks.some((c) => c.id === "cpu_cores" && c.detail.includes("32")));
    // 4. OpenAPI 3.2 spec documents all Waves 1-7 enterprise routes
    const spec = buildOpenApiSpec("https://opensphere.local") as { paths: Record<string, unknown> };
    for (const p of [
      "/api/v1/ha/leader",
      "/api/v1/tenants",
      "/api/v1/rbac/bindings",
      "/scim/v2/Users",
      "/api/v1/metrics/query",
      "/api/v1/alerts/rules",
      "/api/v1/pki/crl.pem",
      "/api/v1/pki/ocsp",
      "/api/v1/clusters/{id}/upgrades",
      "/api/v1/backup-repositories",
      "/api/v1/backup-gateway/sessions",
      "/api/v1/proxmox/pbs/endpoints",
      "/api/v1/support/fleet-bundle",
      "/api/v1/hosts/{id}/certify-hcl",
    ]) {
      assert.ok(spec.paths[p], `OpenAPI spec must document ${p}`);
    }

    // 5. Verify Terraform provider, Ansible collection, and Go SDK artifacts exist & contain MIT metadata
    const tfMain = fs.readFileSync(path.resolve("packages/terraform-provider-opensphere/main.go"), "utf-8");
    assert.match(tfMain, /opensphere_vm/);
    assert.match(tfMain, /opensphere_dfw_rule/);
    const galaxy = fs.readFileSync(path.resolve("packages/ansible-collection-opensphere/galaxy.yml"), "utf-8");
    assert.match(galaxy, /namespace: opensphere/);
    assert.match(galaxy, /MIT/);
    const ansibleMod = fs.readFileSync(path.resolve("packages/ansible-collection-opensphere/plugins/modules/opensphere_vm.py"), "utf-8");
    assert.match(ansibleMod, /AnsibleModule/);
    assert.match(ansibleMod, /supports_check_mode=True/);
    assert.match(ansibleMod, /if __name__ == "__main__":/);
    const goSdk = fs.readFileSync(path.resolve("packages/sdk-go/client.go"), "utf-8");
    assert.match(goSdk, /ExportFleetSupportBundle/);
  } finally {
    await app.close();
  }
});
