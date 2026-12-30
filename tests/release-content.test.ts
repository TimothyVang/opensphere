import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { OpenSphereDB } from "../apps/server/src/db/database.js";

const count = (db: OpenSphereDB, sql: string) => Number((db.sqlite.prepare(sql).get() as { c: number }).c);

test("a new install holds no demo objects, only an empty datacenter and cluster", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "opensphere-release-"));
  const prev = process.env.OPENSPHERE_TEST_FIXTURES;
  delete process.env.OPENSPHERE_TEST_FIXTURES;
  const errWrite = process.stderr.write;
  process.stderr.write = (() => true) as never; // first-run credentials banner
  try {
    const db = new OpenSphereDB(path.join(dir, "fresh.sqlite"));
    try {
      for (const t of ["hosts", "vms", "datastores", "networks", "content_items", "idp_providers", "firewall_rules", "resource_pools", "affinity_rules", "snapshots"]) {
        assert.equal(count(db, `SELECT COUNT(*) AS c FROM ${t}`), 0, `${t} is empty`);
      }
      assert.equal(count(db, "SELECT COUNT(*) AS c FROM datacenters"), 1);
      assert.equal(count(db, "SELECT COUNT(*) AS c FROM clusters"), 1);
      assert.equal(count(db, "SELECT COUNT(*) AS c FROM certificates WHERE common_name = 'esx-node-01.lab.local'"), 0);
      assert.ok(count(db, "SELECT COUNT(*) AS c FROM users") >= 1, "accounts exist");
    } finally {
      db.close();
    }
  } finally {
    process.stderr.write = errWrite;
    if (prev === undefined) delete process.env.OPENSPHERE_TEST_FIXTURES;
    else process.env.OPENSPHERE_TEST_FIXTURES = prev;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("objects seeded by earlier versions are removed when untouched; renamed or used ones are kept", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "opensphere-release-"));
  const file = path.join(dir, "old.sqlite");
  const prev = process.env.OPENSPHERE_TEST_FIXTURES;
  try {
    // An "earlier version" database: seeded with the old demo content.
    process.env.OPENSPHERE_TEST_FIXTURES = "1";
    const old = new OpenSphereDB(file);
    assert.ok(count(old, "SELECT COUNT(*) AS c FROM content_items") > 0);
    // The operator reused one seeded datastore (renamed) and enabled one sign-in provider.
    old.sqlite.prepare("UPDATE datastores SET name = 'wsl-local' WHERE id = 'ds-sec-01'").run();
    old.sqlite.prepare("UPDATE idp_providers SET enabled = 1 WHERE id = 'idp-okta'").run();
    old.close();

    delete process.env.OPENSPHERE_TEST_FIXTURES;
    const db = new OpenSphereDB(file);
    try {
      assert.equal(count(db, "SELECT COUNT(*) AS c FROM content_items"), 0, "sample library items removed");
      assert.equal(count(db, "SELECT COUNT(*) AS c FROM vms WHERE id IN ('vm-101','vm-102','vm-103','vm-105')"), 0, "sample VMs removed");
      assert.equal(count(db, "SELECT COUNT(*) AS c FROM idp_providers WHERE id IN ('idp-entra','idp-keycloak')"), 0, "placeholder providers removed");
      assert.equal(count(db, "SELECT COUNT(*) AS c FROM idp_providers WHERE id = 'idp-okta'"), 1, "an enabled provider is kept");
      assert.equal(count(db, "SELECT COUNT(*) AS c FROM datastores WHERE id = 'ds-sec-01'"), 1, "a renamed datastore is kept");
      assert.equal(count(db, "SELECT COUNT(*) AS c FROM firewall_rules"), 0, "sample firewall rules removed");
    } finally {
      db.close();
    }
  } finally {
    if (prev === undefined) delete process.env.OPENSPHERE_TEST_FIXTURES;
    else process.env.OPENSPHERE_TEST_FIXTURES = prev;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
