/**
 * bmc-vmedia — boot a bare-metal server from an OpenSphere ISO through its BMC (Redfish), clean-room MIT.
 * Tested against Dell iDRAC9; uses only DMTF-standard VirtualMedia / ComputerSystem resources, so it also
 * works with other Redfish BMCs that implement them.
 *
 *   tsx bmc-vmedia.ts <bmc-url> <creds-file> status
 *   tsx bmc-vmedia.ts <bmc-url> <creds-file> insert <iso-url> [seed-img-url]   # CD (+ RemovableDisk seed)
 *   tsx bmc-vmedia.ts <bmc-url> <creds-file> boot-once                          # next boot only: UEFI CD
 *   tsx bmc-vmedia.ts <bmc-url> <creds-file> power On|ForceOff|GracefulShutdown|ForceRestart|GracefulRestart
 *   tsx bmc-vmedia.ts <bmc-url> <creds-file> eject                              # eject all + clear override
 *
 * <creds-file>: two lines, username then password (chmod 600). Set BMC_INSECURE=1 for self-signed BMC certs.
 */
import fs from "node:fs";
import https from "node:https";

const [, , bmc, credsFile, cmd, ...args] = process.argv;
if (!bmc || !credsFile || !cmd) {
  console.error("usage: bmc-vmedia.ts <bmc-url> <creds-file> status|insert|boot-once|power|eject ...");
  process.exit(2);
}
const [user, pass] = fs.readFileSync(credsFile, "utf-8").split("\n");
const base = bmc.replace(/\/+$/, "");
const auth = "Basic " + Buffer.from(`${user}:${pass}`).toString("base64");

function rf(method: string, path: string, body?: unknown): Promise<{ status: number; json: Record<string, unknown> }> {
  const payload = body === undefined ? undefined : JSON.stringify(body);
  return new Promise((resolve, reject) => {
    const req = https.request(
      `${base}${path}`,
      {
        method,
        rejectUnauthorized: process.env.BMC_INSECURE !== "1",
        timeout: 60_000,
        headers: { Authorization: auth, Accept: "application/json", ...(payload ? { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(payload) } : {}) },
      },
      (res) => {
        let d = "";
        res.on("data", (c) => (d += c));
        res.on("end", () => {
          let json: Record<string, unknown> = {};
          try {
            json = d ? (JSON.parse(d) as Record<string, unknown>) : {};
          } catch {
            json = { raw: d.slice(0, 300) };
          }
          resolve({ status: res.statusCode || 0, json });
        });
      },
    );
    req.on("timeout", () => req.destroy(new Error(`${method} ${path} timed out`)));
    req.on("error", reject);
    if (payload) req.write(payload);
    req.end();
  });
}

async function must(method: string, path: string, body?: unknown) {
  const r = await rf(method, path, body);
  if (r.status < 200 || r.status >= 300) {
    const msg = JSON.stringify((r.json.error as Record<string, unknown>)?.["@Message.ExtendedInfo"] ?? r.json).slice(0, 400);
    throw new Error(`${method} ${path} -> HTTP ${r.status}: ${msg}`);
  }
  return r.json;
}

async function system() {
  const sys = await must("GET", "/redfish/v1/Systems");
  return String((sys.Members as Array<{ "@odata.id": string }>)[0]["@odata.id"]);
}
async function manager() {
  const m = await must("GET", "/redfish/v1/Managers");
  return String((m.Members as Array<{ "@odata.id": string }>)[0]["@odata.id"]);
}
async function vmedia(kind: "CD" | "RemovableDisk") {
  const mgr = await manager();
  const list = await must("GET", `${mgr}/VirtualMedia`);
  const ids = (list.Members as Array<{ "@odata.id": string }>).map((x) => x["@odata.id"]);
  const want = ids.find((i) => i.endsWith(`/${kind}`)) ?? ids.find((i) => (kind === "CD" ? /cd/i : /removable|usb|floppy/i).test(i));
  if (!want) throw new Error(`BMC exposes no ${kind} virtual media (have ${ids.join(", ")})`);
  return want;
}

/** iDRAC9 >= 6.x (and other newer BMCs) expose indexed slots under the System that can hold two images at once;
 *  the legacy Manager CD/RemovableDisk pair only allows one remote image. Returns [] when absent. */
async function systemSlots(sys: string): Promise<string[]> {
  const r = await rf("GET", `${sys}/VirtualMedia`);
  if (r.status !== 200) return [];
  return ((r.json.Members as Array<{ "@odata.id": string }>) ?? []).map((x) => x["@odata.id"]);
}
async function slotFor(sys: string, which: 0 | 1, kind: "CD" | "RemovableDisk"): Promise<string> {
  const slots = await systemSlots(sys);
  return slots.length >= 2 ? slots[which] : vmedia(kind);
}

async function main() {
  const sys = await system();
  if (cmd === "status") {
    const s = await must("GET", sys);
    const sb = await rf("GET", `${sys}/SecureBoot`);
    const out: Record<string, unknown> = {
      model: `${String(s.Manufacturer)} ${String(s.Model)}`,
      power: s.PowerState,
      boot_override: s.Boot,
      secure_boot: sb.status === 200 ? sb.json.SecureBootCurrentBoot : "n/a",
    };
    for (const [i, k] of [[0, "CD"], [1, "RemovableDisk"]] as const) {
      try {
        const v = await must("GET", await slotFor(sys, i, k));
        out[k] = { inserted: v.Inserted, image: v.Image, connected: v.ConnectedVia };
      } catch (e) {
        out[k] = String(e);
      }
    }
    console.log(JSON.stringify(out, null, 2));
    return;
  }
  if (cmd === "insert") {
    const [iso, seed] = args;
    if (!/^https?:\/\/\S+\.iso$/.test(iso || "")) throw new Error("insert needs an http(s) URL to an .iso");
    const cd = await slotFor(sys, 0, "CD");
    const cur = await must("GET", cd);
    if (cur.Inserted && cur.Image === iso) console.log(`CD already holds ${iso}`);
    else {
      await must("POST", `${cd}/Actions/VirtualMedia.InsertMedia`, { Image: iso, Inserted: true, WriteProtected: true });
      console.log(`CD (${cd}) <- ${iso}`);
    }
    if (seed) {
      const usb = await slotFor(sys, 1, "RemovableDisk");
      await must("POST", `${usb}/Actions/VirtualMedia.InsertMedia`, { Image: seed, Inserted: true, WriteProtected: true });
      console.log(`seed (${usb}) <- ${seed}`);
    }
    return;
  }
  if (cmd === "boot-once") {
    await must("PATCH", sys, { Boot: { BootSourceOverrideTarget: "Cd", BootSourceOverrideEnabled: "Once", BootSourceOverrideMode: "UEFI" } });
    const s = await must("GET", sys);
    console.log("boot override:", JSON.stringify(s.Boot));
    return;
  }
  if (cmd === "power") {
    const t = args[0];
    if (!["On", "ForceOff", "GracefulShutdown", "ForceRestart", "GracefulRestart"].includes(t)) throw new Error("power On|ForceOff|GracefulShutdown|ForceRestart|GracefulRestart");
    await must("POST", `${sys}/Actions/ComputerSystem.Reset`, { ResetType: t });
    console.log(`power ${t} requested`);
    return;
  }
  if (cmd === "eject") {
    const ids = [...(await systemSlots(sys))];
    for (const k of ["CD", "RemovableDisk"] as const) {
      const id = await vmedia(k).catch(() => null);
      if (id) ids.push(id);
    }
    for (const id of ids) {
      const k = id.split("/").pop();
      const v = await must("GET", id);
      if (v.Inserted) {
        await must("POST", `${id}/Actions/VirtualMedia.EjectMedia`, {});
        console.log(`${k} ejected`);
      }
    }
    await must("PATCH", sys, { Boot: { BootSourceOverrideEnabled: "Disabled" } }).catch((e) => console.log(`(override reset: ${String(e).slice(0, 120)})`));
    console.log("boot override cleared");
    return;
  }
  throw new Error(`unknown command ${cmd}`);
}

main().catch((e) => {
  console.error(`bmc-vmedia: ${e instanceof Error ? e.message : String(e)}`);
  process.exit(1);
});
