import { createHash, randomUUID } from "node:crypto";
import { closeSync, lstatSync, openSync } from "node:fs";
import { resolve } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { z } from "zod";
import { checkDestroyPermission, inspectScratch, ownedFile, prepareScratch, scratchFiles, type Placement, type Scratch } from "./qualification-evidence.js";
import { connectQualification, mor, QualificationError, refXml, requireEvidence, same, type Mor, type QualificationSession } from "./qualification-soap.js";

const text = z.string().trim().min(1).max(512);
const uuid = z.string().regex(/^[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}$/);
const timestamp = z.number().int().positive();
const id = z.string().regex(/^[a-zA-Z0-9_.:-]{1,96}$/);
const placementSchema = z.strictObject({
  host: id, datastore: id, pool: id, folder: id, datacenter: id,
  guestId: z.string().regex(/^[a-zA-Z0-9_]{1,64}$/), hardwareVersion: z.string().regex(/^vmx-\d{1,2}$/),
  minFreeBytes: z.number().int().min(1_073_741_824),
});
const configSchema = z.strictObject({
  reservationId: id, owner: text, healthAndLicenseReceipt: text,
  isolation: z.strictObject({ verifier: text, receipt: text }),
  scopeReceipt: text, trustReceipt: text, candidateSha: z.string().regex(/^[a-f0-9]{40}$/),
  limits: z.strictObject({ vms: z.literal(1), vcpus: z.literal(1), memoryMiB: z.literal(128), disks: z.literal(0), nics: z.literal(0) }),
  endpoint: z.url(), fingerprint: z.string().regex(/^[A-Fa-f0-9]{64}$/).optional(),
  instanceUuid: uuid, principal: text,
  notBefore: timestamp, createBefore: timestamp, cleanupBefore: timestamp,
  placement: placementSchema,
});

export function readQualificationConfig(value: unknown) {
  const parsed = configSchema.safeParse(value);
  requireEvidence(parsed.success, "invalid_reservation_config");
  const c = parsed.data;
  const url = new URL(c.endpoint);
  requireEvidence(url.protocol === "https:" && url.pathname === "/sdk" && !url.username && !url.password && !url.search && !url.hash && url.href === c.endpoint, "invalid_vcenter_endpoint");
  requireEvidence(c.notBefore < c.createBefore && c.createBefore + 300_000 <= c.cleanupBefore, "invalid_reservation_window");
  requireEvidence(c.owner.toLowerCase() !== c.isolation.verifier.toLowerCase(), "independent_isolation_review_required");
  const ref = (type: string, value: string): Mor => ({ type, id: value });
  const placement: Placement = {
    ...c.placement,
    host: ref("HostSystem", c.placement.host), datastore: ref("Datastore", c.placement.datastore),
    pool: ref("ResourcePool", c.placement.pool), folder: ref("Folder", c.placement.folder),
    datacenter: ref("Datacenter", c.placement.datacenter),
  };
  return { ...c, placement };
}

type Config = ReturnType<typeof readQualificationConfig>;
type Plan = { expires: number; scratch: Scratch; digest: string };
type OwnedVm = NonNullable<Awaited<ReturnType<typeof inspectScratch>>>;
type NotDispatched = "submission_window_closed" | "submission_not_dispatched";
type Submission = { task?: Mor; awaitingReceipt?: true; notDispatched?: NotDispatched };
type State =
  | { phase: "reserved" }
  | { phase: "planned"; plan: Plan }
  | ({ phase: "creating"; plan: Plan } & Submission)
  | { phase: "created"; plan: Plan; task?: Mor; owned: OwnedVm }
  | ({ phase: "destroying"; plan: Plan; owned: OwnedVm; createTask?: Mor } & Submission)
  | { phase: "cleaned"; plan: Plan; owned: OwnedVm; createTask?: Mor; task?: Mor; absentAt: number };
type Entry = { revision: number; state: State };

function digest(value: unknown) {
  return createHash("sha256").update(JSON.stringify(value)).digest("hex");
}

const APPLICATION_ID = 0x4f535131;

export class QualificationJournal {
  readonly #db: DatabaseSync;
  readonly #binding: string;

  constructor(path: string, config: Config, initialize = false) {
    requireEvidence(path.length > 0 && !/:memory:|^file:/i.test(path), "invalid_journal_path");
    const filename = resolve(path);
    if (initialize) closeSync(openSync(filename, "wx", 0o600));
    const info = lstatSync(filename);
    requireEvidence(info.isFile() && info.nlink === 1, "invalid_journal_path");
    this.#binding = digest(config);
    this.#db = new DatabaseSync(filename, { enableForeignKeyConstraints: true, enableDoubleQuotedStringLiterals: false });
    try {
      this.#db.exec("PRAGMA trusted_schema = OFF; PRAGMA busy_timeout = 5000; PRAGMA synchronous = EXTRA;");
      if (initialize) {
        this.#db.exec(`BEGIN IMMEDIATE;
          PRAGMA application_id = ${APPLICATION_ID};
          CREATE TABLE reservation (slot INTEGER PRIMARY KEY CHECK (slot = 1), binding TEXT NOT NULL, revision INTEGER NOT NULL, state TEXT NOT NULL) STRICT;`);
        this.#db.prepare("INSERT INTO reservation VALUES (1, ?, 0, ?)").run(this.#binding, JSON.stringify({ phase: "reserved" }));
        this.#db.exec("COMMIT;");
      }
      requireEvidence(this.#db.prepare("PRAGMA application_id").get()?.application_id === APPLICATION_ID, "not_a_qualification_journal");
      this.read();
    } catch (error) {
      this.#db.close();
      throw error;
    }
  }

  read(): Entry {
    const row = this.#db.prepare("SELECT revision, state FROM reservation WHERE slot = 1 AND binding = ?").get(this.#binding);
    requireEvidence(row && typeof row.revision === "number" && typeof row.state === "string", "journal_reservation_mismatch");
    return { revision: row.revision, state: JSON.parse(row.state) };
  }

  transition(entry: Entry, state: State): Entry {
    const result = this.#db.prepare("UPDATE reservation SET revision = revision + 1, state = ? WHERE slot = 1 AND binding = ? AND revision = ?")
      .run(JSON.stringify(state), this.#binding, entry.revision);
    requireEvidence(result.changes === 1, "journal_changed");
    return { revision: entry.revision + 1, state };
  }

  close() {
    this.#db.close();
  }
}

export class QualificationRun {
  constructor(
    private readonly config: Config,
    private readonly journal: QualificationJournal,
    private readonly credentials: { username: string; password: string },
    private readonly writesAllowed: boolean,
  ) {}

  status() {
    return { reservationId: this.config.reservationId, candidateSha: this.config.candidateSha, ...this.journal.read().state };
  }

  #window(end: number, writes: boolean) {
    requireEvidence(!writes || this.writesAllowed, "writes_disabled");
    const now = Date.now();
    requireEvidence(now >= this.config.notBefore && now < end, "outside_reservation_window");
  }

  async #withSession<T>(operation: (session: QualificationSession) => Promise<T>): Promise<T> {
    const { endpoint, fingerprint, instanceUuid, principal } = this.config;
    const session = await connectQualification({ endpoint, fingerprint, instanceUuid, principal, ...this.credentials });
    try {
      return await operation(session);
    } finally {
      await session.close();
    }
  }

  async preflight() {
    this.#window(this.config.createBefore, false);
    const entry = this.journal.read();
    requireEvidence(entry.state.phase === "reserved" || entry.state.phase === "planned", "create_already_claimed");
    const nonce = randomUUID();
    const scratch = await this.#withSession(session => prepareScratch(session, this.config.placement, `opensphere-qualification-${nonce}`, `opensphere-reservation:${this.config.reservationId}:${nonce}`));
    this.#window(this.config.createBefore, false);
    const expires = Math.min(Date.now() + 300_000, this.config.createBefore);
    const plan = { expires, scratch, digest: digest([this.config, expires, scratch]) };
    this.journal.transition(entry, { phase: "planned", plan });
    return this.status();
  }

  async execute(approvedDigest: string) {
    this.#window(this.config.createBefore, true);
    const entry = this.journal.read();
    requireEvidence(entry.state.phase === "planned", "no_unclaimed_plan");
    const { plan } = entry.state;
    requireEvidence(approvedDigest === plan.digest && approvedDigest === digest([this.config, plan.expires, plan.scratch]), "plan_digest_mismatch");
    this.#window(plan.expires, true);
    return this.#withSession(async session => {
      const scratch = plan.scratch;
      await prepareScratch(session, this.config.placement, scratch.name, scratch.marker, scratch);
      this.#window(plan.expires, true);
      const creating = { phase: "creating", plan } as const;
      const claimed = this.journal.transition(entry, { ...creating, awaitingReceipt: true });
      return this.#submit(session, claimed, creating, "CreateVM_Task", scratch.createArgs, plan.expires);
    });
  }

  async #submit(session: QualificationSession, claimed: Entry, state: Extract<State, { phase: "creating" | "destroying" }>,
    operation: "CreateVM_Task" | "Destroy_Task", args: string, before: number) {
    let mayHaveDispatched = false;
    let task: Mor | undefined;
    try {
      this.#window(before, true);
      task = await session.submit(operation, args, () => {
        this.#window(before, true);
        mayHaveDispatched = true;
      });
    } catch (error) {
      if (!mayHaveDispatched) {
        const outcome: NotDispatched = error instanceof QualificationError && error.code === "outside_reservation_window"
          ? "submission_window_closed" : "submission_not_dispatched";
        this.journal.transition(claimed, { ...state, notDispatched: outcome });
        return { ...this.status(), outcome };
      }
    }
    this.journal.transition(claimed, { ...state, task });
    return { ...this.status(), outcome: task ? "task_recorded" : "submission_uncertain" };
  }

  async reconcile() {
    const entry = this.journal.read();
    const state = entry.state;
    if (state.phase !== "creating" && state.phase !== "destroying") return this.status();
    if (state.awaitingReceipt) return { ...this.status(), outcome: "awaiting_submission_receipt" };
    if (state.notDispatched) return { ...this.status(), outcome: state.notDispatched };
    const { placement } = this.config;
    const { plan, task } = state;
    return this.#withSession(async session => {
      const result = task && await session.task(task, state.phase === "creating" ?
        { operation: "CreateVM_Task" } : { operation: "Destroy_Task", target: state.owned.vm });
      if (state.phase === "creating") {
        const expected = result?.state === "success"
          ? (requireEvidence(result.result, "missing_created_vm"), mor(result.result, "VirtualMachine"))
          : undefined;
        const owned = await inspectScratch(session, placement, plan.scratch, expected);
        const files = await scratchFiles(session, placement, plan.scratch);
        const fileMatch = files?.includes(`${plan.scratch.name}.vmx`) && files.every(path => ownedFile(plan.scratch.name, path));
        if (owned && fileMatch && (!result || result.state === "success")) {
          this.journal.transition(entry, { phase: "created", plan, task, owned });
          return this.status();
        }
        return { ...this.status(), outcome: "creation_not_verified", taskState: result?.state, inventoryPresent: !!owned, directoryPresent: files !== null };
      }
      requireEvidence(result?.state !== "success" || !result.result, "unexpected_destroy_result");
      const owned = await inspectScratch(session, placement, plan.scratch, state.owned.vm);
      requireEvidence(!owned || owned.instanceUuid === state.owned.instanceUuid, "vm_ownership_changed");
      const files = await scratchFiles(session, placement, plan.scratch);
      if (!owned && files === null && (!result || result.state === "success")) {
        this.journal.transition(entry, { ...state, phase: "cleaned", absentAt: Date.now() });
        return this.status();
      }
      return { ...this.status(), outcome: "cleanup_not_verified", taskState: result?.state, inventoryPresent: !!owned, directoryPresent: files !== null };
    });
  }

  async cleanup(approvedDigest: string) {
    this.#window(this.config.cleanupBefore, true);
    const entry = this.journal.read();
    const state = entry.state;
    requireEvidence(state.phase === "created", "no_verified_owned_vm");
    const { plan, owned } = state;
    requireEvidence(approvedDigest === plan.digest && approvedDigest === digest([this.config, plan.expires, plan.scratch]), "plan_digest_mismatch");
    return this.#withSession(async session => {
      const found = await inspectScratch(session, this.config.placement, plan.scratch, owned.vm);
      requireEvidence(found && same(found.vm, owned.vm) && found.instanceUuid === owned.instanceUuid, "vm_ownership_changed");
      const files = await scratchFiles(session, this.config.placement, plan.scratch);
      requireEvidence(files?.includes(`${plan.scratch.name}.vmx`) && files.every(path => ownedFile(plan.scratch.name, path)), "unexpected_owned_directory_contents");
      await checkDestroyPermission(session, owned.vm, this.config.placement.folder);
      this.#window(this.config.cleanupBefore, true);
      const destroying = { phase: "destroying", plan, owned, createTask: state.task } as const;
      const claimed = this.journal.transition(entry, { ...destroying, awaitingReceipt: true });
      return this.#submit(session, claimed, destroying, "Destroy_Task", refXml("_this", owned.vm), this.config.cleanupBefore);
    });
  }
}
