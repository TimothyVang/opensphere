// Stand-in for `ssh build-box bash -s --` in tests: reads the runner script from stdin (checks it is the real one),
// takes its arguments from the script's first line (`set -- 'op' 'dir' 'workspace' 'planfile' ['target'...]`) the way
// bash would, and prints what the real script prints. Every call is appended to FAKE_TF_LOG as one JSON line.
import fs from "node:fs";

const script = fs.readFileSync(0, "utf8");
const first = script.split("\n", 1)[0];
if (!first.startsWith("set -- ") || process.argv.length > 2) {
  process.stderr.write("ERR: arguments must arrive in the script, not on the command line\n");
  process.exit(3);
}
const [op, dir, ws, pf, ...targets] = [...first.slice(7).matchAll(/'([^']*)'/g)].map((m) => m[1]);
if (process.env.FAKE_TF_LOG) fs.appendFileSync(process.env.FAKE_TF_LOG, JSON.stringify({ op, dir, ws, pf, targets, scriptOk: script.includes("terraform plan") && script.includes("terraform apply") }) + "\n");
if (ws === "broken") {
  process.stderr.write("Error: Failed to load state: locked by another process\n");
  process.exit(1);
}
if (op === "plan-destroy" || op === "plan") {
  const changes =
    op === "plan-destroy"
      ? [
          { address: 'vsphere_virtual_machine.win10["01"]', type: "vsphere_virtual_machine", name: "win10", actions: ["delete"] },
          { address: "vsphere_virtual_machine.router", type: "vsphere_virtual_machine", name: "router", actions: ["delete"] },
          { address: "vsphere_file.win11_iso", type: "vsphere_file", name: "win11_iso", actions: ["delete"] },
        ]
      : [{ address: "vsphere_virtual_machine.router", type: "vsphere_virtual_machine", name: "router", actions: ["delete", "create"] }];
  process.stdout.write(JSON.stringify({ changes }) + "\n");
} else if (op === "apply") {
  process.stdout.write(JSON.stringify({ result: "Apply complete! Resources: 0 added, 0 changed, 3 destroyed." }) + "\n");
} else {
  process.stderr.write("ERR: unknown op\n");
  process.exit(2);
}
