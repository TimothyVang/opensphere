import { FolderTree, RotateCcw, Save, User } from "lucide-react";
import { useEffect, useMemo, useState } from "react";

type Row = Record<string, unknown>;

/** Owner (person) and group (purpose) of one VM: shows where each came from and lets an Operator change or reset them. */
export function OrganizeBar(props: {
  vm: Row;
  vms: Row[];
  onSave: (change: { owner?: string | null; group?: string | null }) => Promise<unknown>;
}) {
  const { vm } = props;
  const [owner, setOwner] = useState(String(vm.owner ?? ""));
  const [group, setGroup] = useState(String(vm.group ?? ""));
  useEffect(() => {
    setOwner(String(vm.owner ?? ""));
    setGroup(String(vm.group ?? ""));
  }, [vm.id, vm.owner, vm.group]);

  const owners = useMemo(() => [...new Set(props.vms.map((v) => v.owner).filter(Boolean).map(String))].sort(), [props.vms]);
  const groups = useMemo(() => [...new Set(props.vms.map((v) => v.group).filter(Boolean).map(String))].sort(), [props.vms]);
  const source = (s: unknown) => (s === "manual" ? "set by hand" : String(s ?? "").startsWith("rule:") ? "from a rule" : s === "unassigned" ? "no owner yet" : "automatic");
  const changed = owner.trim() !== String(vm.owner ?? "") || group.trim() !== String(vm.group ?? "");
  const manual = vm.owner_source === "manual" || vm.group_source === "manual";

  return (
    <div className="row" style={{ gap: 10, flexWrap: "wrap", fontSize: 12.5 }}>
      <label className="row" style={{ gap: 6 }} title={`Owner: ${source(vm.owner_source)}`}>
        <User size={13} />
        <input className="input" list="os-owners" value={owner} onChange={(e) => setOwner(e.target.value)} placeholder="Unassigned" aria-label="Owner" style={{ width: 155, padding: "4px 8px", fontSize: 12.5 }} />
        <span style={{ color: "var(--fg-muted)", fontSize: 11 }}>{source(vm.owner_source)}</span>
      </label>
      <label className="row" style={{ gap: 6 }} title={`Group: ${source(vm.group_source)}`}>
        <FolderTree size={13} />
        <input className="input" list="os-groups" value={group} onChange={(e) => setGroup(e.target.value)} placeholder="Other" aria-label="Group" style={{ width: 195, padding: "4px 8px", fontSize: 12.5 }} />
        <span style={{ color: "var(--fg-muted)", fontSize: 11 }}>{source(vm.group_source)}</span>
      </label>
      <datalist id="os-owners">{owners.map((o) => <option key={o} value={o} />)}</datalist>
      <datalist id="os-groups">{groups.map((g) => <option key={g} value={g} />)}</datalist>
      <button
        className="btn"
        disabled={!changed}
        onClick={() =>
          props.onSave({
            ...(owner.trim() !== String(vm.owner ?? "") ? { owner: owner.trim() || null } : {}),
            ...(group.trim() !== String(vm.group ?? "") ? { group: group.trim() || null } : {}),
          })
        }
      >
        <Save size={13} /> Save
      </button>
      {manual && (
        <button className="btn" title="Let the auto-sort rules decide again" onClick={() => props.onSave({ owner: null, group: null })}>
          <RotateCcw size={13} /> Auto-sort
        </button>
      )}
    </div>
  );
}
