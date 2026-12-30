/** Props every operator-workflow panel receives from `WorkflowsView` (the "Workflows" tab). */
export interface WorkflowPanelProps {
  token: string;
  isAdmin: boolean;
  clusters: Array<Record<string, unknown>>;
  hosts: Array<Record<string, unknown>>;
  datastores: Array<Record<string, unknown>>;
  vms: Array<Record<string, unknown>>;
  onRefresh: () => void | Promise<void>;
  notify: (message: string) => void;
}
