import type { ParityMcpModule, ParityRestHandler } from "./parity-context.js";

import { storageNetworkMcpModule } from "../mcp/tools-storage-network.js";
import { snapshotsMcpModule } from "../mcp/tools-snapshots.js";
import { monitoringMcpModule } from "../mcp/tools-monitoring.js";
import { templatesLibraryMcpModule } from "../mcp/tools-templates-library.js";
import { vmHardwareMcpModule } from "../mcp/tools-vm-hardware.js";
import { hostSystemMcpModule } from "../mcp/tools-host-system.js";
import { ovfBackupMcpModule } from "../mcp/tools-ovf-backup.js";
import { relocateMcpModule } from "../mcp/tools-relocate.js";
import { devicesSecurityMcpModule } from "../mcp/tools-devices-security.js";
import { esxiConfigVlcmMcpModule } from "../mcp/tools-esxi-config-vlcm.js";
import { scheduledTasksMcpModule } from "../mcp/tools-scheduled-tasks.js";
import { tagsFoldersWizardMcpModule } from "../mcp/tools-tags-folders-wizard.js";
import { healthLogsSupportMcpModule } from "../mcp/tools-health-logs-support.js";
import { resourcePoolsDrsMcpModule } from "../mcp/tools-resource-pools-drs.js";
import { hostNetworkingMcpModule } from "../mcp/tools-host-networking.js";
import { xvcFtMcpModule } from "../mcp/tools-xvc-ft.js";
import { dvsMcpModule } from "../mcp/tools-dvs.js";
import { rbacMcpModule } from "../mcp/tools-rbac.js";
import { linkedModeMcpModule } from "../mcp/tools-linked-mode.js";
import { storageNetworkRestHandler } from "./vcenter-storage-network.js";
import { snapshotsRestHandler } from "./vcenter-snapshots.js";
import { monitoringRestHandler } from "./vcenter-monitoring.js";
import { templatesLibraryRestHandler } from "./vcenter-templates-library.js";
import { vmHardwareRestHandler } from "./vcenter-vm-hardware.js";
import { hostSystemRestHandler } from "./vcenter-host-system.js";
import { ovfBackupRestHandler } from "./vcenter-ovf-backup.js";
import { relocateRestHandler } from "./vcenter-relocate.js";
import { devicesSecurityRestHandler } from "./vcenter-devices-security.js";
import { esxiConfigVlcmRestHandler } from "./vcenter-esxi-config-vlcm.js";
import { scheduledTasksRestHandler } from "./vcenter-scheduled-tasks.js";
import { tagsFoldersWizardRestHandler } from "./vcenter-tags-folders-wizard.js";
import { healthLogsSupportRestHandler } from "./vcenter-health-logs-support.js";
import { resourcePoolsDrsRestHandler } from "./vcenter-resource-pools-drs.js";
import { hostNetworkingRestHandler } from "./vcenter-host-networking.js";
import { xvcFtRestHandler } from "./vcenter-xvc-ft.js";
import { dvsRestHandler } from "./vcenter-dvs.js";
import { rbacRestHandler } from "./vcenter-rbac.js";
import { linkedModeRestHandler } from "./vcenter-linked-mode.js";
// Operator workflows (docs/research/operator-workflows-reddit-gap-audit.md): each feature owns its own module file.
import { proxmoxMcpModule, proxmoxRestHandler } from "../drivers/proxmox/index.js";
import { evacuationMcpModule, evacuationRestHandler } from "./evacuation.js";
import { guestExecMcpModule, guestExecRestHandler } from "./guest-exec.js";
import { hygieneMcpModule, hygieneRestHandler } from "./hygiene.js";
import { backupStreamMcpModule, backupStreamRestHandler } from "./backup-stream.js";
import { vmIsolationMcpModule, vmIsolationRestHandler } from "./vm-isolation.js";
import { rbacEnterpriseMcpModule, rbacEnterpriseRestHandler } from "../sso/rbac.js";
import { observabilityMcpModule, observabilityRestHandler } from "../observability/alerting.js";
import { drsEnterpriseMcpModule, drsEnterpriseRestHandler } from "./drs-loop.js";
import { pkiEnterpriseMcpModule, pkiEnterpriseRestHandler } from "../sso/acme.js";
import { clusterLifecycleMcpModule, clusterLifecycleRestHandler } from "./cluster-lifecycle.js";
import { hostEnterpriseMcpModule, hostEnterpriseRestHandler } from "./host-enterprise.js";
import { backupReposMcpModule, backupReposRestHandler } from "./backup-repos.js";
import { pbsMcpModule, pbsRestHandler } from "../drivers/proxmox/pbs.js";
import { backupGatewayMcpModule, backupGatewayRestHandler } from "./backup-gateway.js";
import { fleetMcpModule, fleetRestHandler } from "./fleet-api.js";

export const PARITY_MCP_MODULES: ParityMcpModule[] = [
  fleetMcpModule,
  storageNetworkMcpModule,
  snapshotsMcpModule,
  monitoringMcpModule,
  templatesLibraryMcpModule,
  vmHardwareMcpModule,
  hostSystemMcpModule,
  ovfBackupMcpModule,
  relocateMcpModule,
  devicesSecurityMcpModule,
  esxiConfigVlcmMcpModule,
  scheduledTasksMcpModule,
  tagsFoldersWizardMcpModule,
  healthLogsSupportMcpModule,
  resourcePoolsDrsMcpModule,
  hostNetworkingMcpModule,
  xvcFtMcpModule,
  dvsMcpModule,
  rbacMcpModule,
  linkedModeMcpModule,
  proxmoxMcpModule,
  evacuationMcpModule,
  guestExecMcpModule,
  hygieneMcpModule,
  backupStreamMcpModule,
  vmIsolationMcpModule,
  rbacEnterpriseMcpModule,
  observabilityMcpModule,
  drsEnterpriseMcpModule,
  pkiEnterpriseMcpModule,
  clusterLifecycleMcpModule,
  hostEnterpriseMcpModule,
  backupReposMcpModule,
  pbsMcpModule,
  backupGatewayMcpModule,
];

export const PARITY_REST_HANDLERS: ParityRestHandler[] = [
  fleetRestHandler,
  storageNetworkRestHandler,
  snapshotsRestHandler,
  monitoringRestHandler,
  templatesLibraryRestHandler,
  vmHardwareRestHandler,
  hostSystemRestHandler,
  ovfBackupRestHandler,
  relocateRestHandler,
  devicesSecurityRestHandler,
  esxiConfigVlcmRestHandler,
  scheduledTasksRestHandler,
  tagsFoldersWizardRestHandler,
  healthLogsSupportRestHandler,
  resourcePoolsDrsRestHandler,
  hostNetworkingRestHandler,
  xvcFtRestHandler,
  dvsRestHandler,
  rbacRestHandler,
  linkedModeRestHandler,
  proxmoxRestHandler,
  evacuationRestHandler,
  guestExecRestHandler,
  hygieneRestHandler,
  backupStreamRestHandler,
  vmIsolationRestHandler,
  rbacEnterpriseRestHandler,
  observabilityRestHandler,
  drsEnterpriseRestHandler,
  pkiEnterpriseRestHandler,
  clusterLifecycleRestHandler,
  hostEnterpriseRestHandler,
  backupReposRestHandler,
  pbsRestHandler,
  backupGatewayRestHandler,
];
