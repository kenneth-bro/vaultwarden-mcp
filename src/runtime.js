import { join } from "node:path";
import { createAuditSink } from "./audit.js";
import { createPolicyLoader } from "./policy.js";
import { createUseCounter } from "./use-counter.js";
import { createSecretUser } from "./use-secret.js";
import { createDirectRunner } from "./direct/runner.js";
import { createCliRunner, createVaultService } from "./vault.js";
import { createWriteService } from "./write.js";

/**
 * Everything one vault identity needs: a CLI runner bound to its session/appdata,
 * its policy file, and an audit sink tagged with who is acting.
 */
export function createRuntime(config, {
  policyPath = config.policyPath,
  sessionFile = config.sessionFile,
  appDataDir,
  auditContext = {},
  stateFile = config.stateDir ? join(config.stateDir, "use-counts.json") : undefined,
  fetchImpl,
} = {}) {
  const audit = createAuditSink({ file: config.auditLog, context: auditContext });
  const direct = config.backend === "direct";
  const runCommand = direct
    ? createDirectRunner({ stateFile: config.directState })
    : createCliRunner({ executable: config.bwCli, sessionFile, appDataDir });
  const loadPolicy = createPolicyLoader(policyPath);
  const vault = createVaultService(runCommand, {
    loadAllowlist: loadPolicy,
    audit,
    defaultApproval: config.approval,
    // Direct mode reads each item live from the server, so a forced sync before secrets is redundant there.
    syncBeforeSecret: config.syncBeforeSecret && !direct,
    ...(config.syncIntervalMs !== undefined ? { syncIntervalMs: config.syncIntervalMs } : {}),
  });
  const secretUser = createSecretUser({
    vault,
    loadPolicy,
    audit,
    defaultApproval: config.approval,
    counter: createUseCounter({ file: stateFile }),
    ...(fetchImpl ? { fetchImpl } : {}),
  });
  const writer = createWriteService(runCommand, { loadPolicy, audit });
  return { vault, secretUser, writer, audit };
}
