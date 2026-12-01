import { READ_ONLY, annotate } from "@lidless-labs/effect-operator-kit";
import { referenceDataJson } from "../output.js";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { AttackDataStore } from "../data/index.js";
import type { MitreConfig } from "../types.js";
import { getLastUpdated } from "../data/loader.js";

const REFRESH_REPLY_TIMEOUT_MS = 50_000;

export function registerManagementTools(
  server: McpServer,
  store: AttackDataStore,
  config: MitreConfig,
): void {
  server.tool(
    "mitre_update_data",
    "Force an update of the local ATT&CK data cache by re-downloading STIX bundles",
    {},
    annotate({ destructive: false, idempotent: true, openWorld: true }),
    async () => {
      let timeout: ReturnType<typeof setTimeout> | undefined;
      try {
        const completed = await Promise.race([
          store.refresh().then(() => true),
          new Promise<false>((resolve) => {
            timeout = setTimeout(() => resolve(false), REFRESH_REPLY_TIMEOUT_MS);
          }),
        ]);

        const result = completed
          ? {
            status: "updated",
            lastUpdated: new Date().toISOString(),
            matrices: config.matrices,
            stats: store.getStats(),
          }
          : {
            status: "started",
            matrices: config.matrices,
            message: "The refresh is still running. Check refreshStatus in mitre_data_version for the outcome.",
          };
        return {
          content: [
            {
              type: "text" as const,
              text: referenceDataJson(result, null, 2),
            },
          ],
        };
      } catch (error) {
        return {
          content: [
            {
              type: "text" as const,
              text: "ATT&CK data update failed. Check connectivity and cache access.",
            },
          ],
          isError: true,
        };
      } finally {
        clearTimeout(timeout);
      }
    },
  );

  server.tool(
    "mitre_data_version",
    "Get current ATT&CK data version, freshness, object counts, and refresh status",
    {},
    READ_ONLY,
    async () => {
      try {
        const stats = store.getStats();
        const lastUpdated = getLastUpdated(config.dataDir);

        return {
          content: [
            {
              type: "text" as const,
              text: referenceDataJson(
                {
                  matrices: config.matrices,
                  lastUpdated: lastUpdated || "never",
                  stats,
                  refreshStatus: store.getRefreshStatus(),
                },
                null,
                2,
              ),
            },
          ],
        };
      } catch (error) {
        return {
          content: [
            {
              type: "text" as const,
              text: "ATT&CK request failed.",
            },
          ],
          isError: true,
        };
      }
    },
  );
}
