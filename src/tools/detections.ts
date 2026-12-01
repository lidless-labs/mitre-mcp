import { READ_ONLY } from "@lidless-labs/effect-operator-kit";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { AttackDataStore } from "../data/index.js";
import { referenceDataJson } from "../output.js";

const RESULT_LIMIT = 50;

function analyticResult(
  analytic: ReturnType<AttackDataStore["getAllAnalytics"]>[number],
  componentsByStixId: Map<string, ReturnType<AttackDataStore["getDataComponents"]>[number]>,
) {
  return {
    id: analytic.id,
    name: analytic.name,
    description: analytic.description,
    platforms: analytic.platforms,
    logSources: analytic.logSourceReferences.map((reference) => ({
      dataComponent: reference.x_mitre_data_component_ref
        ? componentsByStixId.get(reference.x_mitre_data_component_ref)?.name ?? reference.x_mitre_data_component_ref
        : undefined,
      logSourceName: reference.name,
      channel: reference.channel,
    })),
    mutableElements: analytic.mutableElements,
    deprecated: analytic.deprecated,
    revoked: analytic.revoked,
  };
}

export function registerDetectionTools(server: McpServer, store: AttackDataStore): void {
  server.tool(
    "mitre_get_detection_strategy",
    "Get a detection strategy by DET ID, including detected techniques and analytics",
    {
      id: z.string().describe("ATT&CK detection strategy ID (e.g., DET0103)"),
    },
    READ_ONLY,
    async ({ id }) => {
      try {
        const normalizedId = id.trim().toUpperCase();
        const strategy = normalizedId
          ? store.getAllDetectionStrategies().find((item) => item.id !== "" && item.id.toUpperCase() === normalizedId)
          : undefined;
        if (!strategy) {
          return {
            content: [{ type: "text" as const, text: `Detection strategy ${id} not found` }],
            isError: true,
          };
        }

        const analyticsByStixId = new Map(store.getAllAnalytics().map((analytic) => [analytic.stixId, analytic]));
        const componentsByStixId = new Map(store.getDataComponents().map((component) => [component.stixId, component]));
        const analytics = strategy.analyticIds
          .map((analyticId) => analyticsByStixId.get(analyticId))
          .filter((analytic) => analytic !== undefined);
        const analyticIds = strategy.analyticIds.map((analyticId) => {
          const analytic = analyticsByStixId.get(analyticId);
          return analytic ? analytic.id : analyticId;
        });
        const techniques = store
          .getRelationships()
          .filter((relationship) => relationship.sourceRef === strategy.stixId && relationship.relationshipType === "detects")
          .map((relationship) => store.getTechniqueByStixId(relationship.targetRef))
          .filter((technique) => technique !== undefined)
          .map((technique) => ({
            id: technique.id,
            name: technique.name,
            deprecated: technique.deprecated,
            revoked: technique.revoked,
          }));

        return {
          content: [{
            type: "text" as const,
            text: referenceDataJson({
              id: strategy.id,
              name: strategy.name,
              description: strategy.description,
              analyticIds,
              techniques,
              analytics: analytics.map((analytic) => analyticResult(analytic, componentsByStixId)),
              deprecated: strategy.deprecated,
              revoked: strategy.revoked,
            }, null, 2),
          }],
        };
      } catch {
        return { content: [{ type: "text" as const, text: "ATT&CK request failed." }], isError: true };
      }
    },
  );

  server.tool(
    "mitre_search_detection_strategies",
    "Search ATT&CK detection strategies by keyword, technique, platform, or data component",
    {
      query: z.string().optional().describe("Keyword or ATT&CK DET/AN ID to search in strategy and analytic names or descriptions"),
      technique: z.string().optional().describe("Filter by detected ATT&CK technique ID (e.g., T1059)"),
      platform: z.string().optional().describe("Filter by analytic platform (e.g., Windows, Linux, Cloud)"),
      dataComponent: z.string().optional().describe("Filter by analytic data component name"),
    },
    READ_ONLY,
    async ({ query, technique, platform, dataComponent }) => {
      try {
        const analyticsByStixId = new Map(store.getAllAnalytics().map((analytic) => [analytic.stixId, analytic]));
        const componentsByStixId = new Map(store.getDataComponents().map((component) => [component.stixId, component]));
        const relationships = store.getRelationships();
        const queryText = query?.trim().toLowerCase();
        const techniqueId = technique?.trim().toUpperCase();
        const platformName = platform?.trim().toLowerCase();
        const componentName = dataComponent?.trim().toLowerCase();
        const allStrategies = store.getAllDetectionStrategies();
        const matchingStrategyIds = techniqueId
          ? new Set(relationships
            .filter((relationship) => relationship.relationshipType === "detects")
            .filter((relationship) => store.getTechniqueByStixId(relationship.targetRef)?.id.toUpperCase() === techniqueId)
            .map((relationship) => relationship.sourceRef))
          : undefined;
        const matches = allStrategies.filter((strategy) => {
          const strategyAnalytics = strategy.analyticIds
            .map((analyticId) => analyticsByStixId.get(analyticId))
            .filter((analytic) => analytic !== undefined);
          const searchText = [strategy.id, strategy.name, strategy.description]
            .concat(strategyAnalytics.flatMap((analytic) => [analytic.id, analytic.name, analytic.description]))
            .join(" ")
            .toLowerCase();

          if (queryText && !searchText.includes(queryText)) return false;
          if (platformName && !strategyAnalytics.some((analytic) => analytic.platforms.some((value) => value.toLowerCase() === platformName))) return false;
          if (componentName && !strategyAnalytics.some((analytic) => analytic.logSourceReferences.some((reference) => {
            const componentId = reference.x_mitre_data_component_ref;
            return !!componentId && (componentsByStixId.get(componentId)?.name.toLowerCase().includes(componentName) ?? false);
          }))) return false;
          if (matchingStrategyIds && !matchingStrategyIds.has(strategy.stixId)) return false;
          return true;
        });

        const strategySummaries = matches.slice(0, RESULT_LIMIT).map((strategy) => {
          const linkedAnalytics = strategy.analyticIds
            .map((analyticId) => analyticsByStixId.get(analyticId))
            .filter((analytic) => analytic !== undefined);
          return {
            id: strategy.id,
            name: strategy.name,
            description: strategy.description.slice(0, 200),
            analyticIds: linkedAnalytics.map((analytic) => analytic.id),
            analytics: linkedAnalytics.map((analytic) => ({ id: analytic.id, name: analytic.name })),
            deprecated: strategy.deprecated,
            revoked: strategy.revoked,
          };
        });

        return {
          content: [{
            type: "text" as const,
            text: referenceDataJson({
              count: matches.length,
              returned: strategySummaries.length,
              truncated: matches.length > strategySummaries.length,
              strategies: strategySummaries,
            }, null, 2),
          }],
        };
      } catch {
        return { content: [{ type: "text" as const, text: "ATT&CK request failed." }], isError: true };
      }
    },
  );

  server.tool(
    "mitre_get_analytic",
    "Get an ATT&CK analytic by AN ID, including platforms, log sources, and mutable elements",
    {
      id: z.string().describe("ATT&CK analytic ID (e.g., AN0001)"),
    },
    READ_ONLY,
    async ({ id }) => {
      try {
        const normalizedId = id.trim().toUpperCase();
        const analytic = normalizedId
          ? store.getAllAnalytics().find((item) => item.id !== "" && item.id.toUpperCase() === normalizedId)
          : undefined;
        if (!analytic) {
          return {
            content: [{ type: "text" as const, text: `Analytic ${id} not found` }],
            isError: true,
          };
        }
        const componentsByStixId = new Map(store.getDataComponents().map((component) => [component.stixId, component]));
        return {
          content: [{
            type: "text" as const,
            text: referenceDataJson(analyticResult(analytic, componentsByStixId), null, 2),
          }],
        };
      } catch {
        return { content: [{ type: "text" as const, text: "ATT&CK request failed." }], isError: true };
      }
    },
  );
}
