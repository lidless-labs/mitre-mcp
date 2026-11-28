import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { AttackDataStore } from "../data/index.js";
import { referenceDataJson } from "../output.js";

const RESULT_LIMIT = 50;

export function registerDetectionTools(server: McpServer, store: AttackDataStore): void {
  server.tool(
    "mitre_get_detection_strategy",
    "Get a detection strategy by DET ID, including detected techniques and analytics",
    {
      id: z.string().describe("ATT&CK detection strategy ID (e.g., DET0103)"),
    },
    async ({ id }) => {
      try {
        const strategy = store
          .getAllDetectionStrategies()
          .find((item) => item.id.toUpperCase() === id.toUpperCase());
        if (!strategy) {
          return {
            content: [{ type: "text" as const, text: `Detection strategy ${id} not found` }],
            isError: true,
          };
        }

        const allAnalytics = store.getAllAnalytics();
        const analytics = strategy.analyticIds
          .map((analyticId) => allAnalytics.find((item) => item.stixId === analyticId))
          .filter((analytic) => analytic !== undefined);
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
            text: referenceDataJson({ ...strategy, techniques, analytics }, null, 2),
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
    async ({ query, technique, platform, dataComponent }) => {
      try {
        const analytics = store.getAllAnalytics();
        const components = store.getDataComponents();
        const relationships = store.getRelationships();
        const queryText = query?.toLowerCase();
        const matches = store.getAllDetectionStrategies().filter((strategy) => {
          const strategyAnalytics = strategy.analyticIds
            .map((analyticId) => analytics.find((analytic) => analytic.stixId === analyticId))
            .filter((analytic) => analytic !== undefined);
          const searchText = [strategy.id, strategy.name, strategy.description]
            .concat(strategyAnalytics.flatMap((analytic) => [analytic.id, analytic.name, analytic.description]))
            .join(" ")
            .toLowerCase();

          if (queryText && !searchText.includes(queryText)) return false;
          if (platform && !strategyAnalytics.some((analytic) => analytic.platforms.some((value) => value.toLowerCase() === platform.toLowerCase()))) return false;
          if (dataComponent && !strategyAnalytics.some((analytic) => analytic.logSourceReferences.some((reference) =>
            components.find((component) => component.stixId === reference.x_mitre_data_component_ref)?.name.toLowerCase().includes(dataComponent.toLowerCase()),
          ))) return false;
          if (technique && !relationships.some((relationship) =>
            relationship.sourceRef === strategy.stixId && relationship.relationshipType === "detects" &&
            store.getTechniqueByStixId(relationship.targetRef)?.id.toUpperCase() === technique.toUpperCase(),
          )) return false;
          return true;
        });

        const strategies = matches.slice(0, RESULT_LIMIT).map((strategy) => {
          const linkedAnalytics = strategy.analyticIds
            .map((analyticId) => analytics.find((analytic) => analytic.stixId === analyticId))
            .filter((analytic) => analytic !== undefined);
          return {
            id: strategy.id,
            name: strategy.name,
            description: strategy.description,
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
              returned: strategies.length,
              truncated: matches.length > strategies.length,
              strategies,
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
    async ({ id }) => {
      try {
        const analytic = store.getAllAnalytics().find((item) => item.id.toUpperCase() === id.toUpperCase());
        if (!analytic) {
          return {
            content: [{ type: "text" as const, text: `Analytic ${id} not found` }],
            isError: true,
          };
        }
        const components = store.getDataComponents();
        const logSources = analytic.logSourceReferences.map((reference) => ({
          dataComponent: components.find((component) => component.stixId === reference.x_mitre_data_component_ref)?.name
            ?? reference.x_mitre_data_component_ref,
          logSourceName: reference.name,
          channel: reference.channel,
        }));
        return {
          content: [{
            type: "text" as const,
            text: referenceDataJson({ ...analytic, logSources }, null, 2),
          }],
        };
      } catch {
        return { content: [{ type: "text" as const, text: "ATT&CK request failed." }], isError: true };
      }
    },
  );
}
