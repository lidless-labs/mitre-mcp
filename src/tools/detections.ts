import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { AttackDataStore } from "../data/index.js";

export function registerDetectionTools(server: McpServer, store: AttackDataStore): void {
  server.tool("mitre_get_detection_strategy", "Get a detection strategy by DET ID, including detected techniques and analytics", {
    id: z.string().describe("ATT&CK detection strategy ID (e.g., DET0103)"),
  }, async ({ id }) => {
    const strategy = store.getAllDetectionStrategies().find((item) => item.id.toUpperCase() === id.toUpperCase());
    if (!strategy) return { content: [{ type: "text" as const, text: `Detection strategy ${id} not found` }], isError: true };
    const analytics = strategy.analyticIds.map((analyticId) => store.getAllAnalytics().find((item) => item.stixId === analyticId)).filter((item) => item !== undefined);
    const techniques = store.getRelationships().filter((r) => r.sourceRef === strategy.stixId && r.relationshipType === "detects").map((r) => {
      const technique = store.getTechniqueByStixId(r.targetRef);
      return technique ? { id: technique.id, name: technique.name, deprecated: technique.deprecated, revoked: technique.revoked } : undefined;
    }).filter((item) => item !== undefined);
    return { content: [{ type: "text" as const, text: JSON.stringify({ ...strategy, techniques, analytics }, null, 2) }] };
  });

  server.tool("mitre_search_detection_strategies", "Search ATT&CK detection strategies by keyword, technique, platform, or data component", {
    query: z.string().optional(), technique: z.string().optional(), platform: z.string().optional(), dataComponent: z.string().optional(),
  }, async ({ query, technique, platform, dataComponent }) => {
    const analytics = store.getAllAnalytics();
    const components = store.getDataComponents();
    const matches = store.getAllDetectionStrategies().filter((strategy) => {
      const strategyAnalytics = strategy.analyticIds.map((id) => analytics.find((item) => item.stixId === id)).filter((item) => item !== undefined);
      const text = `${strategy.name} ${strategy.description}`.toLowerCase();
      if (query && !text.includes(query.toLowerCase()) && !strategyAnalytics.some((a) => `${a.name} ${a.description}`.toLowerCase().includes(query.toLowerCase()))) return false;
      if (platform && !strategyAnalytics.some((a) => a.platforms.some((value) => value.toLowerCase() === platform.toLowerCase()))) return false;
      if (dataComponent && !strategyAnalytics.some((a) => a.logSourceReferences.some((ref) => components.find((c) => c.stixId === ref.x_mitre_data_component_ref)?.name.toLowerCase().includes(dataComponent.toLowerCase())))) return false;
      if (technique && !store.getRelationships().some((r) => r.sourceRef === strategy.stixId && r.relationshipType === "detects" && store.getTechniqueByStixId(r.targetRef)?.id.toUpperCase() === technique.toUpperCase())) return false;
      return true;
    }).slice(0, 50);
    return { content: [{ type: "text" as const, text: JSON.stringify({ count: matches.length, strategies: matches }, null, 2) }] };
  });

  server.tool("mitre_get_analytic", "Get an ATT&CK analytic by AN ID, including platforms, log sources, and mutable elements", {
    id: z.string().describe("ATT&CK analytic ID (e.g., AN0001)"),
  }, async ({ id }) => {
    const analytic = store.getAllAnalytics().find((item) => item.id.toUpperCase() === id.toUpperCase());
    if (!analytic) return { content: [{ type: "text" as const, text: `Analytic ${id} not found` }], isError: true };
    const components = store.getDataComponents();
    const logSources = analytic.logSourceReferences.map((ref) => ({
      dataComponent: components.find((component) => component.stixId === ref.x_mitre_data_component_ref)?.name ?? ref.x_mitre_data_component_ref,
      logSourceName: ref.name,
      channel: ref.channel,
    }));
    return { content: [{ type: "text" as const, text: JSON.stringify({ ...analytic, logSources }, null, 2) }] };
  });
}
