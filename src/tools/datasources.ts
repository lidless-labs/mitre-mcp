import { READ_ONLY } from "@lidless-labs/effect-operator-kit";
import { referenceDataJson } from "../output.js";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { AttackDataStore } from "../data/index.js";
import type { AttackDataComponent, AttackDataSource } from "../types.js";

function matchesName(input: string, name: string): boolean {
  const normalizedInput = input.trim().toLowerCase();
  const normalizedName = name.trim().toLowerCase();
  return normalizedInput.length > 0 && (
    normalizedName === normalizedInput || normalizedName.startsWith(`${normalizedInput} `)
  );
}

export function resolveAvailableComponentIds(
  availableDataSources: string[],
  components: AttackDataComponent[],
  dataSources: AttackDataSource[],
): Set<string> {
  const byStixId = new Map(dataSources.map((source) => [source.stixId, source]));
  const componentIds = new Set<string>();

  for (const suppliedValue of availableDataSources) {
    const value = suppliedValue.trim();
    if (!value) continue;
    const separator = value.indexOf(":");
    const sourcePrefix = separator >= 0 ? value.slice(0, separator).trim().toLowerCase() : "";
    const componentName = (separator >= 0 ? value.slice(separator + 1) : value).trim().toLowerCase();

    for (const component of components) {
      const isId = [component.attackId, component.id, component.stixId]
        .some((id) => id.toLowerCase() === value.toLowerCase());
      const matchesComponent = matchesName(componentName, component.name);
      const dataSource = byStixId.get(component.dataSourceId);
      const matchesDataSource = separator < 0 && !!dataSource && matchesName(componentName, dataSource.name);
      const namedDataSource = dataSources.some((source) => source.name.toLowerCase() === sourcePrefix);
      const matchesLegacyPair = separator >= 0 && sourcePrefix.length > 0 && (
        dataSource
          ? dataSource.name.toLowerCase() === sourcePrefix && matchesComponent
          : namedDataSource && component.name.toLowerCase() === componentName
      );

      if (isId || (separator < 0 && matchesComponent) || matchesDataSource || matchesLegacyPair) {
        componentIds.add(component.stixId);
      }
    }
  }

  return componentIds;
}

export function registerDataSourceTools(
  server: McpServer,
  store: AttackDataStore,
): void {
  server.tool(
    "mitre_get_datasource",
    "Get details on a data source and its components with detectable techniques",
    {
      dataSourceId: z
        .string()
        .optional()
        .describe('Data source ID (e.g., "DS0009")'),
      name: z
        .string()
        .optional()
        .describe('Data source name (e.g., "Process")'),
    },
    READ_ONLY,
    async ({ dataSourceId, name }) => {
      try {
        const lookup = dataSourceId || name;
        if (!lookup) {
          return {
            content: [
              {
                type: "text" as const,
                text: "Must provide either dataSourceId or name",
              },
            ],
            isError: true,
          };
        }

        const ds = store.getDataSource(lookup);
        if (!ds) {
          return {
            content: [
              {
                type: "text" as const,
                text: `Data source "${lookup}" not found`,
              },
            ],
            isError: true,
          };
        }

        const components = store
          .getComponentsForDataSource(ds.stixId)
          .map((dc) => {
            const detects = store
              .getTechniquesDetectedByComponent(dc.stixId)
              .map((t) => ({ id: t.id, name: t.name }));
            return {
              name: dc.name,
              description: dc.description,
              detectedTechniques: detects,
            };
          });

        return {
          content: [
            {
              type: "text" as const,
              text: referenceDataJson(
                {
                  id: ds.id,
                  name: ds.name,
                  description: ds.description,
                  platforms: ds.platforms,
                  components,
                  references: ds.references,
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

  server.tool(
    "mitre_detection_coverage",
    "Analyze detection coverage. Available sources match data-component names exactly or by case-insensitive word-boundary prefix (for example, Process matches Process Creation and Process Access), ATT&CK data-component IDs (DCxxxx), or legacy DataSource: Component values.",
    {
      availableDataSources: z
        .array(z.string())
        .describe(
          "List of data source names you collect (e.g., ['Process', 'Network Traffic', 'File'])",
        ),
    },
    READ_ONLY,
    async ({ availableDataSources }) => {
      try {
        const allTechniques = store.getAllTechniques();
        const allTactics = store.getAllTactics();
        const allDataSources = store.getAllDataSources();
        const matrices = store.getDataMatrices();
        const componentsByMatrix = new Map(matrices.map((matrix) => [
          matrix,
          resolveAvailableComponentIds(availableDataSources, store.getDataComponents(matrix), allDataSources),
        ]));
        const matchedInputs = new Set<string>();
        for (const input of availableDataSources) {
          if (matrices.some((matrix) => resolveAvailableComponentIds([input], store.getDataComponents(matrix), allDataSources).size > 0)) {
            matchedInputs.add(input.trim().toLowerCase());
          }
        }
        const detectableTechStixIds = new Set<string>();
        for (const matrix of matrices) {
          const availableComponentIds = componentsByMatrix.get(matrix)!;
          const relationships = store.getRelationships(matrix);

          if (store.hasDetectionStrategiesForMatrix(matrix)) {
            const analyticsById = new Map(store.getAllAnalytics(matrix).map((analytic) => [analytic.stixId, analytic]));
            for (const strategy of store.getAllDetectionStrategies(matrix)) {
              if (strategy.deprecated || strategy.revoked) continue;
              const hasAvailableComponent = strategy.analyticIds.some((analyticId) => {
                const analytic = analyticsById.get(analyticId);
                return !!analytic && !analytic.deprecated && !analytic.revoked && analytic.logSourceReferences.some(
                  (source) => !!source.x_mitre_data_component_ref && availableComponentIds.has(source.x_mitre_data_component_ref),
                );
              });
              if (!hasAvailableComponent) continue;
              for (const relationship of relationships) {
                if (relationship.relationshipType === "detects" && relationship.sourceRef === strategy.stixId) {
                  detectableTechStixIds.add(relationship.targetRef);
                }
              }
            }
          }
          else {
            // Legacy bundles connect data components directly to techniques.
            for (const relationship of relationships) {
              if (relationship.relationshipType === "detects" && availableComponentIds.has(relationship.sourceRef)) {
                detectableTechStixIds.add(relationship.targetRef);
              }
            }
          }
        }

        const detectableTechniques = allTechniques.filter((t) =>
          detectableTechStixIds.has(t.stixId),
        );
        const detectableIds = new Set(detectableTechniques.map((t) => t.id));

        // Gap analysis by tactic
        const gapsByTactic = allTactics.map((tactic) => {
          const tacticTechs = store.getTechniquesForTactic(tactic.shortName);
          const covered = tacticTechs.filter((t) => detectableIds.has(t.id));
          const gaps = tacticTechs
            .filter((t) => !detectableIds.has(t.id))
            .map((t) => `${t.id} - ${t.name}`);

          return {
            tactic: tactic.name,
            coveredCount: covered.length,
            totalCount: tacticTechs.length,
            gaps: gaps.slice(0, 10),
          };
        });

        // Top gaps: techniques not covered
        const topGaps = allTechniques
          .filter((t) => !detectableIds.has(t.id) && !t.isSubtechnique)
          .slice(0, 20)
          .map((t) => ({
            technique: `${t.id} - ${t.name}`,
            tactics: t.tactics,
            dataSources: t.dataSources,
          }));

        // Recommendations
        const unmatchedInputs = availableDataSources.filter(
          (name) => !matchedInputs.has(name.trim().toLowerCase()),
        );
        const recommendations = unmatchedInputs.slice(0, 5).map(
          (name) => `No ATT&CK data component matches "${name}"`,
        );

        const result = {
          totalTechniques: allTechniques.length,
          detectableTechniques: detectableTechniques.length,
          coveragePercentage: Math.round(
            (detectableTechniques.length / allTechniques.length) * 100,
          ),
          gapsByTactic,
          topGaps,
          recommendations,
        };

        return {
          content: [
            { type: "text" as const, text: referenceDataJson(result, null, 2) },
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
