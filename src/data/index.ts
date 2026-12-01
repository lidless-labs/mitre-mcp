import type {
  AttackCampaign,
  AttackDataComponent,
  AttackDataSource,
  AttackDetectionStrategy,
  AttackAnalytic,
  AttackGroup,
  AttackMitigation,
  AttackRelationship,
  AttackReplacement,
  AttackSoftware,
  AttackTactic,
  AttackTechnique,
  MatrixType,
  MitreConfig,
  StixBundle,
} from "../types.js";
import { ENTERPRISE_TACTIC_ORDER } from "../types.js";
import {
  downloadAllMatrices,
  getLastUpdated,
  hasCachedData,
  isCacheStale,
  loadCachedBundles,
} from "./loader.js";
import {
  parseCampaigns,
  parseDataComponents,
  parseDataSources,
  parseDetectionStrategies,
  parseAnalytics,
  parseGroups,
  parseMitigations,
  parseRelationships,
  parseSoftware,
  parseTactics,
  parseTechniques,
} from "./parser.js";

export class AttackDataStore {
  private techniques: Map<string, AttackTechnique> = new Map();
  private techniquesByStixId: Map<string, AttackTechnique> = new Map();
  private tactics: Map<string, AttackTactic> = new Map();
  private tacticsByShortName: Map<string, AttackTactic> = new Map();
  private groups: Map<string, AttackGroup> = new Map();
  private groupsByStixId: Map<string, AttackGroup> = new Map();
  private groupsByName: Map<string, AttackGroup> = new Map();
  private software: Map<string, AttackSoftware> = new Map();
  private softwareByStixId: Map<string, AttackSoftware> = new Map();
  private softwareByName: Map<string, AttackSoftware> = new Map();
  private mitigations: Map<string, AttackMitigation> = new Map();
  private mitigationsByStixId: Map<string, AttackMitigation> = new Map();
  private dataSources: Map<string, AttackDataSource> = new Map();
  private dataSourcesByStixId: Map<string, AttackDataSource> = new Map();
  private dataSourcesByName: Map<string, AttackDataSource> = new Map();
  private campaigns: Map<string, AttackCampaign> = new Map();
  private campaignsByStixId: Map<string, AttackCampaign> = new Map();
  private campaignsByName: Map<string, AttackCampaign> = new Map();
  private dataComponents: AttackDataComponent[] = [];
  private detectionStrategies: Map<string, AttackDetectionStrategy> = new Map();
  private analytics: Map<string, AttackAnalytic> = new Map();
  private detectionStrategiesByMatrix: Map<MatrixType, AttackDetectionStrategy[]> = new Map();
  private analyticsByMatrix: Map<MatrixType, AttackAnalytic[]> = new Map();
  private dataComponentsByMatrix: Map<MatrixType, AttackDataComponent[]> = new Map();
  private relationshipsByMatrix: Map<MatrixType, AttackRelationship[]> = new Map();
  private relationships: AttackRelationship[] = [];
  private replacementTargets: Map<string, string> = new Map();
  private replacements: Map<string, AttackReplacement> = new Map();

  private config: MitreConfig;
  private loaded = false;
  private refreshPromise: Promise<void> | undefined;
  private refreshStatus: "idle" | "running" | "completed" | "failed" = "idle";

  constructor(config: MitreConfig) {
    this.config = config;
  }

  async initialize(): Promise<void> {
    const { dataDir, matrices, updateInterval } = this.config;

    let bundles: Map<MatrixType, StixBundle> | null = null;

    if (hasCachedData(dataDir, matrices) && !isCacheStale(dataDir, updateInterval)) {
      bundles = loadCachedBundles(dataDir, matrices);
    }

    if (!bundles) {
      try {
        bundles = await downloadAllMatrices(dataDir, matrices, this.config.downloadTimeoutMs);
      } catch (error) {
        bundles = loadCachedBundles(dataDir, matrices);
        if (!bundles) {
          throw new Error(
            `Failed to load ATT&CK data: ${error instanceof Error ? error.message : String(error)}`,
          );
        }
      }
    }

    this.loadFromBundles(bundles);
  }

  // Every session uses this same promise and continues reading the old snapshot
  // while downloads are pending. A failed update is retryable on the next call.
  refresh(): Promise<void> {
    if (this.refreshPromise) return this.refreshPromise;

    this.refreshStatus = "running";
    this.refreshPromise = downloadAllMatrices(this.config.dataDir, this.config.matrices, this.config.downloadTimeoutMs)
      .then((bundles) => {
        this.loadFromBundles(bundles);
        this.refreshStatus = "completed";
      })
      .catch((error: unknown) => {
        this.refreshStatus = "failed";
        throw error;
      })
      .finally(() => { this.refreshPromise = undefined; });
    return this.refreshPromise;
  }

  getRefreshStatus() {
    return this.refreshStatus;
  }

  loadFromBundles(bundles: Map<MatrixType, StixBundle>): void {
    const next = new AttackDataStore(this.config);
    const matrixOrder: MatrixType[] = ["enterprise", "mobile", "ics"];
    for (const matrix of matrixOrder) {
      const bundle = bundles.get(matrix);
      if (bundle) next.indexBundle(bundle, matrix);
    }
    next.indexReplacements();
    // Parsing completes before replacement. This synchronous section cannot
    // interleave with another request on the Node event loop.
    this.techniques = next.techniques;
    this.techniquesByStixId = next.techniquesByStixId;
    this.tactics = next.tactics;
    this.tacticsByShortName = next.tacticsByShortName;
    this.groups = next.groups;
    this.groupsByStixId = next.groupsByStixId;
    this.groupsByName = next.groupsByName;
    this.software = next.software;
    this.softwareByStixId = next.softwareByStixId;
    this.softwareByName = next.softwareByName;
    this.mitigations = next.mitigations;
    this.mitigationsByStixId = next.mitigationsByStixId;
    this.dataSources = next.dataSources;
    this.dataSourcesByStixId = next.dataSourcesByStixId;
    this.dataSourcesByName = next.dataSourcesByName;
    this.campaigns = next.campaigns;
    this.campaignsByStixId = next.campaignsByStixId;
    this.campaignsByName = next.campaignsByName;
    this.dataComponents = next.dataComponents;
    this.detectionStrategies = next.detectionStrategies;
    this.analytics = next.analytics;
    this.detectionStrategiesByMatrix = next.detectionStrategiesByMatrix;
    this.analyticsByMatrix = next.analyticsByMatrix;
    this.dataComponentsByMatrix = next.dataComponentsByMatrix;
    this.relationshipsByMatrix = next.relationshipsByMatrix;
    this.relationships = next.relationships;
    this.replacements = next.replacements;
    this.loaded = true;
  }

  private indexReplacements(): void {
    for (const relationship of this.relationships) {
      if (relationship.relationshipType !== "revoked-by") continue;
      this.replacementTargets.set(relationship.sourceRef, relationship.targetRef);
    }

    for (const sourceRef of this.replacementTargets.keys()) {
      const visited = new Set([sourceRef]);
      let targetRef = this.replacementTargets.get(sourceRef);
      while (targetRef && !visited.has(targetRef)) {
        visited.add(targetRef);
        const target = this.getObjectByStixId(targetRef);
        if (!target) break;
        if (!target.revoked) {
          this.replacements.set(sourceRef, { id: target.id, name: target.name });
          break;
        }
        targetRef = this.replacementTargets.get(targetRef);
      }
    }
  }

  private getObjectByStixId(stixId: string): AttackTechnique | AttackGroup | AttackSoftware | AttackMitigation | undefined {
    return this.techniquesByStixId.get(stixId)
      ?? this.groupsByStixId.get(stixId)
      ?? this.softwareByStixId.get(stixId)
      ?? this.mitigationsByStixId.get(stixId);
  }

  private indexBundle(bundle: StixBundle, matrix: MatrixType): void {
    const techniques = parseTechniques(bundle);
    for (const t of techniques) {
      this.techniques.set(t.id, t);
      this.techniquesByStixId.set(t.stixId, t);
    }

    const tactics = parseTactics(bundle, ENTERPRISE_TACTIC_ORDER, matrix);
    for (const t of tactics) {
      if (this.tactics.has(t.id)) continue;
      t.order = this.tactics.size;
      this.tactics.set(t.id, t);
      if (!this.tacticsByShortName.has(t.shortName)) {
        this.tacticsByShortName.set(t.shortName, t);
      }
    }

    const groups = parseGroups(bundle);
    for (const g of groups) {
      this.groups.set(g.id, g);
      this.groupsByStixId.set(g.stixId, g);
      this.groupsByName.set(g.name.toLowerCase(), g);
      for (const alias of g.aliases) {
        this.groupsByName.set(alias.toLowerCase(), g);
      }
    }

    const software = parseSoftware(bundle);
    for (const s of software) {
      this.software.set(s.id, s);
      this.softwareByStixId.set(s.stixId, s);
      this.softwareByName.set(s.name.toLowerCase(), s);
      for (const alias of s.aliases) {
        this.softwareByName.set(alias.toLowerCase(), s);
      }
    }

    const mitigations = parseMitigations(bundle);
    for (const m of mitigations) {
      this.mitigations.set(m.id, m);
      this.mitigationsByStixId.set(m.stixId, m);
    }

    const dataSources = parseDataSources(bundle);
    for (const ds of dataSources) {
      this.dataSources.set(ds.id, ds);
      this.dataSourcesByStixId.set(ds.stixId, ds);
      this.dataSourcesByName.set(ds.name.toLowerCase(), ds);
    }

    const campaigns = parseCampaigns(bundle);
    for (const c of campaigns) {
      this.campaigns.set(c.id, c);
      this.campaignsByStixId.set(c.stixId, c);
      this.campaignsByName.set(c.name.toLowerCase(), c);
      for (const alias of c.aliases) {
        this.campaignsByName.set(alias.toLowerCase(), c);
      }
    }

    const components = parseDataComponents(bundle);
    const relationships = parseRelationships(bundle);
    const strategies = parseDetectionStrategies(bundle);
    const analytics = parseAnalytics(bundle);
    this.dataComponents.push(...components);
    this.relationships.push(...relationships);
    this.dataComponentsByMatrix.set(matrix, components);
    this.relationshipsByMatrix.set(matrix, relationships);
    this.detectionStrategiesByMatrix.set(matrix, strategies);
    this.analyticsByMatrix.set(matrix, analytics);
    for (const strategy of strategies) {
      this.detectionStrategies.set(strategy.stixId, strategy);
    }
    for (const analytic of analytics) {
      this.analytics.set(analytic.stixId, analytic);
    }
    this.attachDetectionData(strategies, analytics, components, relationships);
  }

  private attachDetectionData(
    strategies: AttackDetectionStrategy[],
    analytics: AttackAnalytic[],
    components: AttackDataComponent[],
    relationships: AttackRelationship[],
  ): void {
    const componentsById = new Map(components.map((component) => [component.stixId, component]));
    const analyticsById = new Map(analytics.map((analytic) => [analytic.stixId, analytic]));
    for (const strategy of strategies) {
      if (strategy.deprecated || strategy.revoked) continue;
      const activeAnalytics = strategy.analyticIds
        .map((analyticId) => analyticsById.get(analyticId))
        .filter((analytic): analytic is AttackAnalytic => !!analytic && !analytic.deprecated && !analytic.revoked);
      if (activeAnalytics.length === 0) continue;
      const attachedStrategy = {
        ...strategy,
        analyticIds: activeAnalytics.map((analytic) => analytic.stixId),
      };
      const detected = relationships
        .filter((relationship) => relationship.relationshipType === "detects" && relationship.sourceRef === strategy.stixId)
        .map((relationship) => this.techniquesByStixId.get(relationship.targetRef))
        .filter((technique): technique is AttackTechnique => !!technique);
      for (const technique of detected) {
        if (!technique.detectionStrategies.some((item) => item.stixId === attachedStrategy.stixId)) {
          technique.detectionStrategies.push(attachedStrategy);
        }
        for (const analytic of activeAnalytics) {
          for (const logSource of analytic.logSourceReferences) {
            const component = logSource.x_mitre_data_component_ref
              ? componentsById.get(logSource.x_mitre_data_component_ref)
              : undefined;
            if (!component) continue;
            const dataSource = this.dataSourcesByStixId.get(component.dataSourceId);
            const value = dataSource ? `${dataSource.name}: ${component.name}` : component.name;
            if (!technique.dataSources.includes(value)) technique.dataSources.push(value);
          }
        }
      }
    }
  }

  isLoaded(): boolean {
    return this.loaded;
  }

  // Technique queries

  getTechnique(id: string): AttackTechnique | undefined {
    return this.techniques.get(id.toUpperCase());
  }

  getTechniqueByStixId(stixId: string): AttackTechnique | undefined {
    return this.techniquesByStixId.get(stixId);
  }

  getReplacement(stixId: string): AttackReplacement | undefined {
    return this.replacements.get(stixId);
  }

  getRevocationInfo(item: { id: string; stixId: string; revoked: boolean }): Partial<{
    revokedBy: AttackReplacement;
    note: string;
  }> {
    const revokedBy = item.revoked ? this.getReplacement(item.stixId) : undefined;
    return revokedBy
      ? { revokedBy, note: `${item.id} was revoked, see ${revokedBy.id}` }
      : {};
  }

  getAllTechniques(includeDeprecated = false): AttackTechnique[] {
    const all = Array.from(this.techniques.values());
    if (includeDeprecated) return all;
    return all.filter((t) => !t.deprecated && !t.revoked);
  }

  searchTechniques(opts: {
    query?: string;
    tactic?: string;
    platform?: string;
    dataSource?: string;
    isSubtechnique?: boolean;
  }): AttackTechnique[] {
    let results = this.getAllTechniques();

    if (opts.query) {
      const q = opts.query.toLowerCase();
      results = results.filter(
        (t) =>
          t.name.toLowerCase().includes(q) ||
          t.description.toLowerCase().includes(q) ||
          t.id.toLowerCase().includes(q),
      );
    }

    if (opts.tactic) {
      const tactic = opts.tactic.toLowerCase();
      results = results.filter((t) =>
        t.tactics.some((ta) => ta.toLowerCase() === tactic),
      );
    }

    if (opts.platform) {
      const platform = opts.platform.toLowerCase();
      results = results.filter((t) =>
        t.platforms.some((p) => p.toLowerCase() === platform),
      );
    }

    if (opts.dataSource) {
      const ds = opts.dataSource.toLowerCase();
      results = results.filter((t) =>
        t.dataSources.some((d) => d.toLowerCase().includes(ds)),
      );
    }

    if (opts.isSubtechnique !== undefined) {
      results = results.filter(
        (t) => t.isSubtechnique === opts.isSubtechnique,
      );
    }

    return results;
  }

  getSubtechniques(parentId: string): AttackTechnique[] {
    return this.getAllTechniques().filter((t) => t.parentId === parentId.toUpperCase());
  }

  // Tactic queries

  getTactic(id: string): AttackTactic | undefined {
    return this.tactics.get(id.toUpperCase()) || this.tacticsByShortName.get(id.toLowerCase());
  }

  getAllTactics(): AttackTactic[] {
    return Array.from(this.tactics.values()).sort((a, b) => a.order - b.order);
  }

  getTechniquesForTactic(tacticShortName: string): AttackTechnique[] {
    const name = tacticShortName.toLowerCase();
    return this.getAllTechniques().filter((t) =>
      t.tactics.some((ta) => ta.toLowerCase() === name),
    );
  }

  // Group queries

  getGroup(idOrName: string): AttackGroup | undefined {
    return (
      this.groups.get(idOrName.toUpperCase()) ||
      this.groupsByName.get(idOrName.toLowerCase())
    );
  }

  getAllGroups(includeDeprecated = false): AttackGroup[] {
    const all = Array.from(this.groups.values());
    if (includeDeprecated) return all;
    return all.filter((g) => !g.deprecated && !g.revoked);
  }

  searchGroups(opts: { query?: string; technique?: string }): AttackGroup[] {
    let results = this.getAllGroups();

    if (opts.query) {
      const q = opts.query.toLowerCase();
      results = results.filter(
        (g) =>
          g.name.toLowerCase().includes(q) ||
          g.description.toLowerCase().includes(q) ||
          g.aliases.some((a) => a.toLowerCase().includes(q)),
      );
    }

    if (opts.technique) {
      const techStixId = this.techniques.get(opts.technique.toUpperCase())?.stixId;
      if (techStixId) {
        const groupStixIds = new Set(
          this.relationships
            .filter(
              (r) =>
                r.targetRef === techStixId && r.relationshipType === "uses",
            )
            .map((r) => r.sourceRef),
        );
        results = results.filter((g) => groupStixIds.has(g.stixId));
      } else {
        results = [];
      }
    }

    return results;
  }

  getGroupTechniques(
    groupStixId: string,
  ): Array<{ technique: AttackTechnique; usage: string }> {
    return this.relationships
      .filter(
        (r) => r.sourceRef === groupStixId && r.relationshipType === "uses",
      )
      .map((r) => {
        const technique = this.techniquesByStixId.get(r.targetRef);
        if (!technique || technique.deprecated || technique.revoked) return null;
        return { technique, usage: r.description };
      })
      .filter((x): x is NonNullable<typeof x> => x !== null);
  }

  getGroupSoftware(
    groupStixId: string,
  ): Array<{ software: AttackSoftware }> {
    return this.relationships
      .filter(
        (r) => r.sourceRef === groupStixId && r.relationshipType === "uses",
      )
      .map((r) => {
        const sw = this.softwareByStixId.get(r.targetRef);
        if (!sw) return null;
        return { software: sw };
      })
      .filter((x): x is NonNullable<typeof x> => x !== null);
  }

  // Software queries

  getSoftware(idOrName: string): AttackSoftware | undefined {
    return (
      this.software.get(idOrName.toUpperCase()) ||
      this.softwareByName.get(idOrName.toLowerCase())
    );
  }

  getAllSoftware(includeDeprecated = false): AttackSoftware[] {
    const all = Array.from(this.software.values());
    if (includeDeprecated) return all;
    return all.filter((s) => !s.deprecated && !s.revoked);
  }

  searchSoftware(opts: {
    query?: string;
    technique?: string;
    type?: "malware" | "tool";
  }): AttackSoftware[] {
    let results = this.getAllSoftware();

    if (opts.type) {
      results = results.filter((s) => s.type === opts.type);
    }

    if (opts.query) {
      const q = opts.query.toLowerCase();
      results = results.filter(
        (s) =>
          s.name.toLowerCase().includes(q) ||
          s.description.toLowerCase().includes(q) ||
          s.aliases.some((a) => a.toLowerCase().includes(q)),
      );
    }

    if (opts.technique) {
      const techStixId = this.techniques.get(opts.technique.toUpperCase())?.stixId;
      if (techStixId) {
        const swStixIds = new Set(
          this.relationships
            .filter(
              (r) =>
                r.targetRef === techStixId && r.relationshipType === "uses",
            )
            .map((r) => r.sourceRef),
        );
        results = results.filter((s) => swStixIds.has(s.stixId));
      } else {
        results = [];
      }
    }

    return results;
  }

  getSoftwareTechniques(
    swStixId: string,
  ): Array<{ technique: AttackTechnique; usage: string }> {
    return this.relationships
      .filter(
        (r) => r.sourceRef === swStixId && r.relationshipType === "uses",
      )
      .map((r) => {
        const technique = this.techniquesByStixId.get(r.targetRef);
        if (!technique || technique.deprecated || technique.revoked) return null;
        return { technique, usage: r.description };
      })
      .filter((x): x is NonNullable<typeof x> => x !== null);
  }

  getSoftwareGroups(
    swStixId: string,
  ): Array<{ group: AttackGroup }> {
    return this.relationships
      .filter(
        (r) => r.targetRef === swStixId && r.relationshipType === "uses",
      )
      .map((r) => {
        const group = this.groupsByStixId.get(r.sourceRef);
        if (!group) return null;
        return { group };
      })
      .filter((x): x is NonNullable<typeof x> => x !== null);
  }

  // Mitigation queries

  getMitigation(id: string): AttackMitigation | undefined {
    return this.mitigations.get(id.toUpperCase());
  }

  getAllMitigations(includeDeprecated = false): AttackMitigation[] {
    const all = Array.from(this.mitigations.values());
    if (includeDeprecated) return all;
    return all.filter((m) => !m.deprecated && !m.revoked);
  }

  searchMitigations(query: string): AttackMitigation[] {
    const q = query.toLowerCase();
    return this.getAllMitigations().filter(
      (m) =>
        m.name.toLowerCase().includes(q) ||
        m.description.toLowerCase().includes(q),
    );
  }

  getMitigationsForTechnique(
    techniqueId: string,
  ): Array<{ mitigation: AttackMitigation; description: string }> {
    const tech = this.techniques.get(techniqueId.toUpperCase());
    if (!tech) return [];

    return this.relationships
      .filter(
        (r) =>
          r.targetRef === tech.stixId && r.relationshipType === "mitigates",
      )
      .map((r) => {
        const mitigation = this.mitigationsByStixId.get(r.sourceRef);
        if (!mitigation || mitigation.deprecated || mitigation.revoked) return null;
        return { mitigation, description: r.description };
      })
      .filter((x): x is NonNullable<typeof x> => x !== null);
  }

  getTechniquesForMitigation(
    mitigationId: string,
  ): Array<{ technique: AttackTechnique; description: string }> {
    const mit = this.mitigations.get(mitigationId.toUpperCase());
    if (!mit) return [];

    return this.relationships
      .filter(
        (r) =>
          r.sourceRef === mit.stixId && r.relationshipType === "mitigates",
      )
      .map((r) => {
        const technique = this.techniquesByStixId.get(r.targetRef);
        if (!technique || technique.deprecated || technique.revoked) return null;
        return { technique, description: r.description };
      })
      .filter((x): x is NonNullable<typeof x> => x !== null);
  }

  // Data source queries

  getDataSource(idOrName: string): AttackDataSource | undefined {
    return (
      this.dataSources.get(idOrName.toUpperCase()) ||
      this.dataSourcesByName.get(idOrName.toLowerCase())
    );
  }

  getAllDataSources(): AttackDataSource[] {
    return Array.from(this.dataSources.values());
  }

  getDataComponents(matrix?: MatrixType): AttackDataComponent[] {
    return matrix ? this.dataComponentsByMatrix.get(matrix) || [] : this.dataComponents;
  }

  getAllDetectionStrategies(matrix?: MatrixType): AttackDetectionStrategy[] {
    return matrix ? this.detectionStrategiesByMatrix.get(matrix) || [] : Array.from(this.detectionStrategies.values());
  }

  getAllAnalytics(matrix?: MatrixType): AttackAnalytic[] {
    return matrix ? this.analyticsByMatrix.get(matrix) || [] : Array.from(this.analytics.values());
  }

  getDataMatrices(): MatrixType[] {
    return Array.from(this.dataComponentsByMatrix.keys());
  }

  hasDetectionStrategiesForMatrix(matrix: MatrixType): boolean {
    return (this.detectionStrategiesByMatrix.get(matrix)?.length || 0) > 0;
  }

  getDetectionStrategiesForTechnique(techniqueId: string): AttackDetectionStrategy[] {
    return this.getTechnique(techniqueId)?.detectionStrategies || [];
  }

  getDetectionTextForTechnique(techniqueId: string): string {
    const strategies = this.getDetectionStrategiesForTechnique(techniqueId);
    const descriptions = strategies
      .filter((strategy) => !strategy.deprecated && !strategy.revoked)
      .flatMap((strategy) => [
        strategy.description,
        ...strategy.analyticIds.map((id) => {
          const analytic = this.analytics.get(id);
          return analytic && !analytic.deprecated && !analytic.revoked ? analytic.description : "";
        }),
      ]);
    return descriptions.filter(Boolean).join(" ");
  }

  getComponentsForDataSource(dsStixId: string): AttackDataComponent[] {
    return this.dataComponents.filter((dc) => dc.dataSourceId === dsStixId);
  }

  getTechniquesDetectedByComponent(
    componentStixId: string,
  ): AttackTechnique[] {
    const techStixIds = this.relationships
      .filter(
        (r) =>
          r.sourceRef === componentStixId && r.relationshipType === "detects",
      )
      .map((r) => r.targetRef);

    return techStixIds
      .map((id) => this.techniquesByStixId.get(id))
      .filter((t): t is AttackTechnique => !!t && !t.deprecated && !t.revoked);
  }

  // Campaign queries

  getCampaign(idOrName: string): AttackCampaign | undefined {
    return (
      this.campaigns.get(idOrName.toUpperCase()) ||
      this.campaignsByName.get(idOrName.toLowerCase())
    );
  }

  getAllCampaigns(includeDeprecated = false): AttackCampaign[] {
    const all = Array.from(this.campaigns.values());
    if (includeDeprecated) return all;
    return all.filter((c) => !c.deprecated && !c.revoked);
  }

  searchCampaigns(opts: { query?: string; technique?: string }): AttackCampaign[] {
    let results = this.getAllCampaigns();

    if (opts.query) {
      const q = opts.query.toLowerCase();
      results = results.filter(
        (c) =>
          c.name.toLowerCase().includes(q) ||
          c.description.toLowerCase().includes(q) ||
          c.aliases.some((a) => a.toLowerCase().includes(q)),
      );
    }

    if (opts.technique) {
      const techStixId = this.techniques.get(opts.technique.toUpperCase())?.stixId;
      if (techStixId) {
        const campaignStixIds = new Set(
          this.relationships
            .filter(
              (r) =>
                r.targetRef === techStixId && r.relationshipType === "uses",
            )
            .map((r) => r.sourceRef),
        );
        results = results.filter((c) => campaignStixIds.has(c.stixId));
      } else {
        results = [];
      }
    }

    return results;
  }

  getCampaignTechniques(
    campaignStixId: string,
  ): Array<{ technique: AttackTechnique; usage: string }> {
    return this.relationships
      .filter(
        (r) => r.sourceRef === campaignStixId && r.relationshipType === "uses",
      )
      .map((r) => {
        const technique = this.techniquesByStixId.get(r.targetRef);
        if (!technique || technique.deprecated || technique.revoked) return null;
        return { technique, usage: r.description };
      })
      .filter((x): x is NonNullable<typeof x> => x !== null);
  }

  getCampaignSoftware(
    campaignStixId: string,
  ): Array<{ software: AttackSoftware }> {
    return this.relationships
      .filter(
        (r) => r.sourceRef === campaignStixId && r.relationshipType === "uses",
      )
      .map((r) => {
        const sw = this.softwareByStixId.get(r.targetRef);
        if (!sw) return null;
        return { software: sw };
      })
      .filter((x): x is NonNullable<typeof x> => x !== null);
  }

  getCampaignsForGroup(groupStixId: string): AttackCampaign[] {
    const campaignStixIds = new Set(
      this.relationships
        .filter(
          (r) =>
            r.targetRef === groupStixId &&
            r.relationshipType === "attributed-to",
        )
        .map((r) => r.sourceRef),
    );
    return Array.from(campaignStixIds)
      .map((id) => this.campaignsByStixId.get(id))
      .filter((c): c is AttackCampaign => !!c && !c.deprecated && !c.revoked);
  }

  // Relationship helpers

  getRelationships(matrix?: MatrixType): AttackRelationship[] {
    return matrix ? this.relationshipsByMatrix.get(matrix) || [] : this.relationships;
  }

  getRelationshipsForObject(
    stixId: string,
    direction: "source" | "target" | "both" = "both",
  ): AttackRelationship[] {
    return this.relationships.filter((r) => {
      if (direction === "source") return r.sourceRef === stixId;
      if (direction === "target") return r.targetRef === stixId;
      return r.sourceRef === stixId || r.targetRef === stixId;
    });
  }

  // Stats

  getStats(): {
    techniques: number;
    tactics: number;
    groups: number;
    software: number;
    mitigations: number;
    dataSources: number;
    campaigns: number;
    relationships: number;
  } {
    return {
      techniques: this.getAllTechniques().length,
      tactics: this.getAllTactics().length,
      groups: this.getAllGroups().length,
      software: this.getAllSoftware().length,
      mitigations: this.getAllMitigations().length,
      dataSources: this.getAllDataSources().length,
      campaigns: this.getAllCampaigns().length,
      relationships: this.relationships.length,
    };
  }
}
