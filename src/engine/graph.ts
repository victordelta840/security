import type {
  AttackPath,
  BlastRadiusResult,
  GraphEdge,
  GraphNode,
  PackageAnalysis,
  PolicyConfig,
} from '../types/shadowtrace.ts';

/**
 * Computes exposure weight in [0, 1] for a Project or Module node based on:
 * criticality (1-5), internet_facing, and handles_secrets.
 */
export function computeNodeExposure(node: GraphNode): number {
  const crit = Math.min(5, Math.max(1, node.criticality ?? 2)) / 5;
  const internetBonus = node.internetFacing ? 0.25 : 0;
  const secretsBonus = node.handlesSecrets ? 0.25 : 0;
  return Number(Math.min(1, crit * 0.5 + internetBonus + secretsBonus).toFixed(3));
}

/**
 * Bounded, cycle-safe traversal computing blast radius from a flagged PackageVersion
 * back up through DEPENDS_ON / IMPORTS / RUNS edges to affected Modules, Projects, and Workflows.
 */
export function computeBlastRadius(
  nodes: GraphNode[],
  edges: GraphEdge[],
  flaggedNodeId: string,
  flaggedPurl: string,
  pMalicious: number,
  policy: PolicyConfig,
  depthCap = 6
): BlastRadiusResult {
  const nodeMap = new Map<string, GraphNode>();
  for (const n of nodes) nodeMap.set(n.id, n);

  // Build reverse adjacency map (target -> incoming source nodes)
  const reverseAdj = new Map<string, GraphEdge[]>();
  for (const e of edges) {
    if (e.type === 'DEPENDS_ON' || e.type === 'IMPORTS' || e.type === 'RUNS') {
      const list = reverseAdj.get(e.target) ?? [];
      list.push(e);
      reverseAdj.set(e.target, list);
    }
  }

  const rawPaths: string[][] = [];
  const affectedProjects = new Set<string>();
  const affectedModules = new Set<string>();
  const affectedWorkflows = new Set<string>();

  const dfsReverse = (currentId: string, path: string[], visited: Set<string>, depth: number) => {
    const currentNode = nodeMap.get(currentId);
    if (!currentNode) return;

    if (currentNode.type === 'Project') affectedProjects.add(currentId);
    if (currentNode.type === 'Module') affectedModules.add(currentId);
    if (currentNode.type === 'Workflow') affectedWorkflows.add(currentId);

    const incoming = reverseAdj.get(currentId) ?? [];
    if (incoming.length === 0 || depth >= depthCap) {
      if (path.length > 1) {
        // Reverse path so narrative flows Project -> Module -> Direct Pkg -> Flagged Pkg
        rawPaths.push([...path].reverse());
      }
      return;
    }

    let branched = false;
    for (const edge of incoming) {
      if (visited.has(edge.source)) continue; // cycle-safe guard
      branched = true;
      visited.add(edge.source);
      path.push(edge.source);
      dfsReverse(edge.source, path, visited, depth + 1);
      path.pop();
      visited.delete(edge.source);
    }

    if (!branched && path.length > 1) {
      rawPaths.push([...path].reverse());
    }
  };

  dfsReverse(flaggedNodeId, [flaggedNodeId], new Set([flaggedNodeId]), 0);

  // Calculate normalized exposure-weighted impact in [0, 1]
  const impactedExposureNodes = [
    ...Array.from(affectedProjects),
    ...Array.from(affectedModules),
  ]
    .map((id) => nodeMap.get(id))
    .filter((n): n is GraphNode => Boolean(n));

  let impactScore = 0.2;
  if (impactedExposureNodes.length > 0) {
    const weightedSum = impactedExposureNodes.reduce(
      (sum, node) => sum + computeNodeExposure(node),
      0
    );
    // Diminishing saturation curve so multiple critical internet-facing secret modules approach 1.0
    impactScore = Number(Math.min(1, 1 - Math.exp(-weightedSum * 0.78)).toFixed(3));
  } else if (affectedWorkflows.size > 0) {
    impactScore = 0.72;
  }

  // Score and narrate each attack path
  const attackPaths: AttackPath[] = rawPaths.map((nodeIds, idx) => {
    const labels = nodeIds.map((id) => nodeMap.get(id)?.label ?? id);
    const pathExposure = nodeIds.reduce((maxExp, id) => {
      const n = nodeMap.get(id);
      if (!n || (n.type !== 'Project' && n.type !== 'Module')) return maxExp;
      return Math.max(maxExp, computeNodeExposure(n));
    }, 0.25);

    const flaggedNode = nodeMap.get(flaggedNodeId);
    const suffix = flaggedNode?.sublabel ? ` (${flaggedNode.sublabel})` : '';

    return {
      id: `path-${idx + 1}`,
      nodeIds,
      narrative: `${labels.join(' -> ')}${suffix}`,
      length: nodeIds.length - 1,
      impactScore: Number(pathExposure.toFixed(3)),
      isShortest: false,
      isHighestImpact: false,
    };
  });

  // Identify shortest path and highest-impact path
  let shortestPath: AttackPath | undefined;
  let highestImpactPath: AttackPath | undefined;

  if (attackPaths.length > 0) {
    shortestPath = [...attackPaths].sort((a, b) => a.length - b.length)[0];
    highestImpactPath = [...attackPaths].sort(
      (a, b) => b.impactScore - a.impactScore || a.length - b.length
    )[0];
    shortestPath.isShortest = true;
    highestImpactPath.isHighestImpact = true;
  }

  const topPaths = [...attackPaths]
    .sort((a, b) => b.impactScore - a.impactScore || a.length - b.length)
    .slice(0, 5);

  const compositeRisk = Number((pMalicious * impactScore).toFixed(4));
  const hardOverrideTriggered = pMalicious >= policy.thresholds.tauBlock;
  const hardOverrideReason = hardOverrideTriggered
    ? `Hard policy override: P(malicious) ${(pMalicious * 100).toFixed(1)}% >= tau_block ${(policy.thresholds.tauBlock * 100).toFixed(0)}% blocks regardless of blast radius.`
    : undefined;

  return {
    flaggedPurl,
    depthCap,
    affectedProjectCount: affectedProjects.size,
    affectedModuleCount: affectedModules.size,
    affectedWorkflowCount: affectedWorkflows.size,
    totalPathCount: attackPaths.length,
    impactScore,
    compositeRisk,
    hardOverrideTriggered,
    hardOverrideReason,
    shortestPath,
    highestImpactPath,
    topPaths,
    nodes,
    edges,
  };
}

/**
 * Builds a complete graph topology from a live scan submission and its analyzed packages.
 */
export function buildGraphForLiveScan(
  projectName: string,
  moduleName: string,
  criticality: number,
  internetFacing: boolean,
  handlesSecrets: boolean,
  packages: PackageAnalysis[],
  policy: PolicyConfig
): BlastRadiusResult {
  const projectId = `proj-${projectName.toLowerCase().replace(/[^a-z0-9]/g, '-')}`;
  const moduleId = `mod-${moduleName.toLowerCase().replace(/[^a-z0-9]/g, '-')}`;
  const workflowId = `wf-pr-gate`;

  const nodes: GraphNode[] = [
    {
      id: projectId,
      label: projectName,
      sublabel: 'Service Repository',
      type: 'Project',
      criticality,
      internetFacing,
      handlesSecrets,
      layer: 0,
    },
    {
      id: workflowId,
      label: 'PR CI Gate Workflow',
      sublabel: '.github/workflows/ci.yml',
      type: 'Workflow',
      criticality: Math.min(5, criticality),
      handlesSecrets: true,
      layer: 0,
    },
    {
      id: moduleId,
      label: moduleName,
      sublabel: 'Application Module',
      type: 'Module',
      criticality,
      internetFacing,
      handlesSecrets,
      layer: 1,
    },
  ];

  const edges: GraphEdge[] = [
    {
      id: `e-${projectId}-${moduleId}`,
      source: projectId,
      target: moduleId,
      type: 'IMPORTS',
    },
    {
      id: `e-${workflowId}-${projectId}`,
      source: workflowId,
      target: projectId,
      type: 'RUNS',
    },
  ];

  const sortedPkgs = [...packages].sort((a, b) => b.ml.pMalicious - a.ml.pMalicious);
  const topPkg = sortedPkgs[0];
  let flaggedNodeId = moduleId;

  const limitedPkgs = sortedPkgs.slice(0, 6);
  limitedPkgs.forEach((pkg, idx) => {
    const pkgNodeId = `pkg-${idx}`;
    const isTop = idx === 0;
    if (isTop) flaggedNodeId = pkgNodeId;

    const topCap = pkg.capabilities[0]?.tag ?? (pkg.ruleHits[0]?.ruleId ?? 'analyzed');
    nodes.push({
      id: pkgNodeId,
      label: `${pkg.name}@${pkg.version}`,
      sublabel: pkg.ruleHits.length > 0 ? `${pkg.ruleHits.length} findings · ${topCap}` : 'clean dependency',
      type: 'PackageVersion',
      riskBand: pkg.ml.band,
      pMalicious: pkg.ml.pMalicious,
      purl: pkg.purl,
      layer: pkg.depth > 1 ? 3 : 2,
    });

    if (pkg.depth > 1 && idx > 0) {
      edges.push({
        id: `e-pkg-${idx - 1}-${pkgNodeId}`,
        source: `pkg-${idx - 1}`,
        target: pkgNodeId,
        type: 'DEPENDS_ON',
        scope: pkg.scope,
        depth: pkg.depth,
      });
    } else {
      edges.push({
        id: `e-${moduleId}-${pkgNodeId}`,
        source: moduleId,
        target: pkgNodeId,
        type: 'DEPENDS_ON',
        scope: pkg.scope,
        depth: pkg.depth,
      });
    }

    if (isTop && pkg.ruleHits.length > 0) {
      const findingId = `finding-primary`;
      nodes.push({
        id: findingId,
        label: pkg.ruleHits[0].ruleId,
        sublabel: pkg.ruleHits[0].title,
        type: 'Finding',
        riskBand: pkg.ruleHits[0].severity,
        layer: 4,
      });
      edges.push({
        id: `e-${pkgNodeId}-${findingId}`,
        source: pkgNodeId,
        target: findingId,
        type: 'FLAGGED_BY',
      });
    }

    if (isTop && pkg.registry.maintainers[0]) {
      const maintId = `maint-primary`;
      nodes.push({
        id: maintId,
        label: pkg.registry.maintainers[0],
        sublabel: pkg.versionDelta?.maintainerChanged ? 'New Maintainer' : 'Registry Maintainer',
        type: 'Maintainer',
        layer: 4,
      });
      edges.push({
        id: `e-${pkgNodeId}-${maintId}`,
        source: pkgNodeId,
        target: maintId,
        type: 'MAINTAINED_BY',
      });
    }
  });

  return computeBlastRadius(
    nodes,
    edges,
    flaggedNodeId,
    topPkg?.purl ?? 'pkg:generic/unknown@0.0.0',
    topPkg?.ml.pMalicious ?? 0.05,
    policy
  );
}
