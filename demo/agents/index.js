// Detection interface. The demo runs two placeholder checks. The real
// five-agent swarm (roll watcher, posting watcher, proof auditor, audit
// planner, voter helper) will plug in here with the same shape:
//
//   { id, name, builtAs, run(observation) -> [{ precinct, kind, detail }] }
//
// A flag counts only when two checks built differently report the same
// (precinct, kind). Flags go to the human board, which decides. Checks hold
// no keys and cannot write to the chain.
const DEFAULT_CHECKS = [require("./countRules"), require("./receiptChain")];

function runChecks(obs, checks = DEFAULT_CHECKS) {
  const results = checks.map((c) => ({ id: c.id, name: c.name, builtAs: c.builtAs, findings: c.run(obs) }));

  const byKey = new Map();
  for (const r of results) {
    for (const f of r.findings) {
      const key = `${f.precinct}|${f.kind}`;
      if (!byKey.has(key)) byKey.set(key, []);
      byKey.get(key).push({ check: r.id, builtAs: r.builtAs, detail: f.detail });
    }
  }

  const flags = [];
  const singles = [];
  for (const [key, hits] of byKey) {
    const [precinct, kind] = key.split("|");
    const distinctBuilds = new Set(hits.map((h) => h.builtAs));
    const entry = { precinct: Number(precinct), kind, agreeing: hits };
    if (distinctBuilds.size >= 2) flags.push({ ...entry, status: "sent to human board" });
    else singles.push({ ...entry, status: "one check only, not a flag" });
  }
  return { results, flags, singles };
}

module.exports = { runChecks, DEFAULT_CHECKS };
