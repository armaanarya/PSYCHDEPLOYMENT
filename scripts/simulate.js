// End-to-end simulated election against a running local chain.
//   npx hardhat node                                   (terminal 1)
//   ATTACK=none|drop|stuff npx hardhat run scripts/simulate.js --network localhost
//
// Public testnet (uses the contracts scripts/deploy.js already put there):
//   ATTACK=drop npx hardhat run scripts/simulate.js --network arbitrumSepolia
// Your deploy wallet acts as the state office. It creates nine role wallets
// (trustees, board, county offices), keeps their keys in .testnet-wallets/
// (git-ignored, test ETH only) and tops each up with a little test ETH.
//
// Fake data only. Voters are synthetic ("V-0001"), their identities are random
// Semaphore identities, and only the county list roots go on-chain.
//
// Attacks:
//   drop   the county 2 office skips one record in precinct 202 when posting.
//          Every later receipt in that precinct stops matching the board.
//   stuff  the county 1 office adds 3 extra ballots for candidate B in
//          precinct 101, so ballots posted exceed check-ins.
const fs = require("fs");
const path = require("path");
const hre = require("hardhat");
const { ethers } = hre;
const { Identity, Group } = require("@semaphore-protocol/core");
const C = require("../lib/crypto");
const { postShare, computeCounts } = require("../test/helpers");
const { observe } = require("../demo/agents/observe");
const { runChecks } = require("../demo/agents");

const ATTACK = (process.env.ATTACK || "none").toLowerCase();
const SEED = Number(process.env.SEED || 7);
if (!["none", "drop", "stuff"].includes(ATTACK)) throw new Error(`unknown ATTACK ${ATTACK}`);

const CANDIDATES = ["Candidate A", "Candidate B", "Candidate C"];
const WEIGHTS = [0.46, 0.4, 0.14];
// On a public testnet every action is a real transaction, so the election is
// smaller there. SIM_REMOTE=1 runs the testnet path against a local chain.
const NET = hre.network.name;
const LOCAL = ["hardhat", "localhost"].includes(NET) && process.env.SIM_REMOTE !== "1";
const SMALL = !LOCAL || process.env.SIZE === "small";
const COUNTIES = SMALL
  ? [
      { id: 1, name: "County 1", precincts: { 101: 6, 102: 5 } },
      { id: 2, name: "County 2", precincts: { 201: 5, 202: 6 } },
      { id: 3, name: "County 3", precincts: { 301: 5 } },
    ]
  : [
      { id: 1, name: "County 1", precincts: { 101: 14, 102: 12 } },
      { id: 2, name: "County 2", precincts: { 201: 13, 202: 11 } },
      { id: 3, name: "County 3", precincts: { 301: 15 } },
    ];
// Audit draws are one transaction each; cap them on a testnet and say so.
const MAX_SAMPLE = SMALL ? 12 : Infinity;
// Test ETH each role wallet is topped up to before a run.
const ROLE_FUNDING = { trustee: "0.0008", board: "0.0008", office: "0.003" };
const TURNOUT = 0.85;
const DEPTH = 16;
const Phase = ["Setup", "Enrollment", "Voting", "Posting", "Tally", "Audit", "Certified"];

// Small seeded PRNG so runs are repeatable.
function mulberry32(a) {
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const rand = mulberry32(SEED);
const pick = () => {
  const r = rand();
  let acc = 0;
  for (let i = 0; i < WEIGHTS.length; i++) if (r < (acc += WEIGHTS[i])) return i;
  return WEIGHTS.length - 1;
};

const log = { attack: ATTACK, seed: SEED, startedAt: new Date().toISOString(), steps: [] };
async function step(phase, actor, action, detail, txPromise) {
  let tx;
  if (txPromise) {
    const sent = await txPromise;
    const rc = await sent.wait();
    tx = { hash: rc.hash, block: rc.blockNumber, gasUsed: Number(rc.gasUsed) };
  }
  log.steps.push({ phase, actor, action, detail, tx });
  console.log(`[${phase}] ${actor}: ${action}${detail ? " (" + detail + ")" : ""}`);
}

async function getRoles() {
  const s = await ethers.getSigners();
  if (LOCAL) return { state: s[0], trustees: [s[1], s[2], s[3]], boardMembers: [s[4], s[5], s[6]], offices: [s[7], s[8], s[9]] };

  const state = s[0];
  if (!state) throw new Error("No deploy key set. Run: npx hardhat vars set DEPLOYER_KEY");
  const file = path.join(__dirname, "..", ".testnet-wallets", `${NET}.json`);
  let keys;
  if (fs.existsSync(file)) {
    keys = JSON.parse(fs.readFileSync(file, "utf8")).keys;
  } else {
    keys = Array.from({ length: 9 }, () => ethers.Wallet.createRandom().privateKey);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, JSON.stringify({ note: "Test-only role wallets for the simulation. Never put real funds here. Git-ignored.", keys }, null, 2), { mode: 0o600 });
    console.log(`created 9 role wallets in .testnet-wallets/${NET}.json`);
  }
  const ws = keys.map((k) => new ethers.Wallet(k, ethers.provider));
  const roles = { trustees: ws.slice(0, 3), boardMembers: ws.slice(3, 6), offices: ws.slice(6, 9) };
  const plan = [
    ...roles.trustees.map((w) => [w, ROLE_FUNDING.trustee, "trustee"]),
    ...roles.boardMembers.map((w) => [w, ROLE_FUNDING.board, "board member"]),
    ...roles.offices.map((w) => [w, ROLE_FUNDING.office, "county office"]),
  ];
  for (const [w, amount, label] of plan) {
    const target = ethers.parseEther(amount);
    const bal = await ethers.provider.getBalance(w.address);
    if (bal >= target / 2n) continue;
    const tx = await state.sendTransaction({ to: w.address, value: target - bal });
    await tx.wait();
    console.log(`funded ${label} ${w.address} with ${ethers.formatEther(target - bal)} ETH`);
  }
  return { state, ...roles };
}

async function main() {
  if (hre.network.name === "hardhat") {
    console.warn("Running on the in-process chain. Use --network localhost to keep the chain for the page.");
  }
  const { state, trustees, boardMembers, offices } = await getRoles();

  // ---- contracts: deploy fresh locally, reuse the deployment on a testnet ----
  const depFile = path.join(__dirname, "..", "deployments", `${NET}.json`);
  let dep, registry, verifier, roots, board, tally, seedC;
  if (LOCAL) {
    const deployBlock = await ethers.provider.getBlockNumber();
    registry = await ethers.deployContract("ElectionRegistry", [state.address]);
    verifier = await ethers.deployContract("SemaphoreVerifier");
    roots = await ethers.deployContract("VoterListRoot", [registry]);
    board = await ethers.deployContract("BallotBoard", [registry, roots, verifier]);
    tally = await ethers.deployContract("TallyVerifier", [registry, board]);
    seedC = await ethers.deployContract("AuditSeed", [registry, board]);
    await (await registry.setModules(roots, board, tally, seedC)).wait();
    dep = {
      network: NET,
      chainId: Number((await ethers.provider.getNetwork()).chainId),
      deployer: state.address,
      deployedAt: new Date().toISOString(),
      deployBlock,
      contracts: {
        ElectionRegistry: await registry.getAddress(),
        SemaphoreVerifier: await verifier.getAddress(),
        VoterListRoot: await roots.getAddress(),
        BallotBoard: await board.getAddress(),
        TallyVerifier: await tally.getAddress(),
        AuditSeed: await seedC.getAddress(),
      },
    };
    fs.mkdirSync(path.dirname(depFile), { recursive: true });
    fs.writeFileSync(depFile, JSON.stringify(dep, null, 2));
  } else {
    if (!fs.existsSync(depFile)) throw new Error(`No deployment for ${NET}. Run: npx hardhat run scripts/deploy.js --network ${NET}`);
    dep = JSON.parse(fs.readFileSync(depFile, "utf8"));
    const at = (name) => ethers.getContractAt(name, dep.contracts[name], state);
    [registry, verifier, roots, board, tally, seedC] = await Promise.all(
      ["ElectionRegistry", "SemaphoreVerifier", "VoterListRoot", "BallotBoard", "TallyVerifier", "AuditSeed"].map(at)
    );
    if (!(await registry.isElectionAdmin(state.address))) throw new Error(`${state.address} is not the election admin of ${dep.contracts.ElectionRegistry}`);
  }
  const addresses = dep.contracts;
  await step("Setup", "deployer", LOCAL ? "deployed five contracts plus Semaphore verifier" : `using the contracts already on ${NET}`, Object.values(addresses).join(", "));
  const fromBlock = await ethers.provider.getBlockNumber(); // events for this election start here

  const ctx = { registry, board, tally, trustees };

  // ---- 1. set up ----
  await step(
    "Setup",
    "state office",
    "created election",
    "3 candidates, 2-of-3 trustees, board quorum 2",
    registry.createElection({
      name: "Simulated State General Election (fake data)",
      ballotStyleHash: ethers.id(JSON.stringify({ contest: "Governor", candidates: CANDIDATES })),
      mode: 0,
      numCandidates: 3,
      trustees: trustees.map((t) => t.address),
      threshold: 2,
      board: boardMembers.map((b) => b.address),
      boardQuorum: 2,
    })
  );
  const id = await registry.electionCount();
  for (let i = 0; i < COUNTIES.length; i++) {
    const c = COUNTIES[i];
    await step("Setup", "state office", `accredited ${c.name}`, `office ${offices[i].address}`, registry.addCounty(id, c.id, offices[i].address));
    const ps = Object.keys(c.precincts).map(Number);
    await step("Setup", "state office", `added precincts ${ps.join(", ")} to ${c.name}`, null, registry.addPrecincts(id, c.id, ps));
  }

  const deals = trustees.map(() => C.dealPolynomial(2));
  for (let j = 0; j < 3; j++) {
    const pok = C.schnorrProve(await registry.dkgContext(id, j + 1), deals[j].coeffs[0]);
    await step("Setup", `trustee ${j + 1}`, "posted key commitments with proof", null, registry.connect(trustees[j]).postKeyCommitment(id, deals[j].commitments.map(C.toSol), pok));
  }
  await step("Setup", "anyone", "finalized the election key", null, registry.finalizeKey(id));
  const shares = [1, 2, 3].map((i) => deals.reduce((acc, d) => C.mod(acc + C.evalPoly(d.coeffs, i)), 0n));
  const K = C.fromSol(await registry.electionKey(id));
  await step("Setup", "state office", "moved to Enrollment", null, registry.advancePhase(id));

  // ---- 2. enroll ----
  const voters = [];
  let n = 0;
  for (let i = 0; i < COUNTIES.length; i++) {
    const c = COUNTIES[i];
    const group = new Group();
    for (const [p, count] of Object.entries(c.precincts)) {
      for (let k = 0; k < count; k++) {
        n++;
        const label = `V-${String(n).padStart(4, "0")}`;
        const identity = new Identity(`demo-only-synthetic-${SEED}-${label}`);
        group.addMember(identity.commitment);
        voters.push({ label, county: c.id, precinct: Number(p), identity });
      }
    }
    await step(
      "Enrollment",
      `${c.name} office`,
      "posted voter-list root",
      `${group.size} commitments, no names or IDs`,
      roots.connect(offices[i]).postRoot(id, c.id, group.root, DEPTH, group.size, group.size, 0, ethers.id(`changelog:${c.id}:v1`))
    );
  }
  await step("Enrollment", "state office", "moved to Voting (lists frozen)", null, registry.advancePhase(id));

  // ---- 3. vote on paper; scanner encrypts offline and prints receipts ----
  const paper = {}; // precinct -> [{voter, choice, selections, code}]
  const receipts = [];
  const paperCounts = [0, 0, 0];
  for (const v of voters) {
    if (rand() > TURNOUT) continue;
    const choice = pick();
    paperCounts[choice]++;
    const selections = C.encryptBallot(K, choice, 3).map(C.ciphertextToSol);
    const list = (paper[v.precinct] ||= []);
    const prev = list.length ? list[list.length - 1].code : ethers.ZeroHash;
    const code = C.trackingCode(id, v.precinct, prev, selections, "0x");
    list.push({ voter: v.label, choice, selections, code });
    receipts.push({ voter: v.label, precinct: v.precinct, code });
  }
  const totalVoted = receipts.length;
  await step("Voting", "voters", "marked paper ballots", `${totalVoted} of ${voters.length} enrolled voted; nothing posted on-chain`);
  await step("Voting", "state office", "polls closed, moved to Posting", null, registry.advancePhase(id));

  // ---- 4. post (attacks happen here) ----
  const plant = { drop: { precinct: 202, index: 2 }, stuff: { precinct: 101, extra: 3, choice: 1 } };
  for (let i = 0; i < COUNTIES.length; i++) {
    const c = COUNTIES[i];
    for (const p of Object.keys(c.precincts).map(Number)) {
      const records = paper[p] || [];
      let toPost = records.map((r) => ({ selections: r.selections, validityProof: "0x" }));
      if (ATTACK === "drop" && p === plant.drop.precinct) {
        toPost = toPost.filter((_, k) => k !== plant.drop.index);
        log.planted = { attack: "drop", precinct: p, detail: `office skipped record #${plant.drop.index + 1}` };
      }
      if (ATTACK === "stuff" && p === plant.stuff.precinct) {
        for (let k = 0; k < plant.stuff.extra; k++) {
          toPost.push({ selections: C.encryptBallot(K, plant.stuff.choice, 3).map(C.ciphertextToSol), validityProof: "0x" });
        }
        log.planted = { attack: "stuff", precinct: p, detail: `office added ${plant.stuff.extra} ballots for ${CANDIDATES[plant.stuff.choice]}` };
      }
      if (toPost.length) {
        await step("Posting", `${c.name} office`, `posted ${toPost.length} encrypted records for precinct ${p}`, null, board.connect(offices[i]).postBatch(id, p, toPost));
      }
      // Check-ins come from the poll book and stay honest in both attacks.
      await step("Posting", `${c.name} office`, `posted ${records.length} poll-book check-ins for precinct ${p}`, null, board.connect(offices[i]).postCheckins(id, p, records.length));
      const head = (await board.precinctState(id, p)).head;
      await step("Posting", `${c.name} office`, `closed precinct ${p}`, null, board.connect(offices[i]).closePrecinct(id, p, head));
    }
  }

  // Voters look up their codes on the public board.
  let found = 0;
  const missingReceipts = [];
  for (const r of receipts) {
    const [ok] = await board.lookup(id, r.code);
    if (ok) found++;
    else missingReceipts.push(r);
  }
  await step("Posting", "voters", "looked up tracking codes", `${found} of ${receipts.length} found on the board`);

  // ---- placeholder checks run on public data ----
  const obs = await observe({ registry, board, electionId: id, fromBlock, receiptReports: receipts.map(({ precinct, code }) => ({ precinct, code })) });
  const detection = runChecks(obs);
  for (const f of detection.flags) {
    await step("Posting", "placeholder checks", `FLAG: ${f.kind} in precinct ${f.precinct}`, `two checks agree, sent to human board`);
  }
  if (!detection.flags.length) await step("Posting", "placeholder checks", "no flags", "neither check found a problem both agree on");

  // Board commits to audit-seed secrets before the tally.
  const secrets = boardMembers.map((b) => ethers.hexlify(ethers.randomBytes(32)));
  for (let i = 0; i < boardMembers.length; i++) {
    await step("Posting", `board member ${i + 1}`, "committed to an audit-seed secret", null, seedC.connect(boardMembers[i]).commit(id, C.seedCommitment(secrets[i], boardMembers[i].address, id)));
  }
  await step("Posting", "state office", "moved to Tally", null, registry.advancePhase(id));

  // ---- 5. tally ----
  for (const t of [0, 1]) {
    await step("Tally", `trustee ${t + 1}`, "posted decryption share of the total with proof", null, postShare(ctx, id, t, shares[t]));
  }
  const counts = await computeCounts(ctx, id);
  await step("Tally", "anyone", "submitted counts; contract verified them", counts.map((x, j) => `${CANDIDATES[j]} ${x}`).join(", "), tally.finalize(id, counts));

  // ---- 6. audit ----
  const ballots = Number(await board.ballotCount(id));
  const reported = [...counts].map((x, j) => ({ x, j })).sort((a, b) => b.x - a.x);
  const margin = (reported[0].x - reported[1].x) / Math.max(ballots, 1);
  const alpha = 0.05;
  // Ballot-comparison sample size with no expected discrepancies (Stark's formula, gamma = 1.03905).
  const raw = margin > 0 ? Math.ceil((-2 * 1.03905 * Math.log(alpha)) / margin) : ballots;
  const sampleSize = Math.max(5, Math.min(raw, ballots, MAX_SAMPLE));
  const capped = sampleSize < Math.min(raw, ballots);
  await step("Tally", "state office", "set audit plan", `sample ${sampleSize} of ${ballots}, risk limit 5%, diluted margin ${(margin * 100).toFixed(1)}%${capped ? `, capped from ${raw} for the testnet demo` : ""}`, seedC.setPlan(id, sampleSize, 500));
  await step("Tally", "state office", "moved to Audit", null, registry.advancePhase(id));

  for (let i = 0; i < boardMembers.length; i++) {
    await step("Audit", `board member ${i + 1}`, "revealed seed secret", null, seedC.connect(boardMembers[i]).reveal(id, secrets[i]));
  }
  await step("Audit", "anyone", "finalized public audit seed", null, seedC.finalizeSeed(id));
  const seedValue = await seedC.seed(id);

  // Paper lookup. A real audit finds the paper by the ID the scanner imprints
  // on each ballot. Here the encrypted record itself plays that role: the
  // posted ciphertexts are exactly what the scanner produced for that sheet.
  const recordKey = (sel) => ethers.keccak256(ethers.AbiCoder.defaultAbiCoder().encode(
    ["tuple(tuple(uint256 x,uint256 y) a,tuple(uint256 x,uint256 y) b)[]"], [sel]));
  const paperByRecord = new Map();
  for (const list of Object.values(paper)) for (const r of list) paperByRecord.set(recordKey(r.selections), r);
  const posted = new Map();
  for (const ev of await board.queryFilter(board.filters.BallotPosted(id), fromBlock)) {
    posted.set(Number(ev.args.globalIndex), ev.args.selections.map((c) => ({ a: { x: c.a.x, y: c.a.y }, b: { x: c.b.x, y: c.b.y } })));
  }
  const comparisons = [];
  for (let k = 0; k < sampleSize; k++) {
    const idx = Number(await seedC.sampledIndex(id, k));
    const code = await board.codeAt(id, idx);
    const p = Number(await board.precinctOfIndex(id, idx));
    const county = Number(await registry.countyOfPrecinct(id, p));
    const paperBallot = paperByRecord.get(recordKey(posted.get(idx)));
    // No paper behind a record: count it as the worst case, a two-vote overstatement.
    const discrepancy = paperBallot ? 0 : 2;
    comparisons.push({ sample: k, index: idx, precinct: p, code, paperFound: !!paperBallot, discrepancy });
    await step(
      "Audit",
      `${COUNTIES[county - 1].name} office`,
      `compared sampled ballot #${k + 1} with paper`,
      paperBallot ? "matches" : "no paper ballot behind this record",
      seedC.connect(offices[county - 1]).recordComparison(id, k, discrepancy, ethers.id(`photo:${code}`))
    );
  }

  // ---- 7. humans decide ----
  const boardDecisions = detection.flags.map((f) => ({
    precinct: f.precinct,
    kind: f.kind,
    decision: "upheld: order a full hand count of the paper",
    decidedBy: "simulated bipartisan board",
  }));
  const anyDiscrepancy = comparisons.some((c) => c.discrepancy !== 0);
  const handCount = boardDecisions.length > 0 || anyDiscrepancy;
  const outcome = handCount ? 2 : 1;
  const report = {
    flags: detection.flags.map(({ precinct, kind }) => ({ precinct, kind })),
    boardDecisions,
    comparisons: comparisons.map(({ sample, code, discrepancy }) => ({ sample, code, discrepancy })),
    handCount: handCount ? { counts: paperCounts } : null,
  };
  const reportHash = ethers.id(JSON.stringify(report));
  await step("Audit", "state office", handCount ? "closed audit: full hand count" : "closed audit: risk limit met", handCount ? `paper count ${paperCounts.map((x, j) => `${CANDIDATES[j]} ${x}`).join(", ")}` : null, seedC.closeAudit(id, outcome, reportHash));
  for (const i of [0, 1]) {
    await step("Audit", `board member ${i + 1}`, "approved certification report", null, registry.connect(boardMembers[i]).approveCertification(id, reportHash));
  }
  await step("Certified", "state office", "certified the election", handCount ? "on the hand count of the paper" : "on the verified tally", registry.certify(id, reportHash));

  // ---- write log ----
  Object.assign(log, {
    finishedAt: new Date().toISOString(),
    chainId: dep.chainId,
    contracts: addresses,
    election: {
      id: Number(id),
      candidates: CANDIDATES,
      counties: COUNTIES.map((c) => ({ id: c.id, name: c.name, precincts: Object.keys(c.precincts).map(Number), enrolled: Object.values(c.precincts).reduce((a, b) => a + b, 0) })),
      enrolled: voters.length,
      voted: totalVoted,
      fromBlock,
    },
    receipts,
    missingReceipts,
    tally: { counts, verifiedOnChain: true, ballotsOnBoard: ballots },
    paperCounts,
    detection,
    boardDecisions,
    audit: { seed: seedValue, sampleSize, sampleCappedFrom: capped ? raw : null, riskLimit: alpha, comparisons, outcome: handCount ? "FullHandCount" : "RiskLimitMet" },
    certification: { reportHash, phase: Phase[Number(await registry.phase(id))] },
  });
  const outDir = path.join(__dirname, "..", "demo", "out");
  fs.mkdirSync(outDir, { recursive: true });
  const json = JSON.stringify(log, (k, v) => (typeof v === "bigint" ? v.toString() : v), 2);
  const suffix = LOCAL ? "" : `-${NET}`;
  fs.writeFileSync(path.join(outDir, `run-${ATTACK}${suffix}.json`), json);
  fs.writeFileSync(path.join(outDir, `latest${suffix}.json`), json);
  console.log(`\nflags: ${detection.flags.length}  single-check findings: ${detection.singles.length}`);
  console.log(`tally ${counts.join("/")}  paper ${paperCounts.join("/")}  audit ${log.audit.outcome}`);
  console.log(`wrote demo/out/run-${ATTACK}${suffix}.json and demo/out/latest${suffix}.json`);
  if (!LOCAL) console.log(`state office balance left: ${ethers.formatEther(await ethers.provider.getBalance(state.address))} ETH`);
}

main().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
