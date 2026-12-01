const { ethers } = require("hardhat");
const C = require("../lib/crypto");

const Phase = { Setup: 0, Enrollment: 1, Voting: 2, Posting: 3, Tally: 4, Audit: 5, Certified: 6 };
const Mode = { Official: 0, Pilot: 1 };
const Outcome = { None: 0, RiskLimitMet: 1, FullHandCount: 2, PilotNoPaper: 3 };

async function deployAll() {
  const signers = await ethers.getSigners();
  const [state, t1, t2, t3, b1, b2, b3, office1, office2, agent, outsider] = signers;

  const registry = await ethers.deployContract("ElectionRegistry", [state.address]);
  const verifier = await ethers.deployContract("SemaphoreVerifier");
  const roots = await ethers.deployContract("VoterListRoot", [registry]);
  const board = await ethers.deployContract("BallotBoard", [registry, roots, verifier]);
  const tally = await ethers.deployContract("TallyVerifier", [registry, board]);
  const seed = await ethers.deployContract("AuditSeed", [registry, board]);
  await registry.setModules(roots, board, tally, seed);

  return {
    registry,
    roots,
    board,
    tally,
    seed,
    verifier,
    state,
    trustees: [t1, t2, t3],
    boardMembers: [b1, b2, b3],
    offices: [office1, office2],
    agent,
    outsider,
  };
}

/**
 * Creates an election with 3 trustees (k = 2), a 3-member board (quorum 2),
 * two counties and three precincts, and runs the trustee key generation.
 * Returns the trustees' secret shares so tests can play the trustees.
 */
async function setupElection(ctx, { mode = Mode.Official, numCandidates = 3, threshold = 2 } = {}) {
  const { registry, state, trustees, boardMembers, offices } = ctx;
  const cfg = {
    name: "Simulated State General Election",
    ballotStyleHash: ethers.id("ballot-style:governor:A,B,C"),
    mode,
    numCandidates,
    trustees: trustees.map((t) => t.address),
    threshold,
    board: boardMembers.map((b) => b.address),
    boardQuorum: 2,
  };
  await registry.connect(state).createElection(cfg);
  const id = await registry.electionCount();

  await registry.connect(state).addCounty(id, 1, offices[0].address);
  await registry.connect(state).addCounty(id, 2, offices[1].address);
  await registry.connect(state).addPrecincts(id, 1, [101, 102]);
  await registry.connect(state).addPrecincts(id, 2, [201]);

  // DKG: each trustee deals a polynomial and posts commitments + Schnorr PoK.
  const n = trustees.length;
  const deals = trustees.map(() => C.dealPolynomial(threshold));
  for (let j = 0; j < n; j++) {
    const ctxHash = await registry.dkgContext(id, j + 1);
    const pok = C.schnorrProve(ctxHash, deals[j].coeffs[0]);
    await registry.connect(trustees[j]).postKeyCommitment(id, deals[j].commitments.map(C.toSol), pok);
  }
  await registry.finalizeKey(id);

  // Each trustee i combines what every dealer sent them, after checking it.
  const shares = [];
  for (let i = 1; i <= n; i++) {
    let s = 0n;
    for (const d of deals) {
      const piece = C.evalPoly(d.coeffs, i);
      if (!C.verifyDealtShare(piece, d.commitments, i)) throw new Error("bad dealt share");
      s = C.mod(s + piece);
    }
    shares.push(s);
  }
  const K = C.fromSol(await registry.electionKey(id));
  return { id, K, shares, numCandidates };
}

async function postRoot(ctx, id, countyIdx, root, size, depth = 16) {
  const office = ctx.offices[countyIdx];
  return ctx.roots
    .connect(office)
    .postRoot(id, countyIdx + 1, root, depth, size, size, 0, ethers.id(`changelog:${countyIdx}:${root}`));
}

/** Encrypt choices into ballots, returning contract-shaped ballots and expected codes. */
function makeBallots(K, choices, numCandidates, electionId, precinctId, startHead = ethers.ZeroHash) {
  let head = startHead;
  const ballots = [];
  const codes = [];
  for (const choice of choices) {
    const selections = C.encryptBallot(K, choice, numCandidates).map(C.ciphertextToSol);
    const ballot = { selections, validityProof: "0x" };
    head = C.trackingCode(electionId, precinctId, head, selections, "0x");
    ballots.push(ballot);
    codes.push(head);
  }
  return { ballots, codes, head };
}

/** Trustee posts decryption shares for the board's aggregate. */
async function postShare(ctx, id, trusteeIdx, secretShare) {
  const agg = await ctx.board.aggregate(id);
  const nC = Number(await ctx.registry.numCandidates(id));
  const A = agg.length ? agg.map((c) => C.fromSol(c.a)) : Array(nC).fill(C.Point.ZERO);
  const ds = [];
  const proofs = [];
  for (let j = 0; j < A.length; j++) {
    const shareCtx = await ctx.tally.shareContext(id, trusteeIdx + 1, j);
    const { d, proof } = C.chaumPedersenProve(shareCtx, secretShare, A[j]);
    ds.push(C.toSol(d));
    proofs.push(proof);
  }
  return ctx.tally.connect(ctx.trustees[trusteeIdx]).postDecryptionShare(id, ds, proofs);
}

/** What any observer does: combine posted shares and solve for the counts. */
async function computeCounts(ctx, id) {
  const used = (await ctx.tally.submittedTrustees(id)).map(Number);
  const k = Number(await ctx.registry.threshold(id));
  const idx = used.slice(0, k);
  const lambda = C.lagrangeAtZero(idx);
  const agg = await ctx.board.aggregate(id);
  const ballots = Number(await ctx.board.ballotCount(id));
  const counts = [];
  for (let j = 0; j < agg.length; j++) {
    let sA = C.Point.ZERO;
    for (let i = 0; i < idx.length; i++) {
      const d = (await ctx.tally.shareOf(id, idx[i]))[j];
      sA = sA.add(C.mul(C.fromSol(d), lambda[i]));
    }
    const M = C.fromSol(agg[j].b).subtract(sA);
    counts.push(C.discreteLog(M, ballots));
  }
  return counts;
}

module.exports = { Phase, Mode, Outcome, deployAll, setupElection, postRoot, makeBallots, postShare, computeCounts, C };
