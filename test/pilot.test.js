const { expect } = require("chai");
const { ethers } = require("hardhat");
const path = require("path");
const { Identity, Group, generateProof } = require("@semaphore-protocol/core");
const H = require("./helpers");
const { Phase, Mode, Outcome, C } = H;

const DEPTH = 16;
const zk = {
  wasm: path.join(__dirname, "..", "zk-artifacts", `semaphore-${DEPTH}.wasm`),
  zkey: path.join(__dirname, "..", "zk-artifacts", `semaphore-${DEPTH}.zkey`),
};

// Pilot only (ASB or YBA chapter election): voters cast in an app with a
// zero-knowledge proof that they are on the list. Never for public elections.
describe("Pilot election (ZK eligibility, Semaphore)", function () {
  let ctx, e, county1, county2, voters;

  async function proofFor(identity, group, precinct, selections, validityProof = "0x") {
    const message = C.ballotDigest(e.id, precinct, selections, validityProof);
    const p = await generateProof(identity, group, message, e.id, DEPTH, zk);
    return {
      merkleTreeDepth: p.merkleTreeDepth,
      merkleTreeRoot: p.merkleTreeRoot,
      nullifier: p.nullifier,
      message: p.message,
      scope: p.scope,
      points: p.points,
    };
  }

  before(async () => {
    ctx = await H.deployAll();
    e = await H.setupElection(ctx, { mode: Mode.Pilot, numCandidates: 2 });
    await ctx.registry.advancePhase(e.id); // Enrollment

    // Each enrolled voter's app makes a random identity; the county adds only
    // the commitment. Nothing personal is ever involved.
    voters = Array.from({ length: 4 }, () => new Identity());
    county1 = new Group(voters.slice(0, 3).map((v) => v.commitment));
    county2 = new Group(voters.slice(3).map((v) => v.commitment));
    await H.postRoot(ctx, e.id, 0, county1.root, county1.size, DEPTH);
    await H.postRoot(ctx, e.id, 1, county2.root, county2.size, DEPTH);
    await ctx.registry.advancePhase(e.id); // Voting
  });

  it("an enrolled voter casts an encrypted ballot with a valid proof", async () => {
    const selections = C.encryptBallot(e.K, 0, 2).map(C.ciphertextToSol);
    const proof = await proofFor(voters[0], county1, 101, selections);
    await expect(ctx.board.connect(ctx.outsider).castPilot(e.id, 101, { selections, validityProof: "0x" }, proof)).to.emit(
      ctx.board,
      "PilotBallotCast"
    );
  });

  it("the same voter cannot vote twice, even in another precinct", async () => {
    const selections = C.encryptBallot(e.K, 1, 2).map(C.ciphertextToSol);
    const proof = await proofFor(voters[0], county1, 102, selections);
    await expect(
      ctx.board.castPilot(e.id, 102, { selections, validityProof: "0x" }, proof)
    ).to.be.revertedWithCustomError(ctx.board, "NullifierUsed");
  });

  it("a proof cannot be reused with a different ballot", async () => {
    const selections = C.encryptBallot(e.K, 1, 2).map(C.ciphertextToSol);
    const proof = await proofFor(voters[1], county1, 101, selections);
    const swapped = C.encryptBallot(e.K, 0, 2).map(C.ciphertextToSol);
    await expect(
      ctx.board.castPilot(e.id, 101, { selections: swapped, validityProof: "0x" }, proof)
    ).to.be.revertedWithCustomError(ctx.board, "BadEligibilityProof");
  });

  it("a voter enrolled in county 2 cannot prove against county 1's list", async () => {
    const selections = C.encryptBallot(e.K, 1, 2).map(C.ciphertextToSol);
    const proof = await proofFor(voters[3], county2, 101, selections); // precinct 101 is county 1
    await expect(
      ctx.board.castPilot(e.id, 101, { selections, validityProof: "0x" }, proof)
    ).to.be.revertedWithCustomError(ctx.board, "BadEligibilityProof");
  });

  it("someone not on any list cannot fake membership", async () => {
    const stranger = new Identity();
    const fakeGroup = new Group([...voters.slice(0, 3).map((v) => v.commitment)]);
    fakeGroup.addMember(stranger.commitment); // different root from the posted one
    const selections = C.encryptBallot(e.K, 1, 2).map(C.ciphertextToSol);
    const proof = await proofFor(stranger, fakeGroup, 101, selections);
    await expect(
      ctx.board.castPilot(e.id, 101, { selections, validityProof: "0x" }, proof)
    ).to.be.revertedWithCustomError(ctx.board, "BadEligibilityProof");
  });

  it("a forged proof against the real root fails verification", async () => {
    const selections = C.encryptBallot(e.K, 1, 2).map(C.ciphertextToSol);
    const proof = await proofFor(voters[1], county1, 101, selections);
    proof.points = [...proof.points];
    proof.points[0] = (BigInt(proof.points[0]) + 1n).toString();
    await expect(ctx.board.castPilot(e.id, 101, { selections, validityProof: "0x" }, proof)).to.be.reverted;
  });

  it("remaining voters cast, the tally decrypts, and the pilot closes without paper", async () => {
    const plan = [
      [voters[1], county1, 102, 1],
      [voters[2], county1, 101, 1],
      [voters[3], county2, 201, 0],
    ];
    for (const [v, g, precinct, choice] of plan) {
      const selections = C.encryptBallot(e.K, choice, 2).map(C.ciphertextToSol);
      const proof = await proofFor(v, g, precinct, selections);
      await ctx.board.castPilot(e.id, precinct, { selections, validityProof: "0x" }, proof);
    }
    expect(await ctx.board.ballotCount(e.id)).to.equal(4n);

    await ctx.registry.advancePhase(e.id); // Posting (nothing to post in pilot mode)
    await ctx.registry.advancePhase(e.id); // Tally
    await H.postShare(ctx, e.id, 1, e.shares[1]);
    await H.postShare(ctx, e.id, 2, e.shares[2]);
    const counts = await H.computeCounts(ctx, e.id);
    expect(counts).to.deep.equal([2, 2]);
    await ctx.tally.finalize(e.id, counts);

    await ctx.registry.advancePhase(e.id); // Audit
    await expect(ctx.seed.closeAudit(e.id, Outcome.RiskLimitMet, ethers.id("r"))).to.be.revertedWithCustomError(
      ctx.seed,
      "Incomplete"
    );
    await ctx.seed.closeAudit(e.id, Outcome.PilotNoPaper, ethers.id("pilot report"));
    const report = ethers.id("pilot certification");
    await ctx.registry.connect(ctx.boardMembers[0]).approveCertification(e.id, report);
    await ctx.registry.connect(ctx.boardMembers[1]).approveCertification(e.id, report);
    await ctx.registry.certify(e.id, report);
    expect(await ctx.registry.phase(e.id)).to.equal(Phase.Certified);
  });
});
