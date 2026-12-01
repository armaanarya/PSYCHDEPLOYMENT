const { expect } = require("chai");
const { ethers } = require("hardhat");
const { time } = require("@nomicfoundation/hardhat-network-helpers");
const H = require("./helpers");
const { Phase, Mode, Outcome, C } = H;

describe("Official election (paper is the record)", function () {
  let ctx, e;

  // precinct -> choices (0..2 = candidate, -1 = blank)
  const votes = {
    101: [0, 0, 1, 2, 0, -1],
    102: [1, 1, 0, 2],
    201: [2, 2, 0, 1, 1],
  };
  const expected = [0, 0, 0];
  for (const cs of Object.values(votes)) for (const c of cs) if (c >= 0) expected[c]++;

  before(async () => {
    ctx = await H.deployAll();
    e = await H.setupElection(ctx);
  });

  describe("setup and key generation", () => {
    it("joint key equals the sum of the trustees' constant commitments", async () => {
      let sum = C.Point.ZERO;
      for (let j = 1; j <= 3; j++) sum = sum.add(C.fromSol((await ctx.registry.keyCommitments(e.id, j))[0]));
      expect(sum.equals(e.K)).to.equal(true);
    });

    it("each trustee's on-chain public share matches its secret share", async () => {
      for (let i = 0; i < 3; i++) {
        const h = C.fromSol(await ctx.registry.trusteePublicShare(e.id, i + 1));
        expect(h.equals(C.mul(C.G, e.shares[i]))).to.equal(true);
      }
    });

    it("rejects a key commitment without a valid proof of knowledge", async () => {
      const fresh = await H.deployAll();
      const cfg = {
        name: "x",
        ballotStyleHash: ethers.ZeroHash,
        mode: Mode.Official,
        numCandidates: 2,
        trustees: fresh.trustees.map((t) => t.address),
        threshold: 2,
        board: fresh.boardMembers.map((b) => b.address),
        boardQuorum: 2,
      };
      await fresh.registry.createElection(cfg);
      const deal = C.dealPolynomial(2);
      const wrongCtx = ethers.id("some other context");
      const pok = C.schnorrProve(wrongCtx, deal.coeffs[0]);
      await expect(
        fresh.registry.connect(fresh.trustees[0]).postKeyCommitment(1, deal.commitments.map(C.toSol), pok)
      ).to.be.revertedWithCustomError(fresh.registry, "InvalidProof");
    });

    it("moves Setup to Enrollment once the key is ready", async () => {
      await ctx.registry.advancePhase(e.id);
      expect(await ctx.registry.phase(e.id)).to.equal(Phase.Enrollment);
    });
  });

  describe("enrollment: voter-list roots", () => {
    it("only the county's own office can post its root", async () => {
      await expect(H.postRoot({ ...ctx, offices: [ctx.agent] }, e.id, 0, 123n, 10)).to.be.revertedWithCustomError(
        ctx.roots,
        "NotCountyOffice"
      );
    });

    it("rejects an update whose size does not add up", async () => {
      await expect(
        ctx.roots.connect(ctx.offices[0]).postRoot(e.id, 1, 5n, 16, 10, 3, 0, ethers.ZeroHash)
      ).to.be.revertedWithCustomError(ctx.roots, "BadUpdate");
    });

    it("blocks Voting until every county has a root", async () => {
      await H.postRoot(ctx, e.id, 0, 111n, 10);
      await expect(ctx.registry.advancePhase(e.id)).to.be.revertedWithCustomError(ctx.registry, "Requirement");
      await H.postRoot(ctx, e.id, 1, 222n, 5);
      // a later update: 2 added, 1 removed
      await ctx.roots.connect(ctx.offices[1]).postRoot(e.id, 2, 223n, 16, 6, 2, 1, ethers.id("log"));
      expect(await ctx.roots.totalEligible(e.id)).to.equal(16n);
      await ctx.registry.advancePhase(e.id); // -> Voting
    });

    it("freezes roots once voting starts", async () => {
      await expect(H.postRoot(ctx, e.id, 0, 333n, 10)).to.be.revertedWithCustomError(ctx.roots, "RollsFrozen");
    });
  });

  describe("posting after polls close", () => {
    it("nothing can be posted on Election Day itself", async () => {
      const { ballots } = H.makeBallots(e.K, [0], 3, e.id, 101);
      await expect(ctx.board.connect(ctx.offices[0]).postBatch(e.id, 101, ballots)).to.be.revertedWithCustomError(
        ctx.board,
        "WrongPhase"
      );
      await ctx.registry.advancePhase(e.id); // -> Posting
    });

    const heads = {};
    it("offices post encrypted batches; tracking codes match the receipts", async () => {
      for (const [p, choices] of Object.entries(votes)) {
        const precinct = Number(p);
        const office = precinct < 200 ? ctx.offices[0] : ctx.offices[1];
        const { ballots, codes, head } = H.makeBallots(e.K, choices, 3, e.id, precinct);
        await ctx.board.connect(office).postBatch(e.id, precinct, ballots);
        heads[precinct] = head;
        for (const code of codes) {
          const [found, , where] = await ctx.board.lookup(e.id, code);
          expect(found).to.equal(true);
          expect(where).to.equal(BigInt(precinct));
        }
      }
      expect(await ctx.board.ballotCount(e.id)).to.equal(15n);
    });

    it("a county office cannot post into another county's precinct", async () => {
      const { ballots } = H.makeBallots(e.K, [0], 3, e.id, 201, heads[201]);
      await expect(ctx.board.connect(ctx.offices[0]).postBatch(e.id, 201, ballots)).to.be.revertedWithCustomError(
        ctx.board,
        "NotCountyOffice"
      );
    });

    it("an agent address cannot write anything", async () => {
      const { ballots } = H.makeBallots(e.K, [0], 3, e.id, 101, heads[101]);
      await expect(ctx.board.connect(ctx.agent).postBatch(e.id, 101, ballots)).to.be.reverted;
      await expect(ctx.board.connect(ctx.agent).postCheckins(e.id, 101, 1)).to.be.reverted;
      await expect(ctx.registry.connect(ctx.agent).advancePhase(e.id)).to.be.reverted;
    });

    it("rejects a ballot with a point that is not on the curve", async () => {
      const { ballots } = H.makeBallots(e.K, [0], 3, e.id, 101, heads[101]);
      ballots[0].selections[0].a = { x: 1n, y: 3n };
      await expect(ctx.board.connect(ctx.offices[0]).postBatch(e.id, 101, ballots)).to.be.reverted;
    });

    it("closing needs check-ins and the office's own head", async () => {
      await expect(ctx.board.connect(ctx.offices[0]).closePrecinct(e.id, 101, heads[101])).to.be.revertedWithCustomError(
        ctx.board,
        "CheckinsMissing"
      );
      for (const [p, choices] of Object.entries(votes)) {
        const precinct = Number(p);
        const office = precinct < 200 ? ctx.offices[0] : ctx.offices[1];
        await ctx.board.connect(office).postCheckins(e.id, precinct, choices.length);
      }
      await expect(
        ctx.board.connect(ctx.offices[0]).closePrecinct(e.id, 101, ethers.ZeroHash)
      ).to.be.revertedWithCustomError(ctx.board, "HeadMismatch");
    });

    it("Tally waits until every precinct is closed", async () => {
      await ctx.board.connect(ctx.offices[0]).closePrecinct(e.id, 101, heads[101]);
      await ctx.board.connect(ctx.offices[0]).closePrecinct(e.id, 102, heads[102]);
      await expect(ctx.registry.advancePhase(e.id)).to.be.revertedWithCustomError(ctx.registry, "Requirement");
      await ctx.board.connect(ctx.offices[1]).closePrecinct(e.id, 201, heads[201]);
    });

    it("board members commit to audit-seed secrets before the tally", async () => {
      for (const b of ctx.boardMembers) {
        const secret = ethers.id("dice:" + b.address);
        await ctx.seed.connect(b).commit(e.id, C.seedCommitment(secret, b.address, e.id));
      }
      await ctx.registry.advancePhase(e.id); // -> Tally
    });
  });

  describe("tally: trustees decrypt only the total", () => {
    it("rejects a decryption share made with the wrong secret", async () => {
      const wrong = C.mod(e.shares[0] + 1n);
      await expect(H.postShare(ctx, e.id, 0, wrong)).to.be.revertedWithCustomError(ctx.tally, "BadShare");
    });

    it("cannot finalize with fewer than k shares", async () => {
      await H.postShare(ctx, e.id, 2, e.shares[2]); // trustee 3 first
      await expect(ctx.tally.finalize(e.id, expected)).to.be.revertedWithCustomError(ctx.tally, "NotEnoughShares");
    });

    it("any 2 of 3 trustees recover the right counts", async () => {
      await H.postShare(ctx, e.id, 0, e.shares[0]); // trustees 3 and 1
      const counts = await H.computeCounts(ctx, e.id);
      expect(counts).to.deep.equal(expected);
    });

    it("rejects a wrong result", async () => {
      const wrong = [expected[0] + 1, expected[1] - 1, expected[2]];
      await expect(ctx.tally.finalize(e.id, wrong)).to.be.revertedWithCustomError(ctx.tally, "CountMismatch");
    });

    it("accepts the right result, posted by anyone", async () => {
      await expect(ctx.tally.connect(ctx.outsider).finalize(e.id, expected)).to.emit(ctx.tally, "TallyFinalized");
      expect((await ctx.tally.result(e.id)).map(Number)).to.deep.equal(expected);
    });
  });

  describe("audit seed and risk-limiting audit", () => {
    it("the office sets the sample size before the seed exists", async () => {
      await ctx.seed.connect(ctx.state).setPlan(e.id, 6, 500); // 5% risk limit
      await ctx.registry.advancePhase(e.id); // -> Audit
    });

    it("reveals must match commitments; seed needs all reveals or the deadline", async () => {
      const [b1, b2, b3] = ctx.boardMembers;
      await expect(ctx.seed.connect(b1).reveal(e.id, ethers.id("not my secret"))).to.be.revertedWithCustomError(
        ctx.seed,
        "BadReveal"
      );
      await ctx.seed.connect(b1).reveal(e.id, ethers.id("dice:" + b1.address));
      await ctx.seed.connect(b2).reveal(e.id, ethers.id("dice:" + b2.address));
      await expect(ctx.seed.finalizeSeed(e.id)).to.be.revertedWithCustomError(ctx.seed, "Incomplete");
      await ctx.seed.connect(b3).reveal(e.id, ethers.id("dice:" + b3.address));
      await ctx.seed.finalizeSeed(e.id);
      expect(await ctx.seed.seed(e.id)).to.not.equal(ethers.ZeroHash);
    });

    it("the sample is fixed by the seed and matches the off-chain computation", async () => {
      const s = await ctx.seed.seed(e.id);
      for (let k = 0; k < 6; k++) {
        expect(await ctx.seed.sampledIndex(e.id, k)).to.equal(BigInt(C.sampledIndex(s, k, 15)));
      }
      await expect(ctx.seed.sampledIndex(e.id, 6)).to.be.revertedWithCustomError(ctx.seed, "OutOfSample");
    });

    it("only the office holding that paper ballot records the comparison", async () => {
      const idx = await ctx.seed.sampledIndex(e.id, 0);
      const precinct = await ctx.board.precinctOfIndex(e.id, idx);
      const right = precinct < 200n ? ctx.offices[0] : ctx.offices[1];
      const wrong = precinct < 200n ? ctx.offices[1] : ctx.offices[0];
      await expect(ctx.seed.connect(wrong).recordComparison(e.id, 0, 0, ethers.ZeroHash)).to.be.revertedWithCustomError(
        ctx.seed,
        "NotCountyOffice"
      );
      await ctx.seed.connect(right).recordComparison(e.id, 0, 0, ethers.id("photo-0"));
    });

    it("cannot close as RiskLimitMet until the whole sample is compared", async () => {
      await expect(ctx.seed.closeAudit(e.id, Outcome.RiskLimitMet, ethers.id("report"))).to.be.revertedWithCustomError(
        ctx.seed,
        "Incomplete"
      );
      for (let k = 1; k < 6; k++) {
        const idx = await ctx.seed.sampledIndex(e.id, k);
        const precinct = await ctx.board.precinctOfIndex(e.id, idx);
        const office = precinct < 200n ? ctx.offices[0] : ctx.offices[1];
        await ctx.seed.connect(office).recordComparison(e.id, k, 0, ethers.id("photo-" + k));
      }
      expect((await ctx.seed.discrepancyCounts(e.id)).map(Number)).to.deep.equal([0, 0, 6, 0, 0]);
      await ctx.seed.closeAudit(e.id, Outcome.RiskLimitMet, ethers.id("audit report"));
    });
  });

  describe("certification: the board signs, the state certifies", () => {
    const report = ethers.id("certification report: 0 flags upheld");

    it("needs a board quorum on the same report", async () => {
      await ctx.registry.connect(ctx.boardMembers[0]).approveCertification(e.id, report);
      await ctx.registry.connect(ctx.boardMembers[1]).approveCertification(e.id, ethers.id("a different report"));
      await expect(ctx.registry.certify(e.id, report)).to.be.revertedWithCustomError(ctx.registry, "Requirement");
      await expect(
        ctx.registry.connect(ctx.agent).approveCertification(e.id, report)
      ).to.be.revertedWithCustomError(ctx.registry, "NotBoard");
    });

    it("certifies once quorum agrees", async () => {
      await ctx.registry.connect(ctx.boardMembers[2]).approveCertification(e.id, report);
      await expect(ctx.registry.certify(e.id, report)).to.emit(ctx.registry, "Certified");
      expect(await ctx.registry.phase(e.id)).to.equal(Phase.Certified);
      await expect(ctx.registry.advancePhase(e.id)).to.be.revertedWithCustomError(ctx.registry, "WrongPhase");
    });
  });

  describe("withheld seed reveal", () => {
    it("finalizes after the window with two reveals", async () => {
      const c2 = await H.deployAll();
      const e2 = await H.setupElection(c2);
      await c2.registry.advancePhase(e2.id);
      await H.postRoot(c2, e2.id, 0, 1n, 1);
      await H.postRoot(c2, e2.id, 1, 2n, 1);
      await c2.registry.advancePhase(e2.id);
      await c2.registry.advancePhase(e2.id);
      for (const p of [101, 102, 201]) {
        const office = p < 200 ? c2.offices[0] : c2.offices[1];
        await c2.board.connect(office).postCheckins(e2.id, p, 0);
        await c2.board.connect(office).closePrecinct(e2.id, p, ethers.ZeroHash);
      }
      for (const b of c2.boardMembers) {
        await c2.seed.connect(b).commit(e2.id, C.seedCommitment(ethers.id("s" + b.address), b.address, e2.id));
      }
      await c2.registry.advancePhase(e2.id); // Tally, zero ballots
      await H.postShare(c2, e2.id, 0, e2.shares[0]);
      await H.postShare(c2, e2.id, 1, e2.shares[1]);
      await c2.tally.finalize(e2.id, [0, 0, 0]);
      await c2.registry.advancePhase(e2.id); // Audit
      const [b1, b2] = c2.boardMembers;
      await c2.seed.connect(b1).reveal(e2.id, ethers.id("s" + b1.address));
      await c2.seed.connect(b2).reveal(e2.id, ethers.id("s" + b2.address));
      await expect(c2.seed.finalizeSeed(e2.id)).to.be.revertedWithCustomError(c2.seed, "Incomplete");
      await time.increase(24 * 3600 + 1);
      await c2.seed.finalizeSeed(e2.id);
    });
  });
});
