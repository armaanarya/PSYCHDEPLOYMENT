// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Phase, Mode, AuditOutcome} from "./interfaces/Types.sol";
import {IElectionRegistry, IBallotBoard, IAuditSeed} from "./interfaces/IModules.sol";

/// @title Audit seed
/// @notice Public randomness for the risk-limiting audit, and the record of
/// what the paper showed.
///
/// Seed: board members (both parties) each commit to a secret before the
/// audit, then reveal it. The seed hashes all reveals together, so it is
/// unpredictable as long as one member is honest. This replaces the public
/// dice roll many states already use. The chain's own randomness is not used:
/// on a rollup the sequencer can influence it.
///
/// Sample: ballot k of the sample is ballot number keccak256(seed, k) mod N on
/// the ballot board (sampling with replacement). The contract computes this
/// itself, so an office cannot pick which ballots to compare.
///
/// Comparison: for each sampled ballot, the county office pulls the paper and
/// records the discrepancy against the ledger record, in the standard
/// ballot-comparison form: +2/+1 overstate the reported winner, -1/-2
/// understate. The audit planner agent sizes the sample and re-checks the
/// risk math off-chain.
contract AuditSeed is IAuditSeed {
    bytes32 public constant SEED_TAG = keccak256("NVP.seed.v1");
    uint256 public constant MIN_CONTRIBUTORS = 2;
    uint256 public constant REVEAL_WINDOW = 1 days;

    struct Plan {
        uint32 sampleSize;
        uint16 riskLimitBps;
        bool set;
    }

    struct Comparison {
        bool recorded;
        int8 discrepancy;
        uint256 ballotIndex;
        bytes32 evidenceHash;
    }

    IElectionRegistry public immutable registry;
    IBallotBoard public immutable ballotBoard;

    mapping(uint256 => address[]) internal _committers;
    mapping(uint256 => mapping(address => bytes32)) public commitmentOf;
    mapping(uint256 => mapping(address => bool)) public revealed;
    mapping(uint256 => uint256) public revealCount;
    mapping(uint256 => bytes32) internal _revealAcc;
    mapping(uint256 => uint256) public revealDeadline;
    mapping(uint256 => bytes32) public seed;
    mapping(uint256 => uint256) public ballotsAtSeed;

    mapping(uint256 => Plan) public plan;
    mapping(uint256 => mapping(uint256 => Comparison)) public comparison;
    mapping(uint256 => uint256) public comparisonsRecorded;
    /// discrepancy tallies: index 0..4 for -2..+2
    mapping(uint256 => uint256[5]) internal _discrepancyCounts;

    mapping(uint256 => AuditOutcome) public outcome;
    mapping(uint256 => bytes32) public auditReport;

    event SeedCommitted(uint256 indexed id, address indexed member, bytes32 commitment);
    event SeedRevealed(uint256 indexed id, address indexed member, bytes32 secret);
    event SeedFinalized(uint256 indexed id, bytes32 seed, uint256 contributors, uint256 ballots);
    event PlanSet(uint256 indexed id, uint32 sampleSize, uint16 riskLimitBps, bool escalation);
    event ComparisonRecorded(
        uint256 indexed id, uint256 indexed sampleNumber, uint256 ballotIndex, bytes32 trackingCode, int8 discrepancy, bytes32 evidenceHash
    );
    event AuditClosed(uint256 indexed id, AuditOutcome outcome, bytes32 reportHash);

    error WrongPhase(Phase current);
    error NotBoard();
    error NotAdmin();
    error NotCountyOffice();
    error AlreadyDone();
    error BadReveal();
    error SeedNotReady();
    error BadPlan(string reason);
    error OutOfSample();
    error BadDiscrepancy();
    error Incomplete(string reason);

    constructor(IElectionRegistry registry_, IBallotBoard board_) {
        registry = registry_;
        ballotBoard = board_;
    }

    // ------------------------------------------------------------------
    // Seed: commit before the audit, reveal during it
    // ------------------------------------------------------------------

    /// @param commitment keccak256(abi.encode(secret, msg.sender, id))
    function commit(uint256 id, bytes32 commitment) external {
        Phase p = registry.phase(id);
        if (p != Phase.Posting && p != Phase.Tally) revert WrongPhase(p);
        if (!registry.isBoardMember(id, msg.sender)) revert NotBoard();
        if (commitmentOf[id][msg.sender] != bytes32(0)) revert AlreadyDone();
        if (commitment == bytes32(0)) revert BadReveal();
        commitmentOf[id][msg.sender] = commitment;
        _committers[id].push(msg.sender);
        emit SeedCommitted(id, msg.sender, commitment);
    }

    function reveal(uint256 id, bytes32 secret) external {
        _requirePhase(id, Phase.Audit);
        if (seed[id] != bytes32(0)) revert AlreadyDone();
        bytes32 c = commitmentOf[id][msg.sender];
        if (c == bytes32(0) || revealed[id][msg.sender]) revert BadReveal();
        if (keccak256(abi.encode(secret, msg.sender, id)) != c) revert BadReveal();
        revealed[id][msg.sender] = true;
        revealCount[id]++;
        if (revealDeadline[id] == 0) revealDeadline[id] = block.timestamp + REVEAL_WINDOW;
        // Order-independent combination, so reveal order cannot be gamed.
        _revealAcc[id] = _revealAcc[id] ^ keccak256(abi.encode(msg.sender, secret));
        emit SeedRevealed(id, msg.sender, secret);
    }

    /// @notice Anyone can finalize once every committer revealed, or after the
    /// reveal window with at least two reveals. A member who withholds can at
    /// most force a choice between two seeds; the board sees who did it.
    function finalizeSeed(uint256 id) external {
        _requirePhase(id, Phase.Audit);
        if (seed[id] != bytes32(0)) revert AlreadyDone();
        uint256 n = revealCount[id];
        if (n < MIN_CONTRIBUTORS) revert Incomplete("need two reveals");
        if (n != _committers[id].length && block.timestamp <= revealDeadline[id]) {
            revert Incomplete("waiting for reveals");
        }
        uint256 ballots = ballotBoard.ballotCount(id);
        bytes32 s = keccak256(abi.encode(SEED_TAG, block.chainid, address(this), id, _revealAcc[id], ballots));
        seed[id] = s;
        ballotsAtSeed[id] = ballots;
        emit SeedFinalized(id, s, n, ballots);
    }

    // ------------------------------------------------------------------
    // Plan and sample
    // ------------------------------------------------------------------

    /// @notice State office sets the sample size the audit planner computed
    /// from the margin. Can only grow later (escalation), never shrink.
    function setPlan(uint256 id, uint32 sampleSize, uint16 riskLimitBps) external {
        if (!registry.isElectionAdmin(msg.sender)) revert NotAdmin();
        Phase p = registry.phase(id);
        if (p != Phase.Tally && p != Phase.Audit) revert WrongPhase(p);
        if (outcome[id] != AuditOutcome.None) revert AlreadyDone();
        if (riskLimitBps == 0 || riskLimitBps > 2000) revert BadPlan("risk limit");
        Plan storage pl = plan[id];
        bool escalation = pl.set;
        if (escalation && (sampleSize <= pl.sampleSize || riskLimitBps != pl.riskLimitBps)) {
            revert BadPlan("can only grow the sample");
        }
        if (!escalation && seed[id] != bytes32(0)) revert BadPlan("set before the seed");
        pl.sampleSize = sampleSize;
        pl.riskLimitBps = riskLimitBps;
        pl.set = true;
        emit PlanSet(id, sampleSize, riskLimitBps, escalation);
    }

    function sampledIndex(uint256 id, uint256 sampleNumber) public view returns (uint256) {
        bytes32 s = seed[id];
        if (s == bytes32(0)) revert SeedNotReady();
        if (sampleNumber >= plan[id].sampleSize) revert OutOfSample();
        uint256 n = ballotsAtSeed[id];
        if (n == 0) revert OutOfSample();
        return uint256(keccak256(abi.encode(s, sampleNumber))) % n;
    }

    function recordComparison(uint256 id, uint256 sampleNumber, int8 discrepancy, bytes32 evidenceHash) external {
        _requirePhase(id, Phase.Audit);
        if (outcome[id] != AuditOutcome.None) revert AlreadyDone();
        uint256 idx = sampledIndex(id, sampleNumber);
        uint32 county = registry.countyOfPrecinct(id, ballotBoard.precinctOfIndex(id, idx));
        if (registry.officeOf(id, county) != msg.sender) revert NotCountyOffice();
        if (discrepancy < -2 || discrepancy > 2) revert BadDiscrepancy();
        Comparison storage c = comparison[id][sampleNumber];
        if (c.recorded) revert AlreadyDone();

        c.recorded = true;
        c.discrepancy = discrepancy;
        c.ballotIndex = idx;
        c.evidenceHash = evidenceHash;
        comparisonsRecorded[id]++;
        _discrepancyCounts[id][uint256(int256(discrepancy) + 2)]++;
        emit ComparisonRecorded(id, sampleNumber, idx, ballotBoard.codeAt(id, idx), discrepancy, evidenceHash);
    }

    /// @notice State office closes the audit. RiskLimitMet needs every sampled
    /// ballot compared. FullHandCount means the sample did not confirm the
    /// result and the paper was counted in full; the report holds that count.
    function closeAudit(uint256 id, AuditOutcome o, bytes32 reportHash) external {
        if (!registry.isElectionAdmin(msg.sender)) revert NotAdmin();
        _requirePhase(id, Phase.Audit);
        if (outcome[id] != AuditOutcome.None) revert AlreadyDone();
        if (o == AuditOutcome.None || reportHash == bytes32(0)) revert Incomplete("outcome and report required");

        Mode m = registry.mode(id);
        if (o == AuditOutcome.PilotNoPaper) {
            if (m != Mode.Pilot) revert Incomplete("official elections must audit paper");
        } else {
            if (m != Mode.Official) revert Incomplete("pilot has no paper");
            if (o == AuditOutcome.RiskLimitMet) {
                if (seed[id] == bytes32(0) || !plan[id].set) revert Incomplete("no seed or plan");
                if (plan[id].sampleSize == 0 && ballotsAtSeed[id] != 0) revert Incomplete("empty sample");
                if (comparisonsRecorded[id] != plan[id].sampleSize) revert Incomplete("sample not fully compared");
            }
        }
        outcome[id] = o;
        auditReport[id] = reportHash;
        emit AuditClosed(id, o, reportHash);
    }

    // ---- views ----

    function committers(uint256 id) external view returns (address[] memory) {
        return _committers[id];
    }

    /// counts for discrepancy -2, -1, 0, +1, +2
    function discrepancyCounts(uint256 id) external view returns (uint256[5] memory) {
        return _discrepancyCounts[id];
    }

    function _requirePhase(uint256 id, Phase p) internal view {
        Phase cur = registry.phase(id);
        if (cur != p) revert WrongPhase(cur);
    }
}
