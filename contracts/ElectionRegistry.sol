// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";
import {BN254} from "./lib/BN254.sol";
import {Proofs} from "./lib/Proofs.sol";
import {Phase, Mode, AuditOutcome} from "./interfaces/Types.sol";
import {IVoterListRoot, IBallotBoard, ITallyVerifier, IAuditSeed} from "./interfaces/IModules.sol";

/// @title Election registry
/// @notice The hub for one simulated state. The state election office creates
/// elections, accredits county offices, maps precincts to counties and moves
/// the election through its phases. Trustees build the election key here with
/// a distributed key generation, so no single person ever holds the secret.
/// The bipartisan board signs off on certification.
///
/// AI agents hold no role in this contract or any other. They only read.
contract ElectionRegistry is AccessControl {
    using BN254 for BN254.Point;

    bytes32 public constant ELECTION_ADMIN_ROLE = keccak256("ELECTION_ADMIN_ROLE");
    uint8 public constant MAX_CANDIDATES = 8;
    uint8 public constant MAX_TRUSTEES = 16;
    uint8 public constant MIN_BOARD_QUORUM = 2;

    struct ElectionConfig {
        string name;
        /// Hash of the published ballot definition (contest, candidate order).
        bytes32 ballotStyleHash;
        Mode mode;
        uint8 numCandidates;
        address[] trustees;
        /// k in k-of-n: trustees needed to decrypt the total.
        uint8 threshold;
        /// Bipartisan board that reviews agent flags and signs certification.
        address[] board;
        uint8 boardQuorum;
    }

    struct Election {
        string name;
        bytes32 ballotStyleHash;
        Mode mode;
        Phase phase;
        uint8 numCandidates;
        uint8 threshold;
        uint8 trusteeCount;
        uint8 commitmentsPosted;
        uint8 boardQuorum;
        bool keyReady;
        uint64 createdAt;
        bytes32 certifiedReport;
        BN254.Point electionKey;
    }

    // ---- modules (set once) ----
    IVoterListRoot public voterListRoot;
    IBallotBoard public ballotBoard;
    ITallyVerifier public tallyVerifier;
    IAuditSeed public auditSeed;

    uint256 public electionCount;
    mapping(uint256 => Election) internal _elections;

    // trustees: 1-based index
    mapping(uint256 => address[]) internal _trustees;
    mapping(uint256 => mapping(address => uint8)) public trusteeIndexOf;
    mapping(uint256 => mapping(uint8 => BN254.Point[])) internal _dkgCommitments;
    mapping(uint256 => mapping(uint8 => BN254.Point)) internal _trusteeShare;

    // board
    mapping(uint256 => address[]) internal _board;
    mapping(uint256 => mapping(address => bool)) public isBoardMember;
    mapping(uint256 => mapping(address => bytes32)) public certificationApproval;

    // geography
    mapping(uint256 => uint32[]) internal _counties;
    mapping(uint256 => mapping(uint32 => address)) public officeOf;
    mapping(uint256 => mapping(uint32 => uint32)) public countyOfPrecinct;
    mapping(uint256 => uint256) public precinctCount;

    event ModulesSet(address voterListRoot, address ballotBoard, address tallyVerifier, address auditSeed);
    event ElectionCreated(uint256 indexed id, string name, Mode mode, uint8 numCandidates, bytes32 ballotStyleHash);
    event CountyAdded(uint256 indexed id, uint32 indexed countyId, address office);
    event CountyOfficeChanged(uint256 indexed id, uint32 indexed countyId, address oldOffice, address newOffice);
    event PrecinctAdded(uint256 indexed id, uint32 indexed precinctId, uint32 indexed countyId);
    event KeyCommitmentPosted(uint256 indexed id, uint8 indexed trusteeIndex, BN254.Point[] commitments);
    event ElectionKeyReady(uint256 indexed id, BN254.Point electionKey);
    event PhaseAdvanced(uint256 indexed id, Phase from, Phase to, uint256 timestamp);
    event CertificationApproved(uint256 indexed id, address indexed boardMember, bytes32 reportHash);
    event Certified(uint256 indexed id, bytes32 reportHash, AuditOutcome auditOutcome);

    error ModulesAlreadySet();
    error ModulesNotSet();
    error UnknownElection();
    error WrongPhase(Phase current);
    error BadConfig(string reason);
    error NotTrustee();
    error AlreadyPosted();
    error InvalidProof();
    error KeyNotReady();
    error NotBoard();
    error Requirement(string reason);

    constructor(address stateAdmin) {
        _grantRole(DEFAULT_ADMIN_ROLE, stateAdmin);
        _grantRole(ELECTION_ADMIN_ROLE, stateAdmin);
    }

    modifier onlyAdmin() {
        _checkRole(ELECTION_ADMIN_ROLE);
        _;
    }

    modifier inPhase(uint256 id, Phase p) {
        if (!exists(id)) revert UnknownElection();
        if (_elections[id].phase != p) revert WrongPhase(_elections[id].phase);
        _;
    }

    // ------------------------------------------------------------------
    // Setup
    // ------------------------------------------------------------------

    function setModules(address roots, address boardContract, address tally, address seed) external onlyAdmin {
        if (address(voterListRoot) != address(0)) revert ModulesAlreadySet();
        if (roots == address(0) || boardContract == address(0) || tally == address(0) || seed == address(0)) {
            revert BadConfig("zero module");
        }
        voterListRoot = IVoterListRoot(roots);
        ballotBoard = IBallotBoard(boardContract);
        tallyVerifier = ITallyVerifier(tally);
        auditSeed = IAuditSeed(seed);
        emit ModulesSet(roots, boardContract, tally, seed);
    }

    function createElection(ElectionConfig calldata cfg) external onlyAdmin returns (uint256 id) {
        if (cfg.numCandidates < 2 || cfg.numCandidates > MAX_CANDIDATES) revert BadConfig("candidates");
        uint256 n = cfg.trustees.length;
        if (n == 0 || n > MAX_TRUSTEES) revert BadConfig("trustee count");
        if (cfg.threshold == 0 || cfg.threshold > n) revert BadConfig("threshold");
        if (cfg.boardQuorum < MIN_BOARD_QUORUM || cfg.boardQuorum > cfg.board.length) revert BadConfig("board quorum");

        id = ++electionCount;
        Election storage e = _elections[id];
        e.name = cfg.name;
        e.ballotStyleHash = cfg.ballotStyleHash;
        e.mode = cfg.mode;
        e.phase = Phase.Setup;
        e.numCandidates = cfg.numCandidates;
        e.threshold = cfg.threshold;
        e.trusteeCount = uint8(n);
        e.boardQuorum = cfg.boardQuorum;
        e.createdAt = uint64(block.timestamp);

        for (uint256 i = 0; i < n; i++) {
            address t = cfg.trustees[i];
            if (t == address(0) || trusteeIndexOf[id][t] != 0) revert BadConfig("trustee");
            _trustees[id].push(t);
            trusteeIndexOf[id][t] = uint8(i + 1);
        }
        for (uint256 i = 0; i < cfg.board.length; i++) {
            address b = cfg.board[i];
            if (b == address(0) || isBoardMember[id][b]) revert BadConfig("board member");
            _board[id].push(b);
            isBoardMember[id][b] = true;
        }
        emit ElectionCreated(id, cfg.name, cfg.mode, cfg.numCandidates, cfg.ballotStyleHash);
    }

    function addCounty(uint256 id, uint32 countyId, address office) external onlyAdmin inPhase(id, Phase.Setup) {
        if (countyId == 0 || office == address(0)) revert BadConfig("county");
        if (officeOf[id][countyId] != address(0)) revert BadConfig("county exists");
        officeOf[id][countyId] = office;
        _counties[id].push(countyId);
        emit CountyAdded(id, countyId, office);
    }

    /// @notice Rotate a county's posting key (lost or compromised key) before voting starts.
    function setCountyOffice(uint256 id, uint32 countyId, address office) external onlyAdmin {
        if (!exists(id)) revert UnknownElection();
        Phase p = _elections[id].phase;
        if (p != Phase.Setup && p != Phase.Enrollment) revert WrongPhase(p);
        address old = officeOf[id][countyId];
        if (old == address(0) || office == address(0)) revert BadConfig("county");
        officeOf[id][countyId] = office;
        emit CountyOfficeChanged(id, countyId, old, office);
    }

    function addPrecincts(uint256 id, uint32 countyId, uint32[] calldata precinctIds)
        external
        onlyAdmin
        inPhase(id, Phase.Setup)
    {
        if (officeOf[id][countyId] == address(0)) revert BadConfig("unknown county");
        for (uint256 i = 0; i < precinctIds.length; i++) {
            uint32 p = precinctIds[i];
            if (p == 0 || countyOfPrecinct[id][p] != 0) revert BadConfig("precinct");
            countyOfPrecinct[id][p] = countyId;
            emit PrecinctAdded(id, p, countyId);
        }
        precinctCount[id] += precinctIds.length;
    }

    // ------------------------------------------------------------------
    // Trustee key generation (Pedersen DKG with Feldman commitments)
    //
    // Each trustee j picks a random polynomial f_j of degree k-1, posts
    // commitments C_j,m = a_j,m * G, and privately sends f_j(i) to trustee i.
    // Trustee i's share is s_i = sum_j f_j(i). The election key is
    // K = sum_j C_j,0, and nobody knows its secret unless k trustees combine.
    // A Schnorr proof on C_j,0 stops a trustee from cancelling out the others
    // (the rogue-key attack). The off-chain complaint round is not modeled.
    // ------------------------------------------------------------------

    function dkgContext(uint256 id, uint8 trusteeIndex) public view returns (bytes32) {
        return keccak256(abi.encode("NVP.dkg.v1", block.chainid, address(this), id, trusteeIndex));
    }

    function postKeyCommitment(uint256 id, BN254.Point[] calldata commitments, Proofs.Schnorr calldata pok)
        external
        inPhase(id, Phase.Setup)
    {
        Election storage e = _elections[id];
        uint8 idx = trusteeIndexOf[id][msg.sender];
        if (idx == 0) revert NotTrustee();
        if (_dkgCommitments[id][idx].length != 0) revert AlreadyPosted();
        if (commitments.length != e.threshold) revert BadConfig("commitment length");

        for (uint256 m = 0; m < commitments.length; m++) {
            BN254.Point memory c = commitments[m];
            c.validate();
            if (c.isInfinity()) revert BadConfig("commitment at infinity");
            _dkgCommitments[id][idx].push(c);
        }
        if (!Proofs.verifySchnorr(dkgContext(id, idx), commitments[0], pok)) revert InvalidProof();

        e.commitmentsPosted++;
        emit KeyCommitmentPosted(id, idx, commitments);
    }

    /// @notice Anyone can finish key generation once every trustee has posted.
    function finalizeKey(uint256 id) external inPhase(id, Phase.Setup) {
        Election storage e = _elections[id];
        if (e.keyReady) revert AlreadyPosted();
        if (e.commitmentsPosted != e.trusteeCount) revert Requirement("missing trustee commitments");

        uint8 k = e.threshold;
        uint8 n = e.trusteeCount;
        BN254.Point[] memory joint = new BN254.Point[](k);
        for (uint8 j = 1; j <= n; j++) {
            BN254.Point[] storage cj = _dkgCommitments[id][j];
            for (uint8 m = 0; m < k; m++) {
                joint[m] = joint[m].add(cj[m]);
            }
        }
        if (joint[0].isInfinity()) revert Requirement("degenerate key");
        e.electionKey = joint[0];

        // Public share of trustee i: h_i = sum_m i^m * joint[m] = s_i * G.
        for (uint8 i = 1; i <= n; i++) {
            BN254.Point memory h = BN254.infinity();
            uint256 pow = 1;
            for (uint8 m = 0; m < k; m++) {
                h = h.add(joint[m].mul(pow));
                pow = mulmod(pow, i, BN254.R);
            }
            _trusteeShare[id][i] = h;
        }
        e.keyReady = true;
        emit ElectionKeyReady(id, joint[0]);
    }

    // ------------------------------------------------------------------
    // Phases
    // ------------------------------------------------------------------

    /// @notice Move to the next phase. Each step checks that the previous
    /// phase's work is done. Certified is reached only through certify().
    function advancePhase(uint256 id) external onlyAdmin {
        if (!exists(id)) revert UnknownElection();
        if (address(voterListRoot) == address(0)) revert ModulesNotSet();
        Election storage e = _elections[id];
        Phase from = e.phase;

        if (from == Phase.Setup) {
            if (!e.keyReady) revert KeyNotReady();
            if (_counties[id].length == 0 || precinctCount[id] == 0) revert Requirement("no counties or precincts");
        } else if (from == Phase.Enrollment) {
            uint32[] storage cs = _counties[id];
            for (uint256 i = 0; i < cs.length; i++) {
                if (!voterListRoot.hasRoot(id, cs[i])) revert Requirement("county missing voter-list root");
            }
        } else if (from == Phase.Posting) {
            if (e.mode == Mode.Official && ballotBoard.closedPrecinctCount(id) != precinctCount[id]) {
                revert Requirement("precincts still open");
            }
        } else if (from == Phase.Tally) {
            if (!tallyVerifier.isFinalized(id)) revert Requirement("tally not finalized");
        } else if (from == Phase.Audit || from == Phase.Certified) {
            revert WrongPhase(from);
        }

        e.phase = Phase(uint8(from) + 1);
        emit PhaseAdvanced(id, from, e.phase, block.timestamp);
    }

    // ------------------------------------------------------------------
    // Certification: the board signs, the state certifies
    // ------------------------------------------------------------------

    /// @param reportHash Hash of the published certification report, which
    /// lists every agent flag and the board's decision on it.
    function approveCertification(uint256 id, bytes32 reportHash) external inPhase(id, Phase.Audit) {
        if (!isBoardMember[id][msg.sender]) revert NotBoard();
        certificationApproval[id][msg.sender] = reportHash;
        emit CertificationApproved(id, msg.sender, reportHash);
    }

    function certify(uint256 id, bytes32 reportHash) external onlyAdmin inPhase(id, Phase.Audit) {
        AuditOutcome o = auditSeed.outcome(id);
        if (o == AuditOutcome.None) revert Requirement("audit not closed");
        if (reportHash == bytes32(0)) revert BadConfig("report");

        uint256 approvals;
        address[] storage b = _board[id];
        for (uint256 i = 0; i < b.length; i++) {
            if (certificationApproval[id][b[i]] == reportHash) approvals++;
        }
        if (approvals < _elections[id].boardQuorum) revert Requirement("board quorum not met");

        Election storage e = _elections[id];
        e.certifiedReport = reportHash;
        emit PhaseAdvanced(id, e.phase, Phase.Certified, block.timestamp);
        e.phase = Phase.Certified;
        emit Certified(id, reportHash, o);
    }

    // ------------------------------------------------------------------
    // Views
    // ------------------------------------------------------------------

    function exists(uint256 id) public view returns (bool) {
        return id != 0 && id <= electionCount;
    }

    function phase(uint256 id) external view returns (Phase) {
        return _elections[id].phase;
    }

    function mode(uint256 id) external view returns (Mode) {
        return _elections[id].mode;
    }

    function numCandidates(uint256 id) external view returns (uint8) {
        return _elections[id].numCandidates;
    }

    function threshold(uint256 id) external view returns (uint8) {
        return _elections[id].threshold;
    }

    function electionInfo(uint256 id) external view returns (Election memory) {
        return _elections[id];
    }

    function electionKey(uint256 id) external view returns (BN254.Point memory) {
        if (!_elections[id].keyReady) revert KeyNotReady();
        return _elections[id].electionKey;
    }

    function trusteePublicShare(uint256 id, uint8 index) external view returns (BN254.Point memory) {
        if (!_elections[id].keyReady) revert KeyNotReady();
        return _trusteeShare[id][index];
    }

    function keyCommitments(uint256 id, uint8 trusteeIndex) external view returns (BN254.Point[] memory) {
        return _dkgCommitments[id][trusteeIndex];
    }

    function trustees(uint256 id) external view returns (address[] memory) {
        return _trustees[id];
    }

    function board(uint256 id) external view returns (address[] memory) {
        return _board[id];
    }

    function counties(uint256 id) external view returns (uint32[] memory) {
        return _counties[id];
    }

    function countyCount(uint256 id) external view returns (uint256) {
        return _counties[id].length;
    }

    function countyAt(uint256 id, uint256 i) external view returns (uint32) {
        return _counties[id][i];
    }

    function isElectionAdmin(address who) external view returns (bool) {
        return hasRole(ELECTION_ADMIN_ROLE, who);
    }
}
