// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ISemaphoreVerifier} from "@semaphore-protocol/contracts/interfaces/ISemaphoreVerifier.sol";
import {BN254} from "./lib/BN254.sol";
import {Phase, Mode, Ciphertext, EncryptedBallot} from "./interfaces/Types.sol";
import {IElectionRegistry, IVoterListRoot, IBallotBoard} from "./interfaces/IModules.sol";

/// @title Ballot board
/// @notice Append-only public record of encrypted ballots. Nothing here can be
/// edited or deleted once posted.
///
/// Official mode (public elections): voters mark paper. After polls close, the
/// county office exports the scanner's encrypted records and posts them here
/// from a separate system. Voting machines never touch the chain.
///
/// Pilot mode (ASB or YBA chapter elections only): a voter's app posts its own
/// encrypted ballot with a Semaphore proof that it is on the county list, plus
/// a nullifier so the same identity cannot vote twice.
///
/// Each ballot's tracking code chains to the previous ballot in its precinct:
/// code_n = keccak256(tag, election, precinct, code_n-1, ciphertexts, proofHash).
/// The scanner prints the same code on the voter's receipt. If an office drops
/// or reorders a ballot, every later code in that precinct stops matching the
/// receipts, which voters and the posting watcher can see.
///
/// The board also keeps a running homomorphic sum of every ciphertext, which is
/// what the trustees decrypt in the tally verifier. Individual ballots are
/// never decrypted.
contract BallotBoard is IBallotBoard {
    using BN254 for BN254.Point;

    bytes32 public constant TRACKING_TAG = keccak256("NVP.track.v1");
    uint256 public constant MAX_PROOF_BYTES = 4096;
    uint256 public constant MAX_BATCH = 500;

    struct PrecinctState {
        bytes32 head;
        uint64 posted;
        uint64 checkins;
        bool checkinsPosted;
        bool closed;
    }

    /// Semaphore v4 proof, as produced by @semaphore-protocol/proof.
    struct SemaphoreProof {
        uint256 merkleTreeDepth;
        uint256 merkleTreeRoot;
        uint256 nullifier;
        uint256 message;
        uint256 scope;
        uint256[8] points;
    }

    IElectionRegistry public immutable registry;
    IVoterListRoot public immutable voterListRoot;
    ISemaphoreVerifier public immutable semaphoreVerifier;

    mapping(uint256 => mapping(uint32 => PrecinctState)) public precinctState;
    mapping(uint256 => uint256) public closedPrecinctCount;
    mapping(uint256 => bytes32[]) internal _codes;
    mapping(uint256 => uint32[]) internal _precinctOfIndex;
    /// tracking code => global index + 1 (0 means not found)
    mapping(uint256 => mapping(bytes32 => uint256)) internal _indexPlusOne;
    mapping(uint256 => Ciphertext[]) internal _aggregate;
    mapping(uint256 => mapping(uint256 => bool)) public nullifierUsed;

    event BallotPosted(
        uint256 indexed id,
        uint32 indexed precinctId,
        bytes32 indexed trackingCode,
        uint256 globalIndex,
        uint256 precinctIndex,
        Ciphertext[] selections,
        bytes validityProof
    );
    event BatchPosted(uint256 indexed id, uint32 indexed precinctId, uint256 count, bytes32 newHead);
    event PilotBallotCast(uint256 indexed id, uint32 indexed precinctId, uint256 nullifier, bytes32 trackingCode);
    event CheckinsPosted(uint256 indexed id, uint32 indexed precinctId, uint64 count, uint64 previous, bool correction);
    event PrecinctClosed(uint256 indexed id, uint32 indexed precinctId, uint64 ballots, uint64 checkins, bytes32 head);

    error WrongMode();
    error WrongPhase(Phase current);
    error UnknownPrecinct();
    error NotCountyOffice();
    error PrecinctIsClosed();
    error BadBallot(string reason);
    error BadBatch();
    error CheckinsMissing();
    error HeadMismatch(bytes32 actual);
    error NullifierUsed();
    error BadEligibilityProof(string reason);

    constructor(IElectionRegistry registry_, IVoterListRoot roots_, ISemaphoreVerifier verifier_) {
        registry = registry_;
        voterListRoot = roots_;
        semaphoreVerifier = verifier_;
    }

    // ------------------------------------------------------------------
    // Official mode: county offices post after polls close
    // ------------------------------------------------------------------

    function postBatch(uint256 id, uint32 precinctId, EncryptedBallot[] calldata ballots) external {
        _requireMode(id, Mode.Official);
        _requirePhase(id, Phase.Posting);
        _requireOffice(id, precinctId);
        if (ballots.length == 0 || ballots.length > MAX_BATCH) revert BadBatch();

        PrecinctState storage ps = precinctState[id][precinctId];
        if (ps.closed) revert PrecinctIsClosed();

        Ciphertext[] memory agg = _loadAggregate(id);
        for (uint256 i = 0; i < ballots.length; i++) {
            _append(id, precinctId, ps, ballots[i], agg);
        }
        _storeAggregate(id, agg);
        emit BatchPosted(id, precinctId, ballots.length, ps.head);
    }

    /// @notice Poll-book check-in count for the precinct, which the posting
    /// watcher compares against ballots posted. Corrections are allowed but
    /// logged, so a late change is itself visible.
    function postCheckins(uint256 id, uint32 precinctId, uint64 count) external {
        _requireMode(id, Mode.Official);
        _requirePhase(id, Phase.Posting);
        _requireOffice(id, precinctId);
        PrecinctState storage ps = precinctState[id][precinctId];
        if (ps.closed) revert PrecinctIsClosed();
        emit CheckinsPosted(id, precinctId, count, ps.checkins, ps.checkinsPosted);
        ps.checkins = count;
        ps.checkinsPosted = true;
    }

    /// @notice Office declares the precinct fully posted. expectedHead guards
    /// against closing on a different chain than the office's own export.
    function closePrecinct(uint256 id, uint32 precinctId, bytes32 expectedHead) external {
        _requireMode(id, Mode.Official);
        _requirePhase(id, Phase.Posting);
        _requireOffice(id, precinctId);
        PrecinctState storage ps = precinctState[id][precinctId];
        if (ps.closed) revert PrecinctIsClosed();
        if (!ps.checkinsPosted) revert CheckinsMissing();
        if (ps.head != expectedHead) revert HeadMismatch(ps.head);
        ps.closed = true;
        closedPrecinctCount[id]++;
        emit PrecinctClosed(id, precinctId, ps.posted, ps.checkins, ps.head);
    }

    // ------------------------------------------------------------------
    // Pilot mode: voter posts with a zero-knowledge eligibility proof
    // ------------------------------------------------------------------

    /// @notice Anyone (the voter, or a relayer so the voter's address stays
    /// private) may submit. The proof is the permission: it shows the ballot
    /// comes from someone on the county list without saying who.
    function castPilot(uint256 id, uint32 precinctId, EncryptedBallot calldata ballot, SemaphoreProof calldata proof)
        external
    {
        _requireMode(id, Mode.Pilot);
        _requirePhase(id, Phase.Voting);
        uint32 county = registry.countyOfPrecinct(id, precinctId);
        if (county == 0) revert UnknownPrecinct();

        (uint256 root, uint8 depth,) = voterListRoot.currentRoot(id, county);
        if (proof.merkleTreeRoot != root) revert BadEligibilityProof("root is not the county's current list");
        if (proof.merkleTreeDepth != depth) revert BadEligibilityProof("depth");
        if (proof.scope != id) revert BadEligibilityProof("scope must be the election id");
        if (proof.message != ballotDigest(id, precinctId, ballot)) revert BadEligibilityProof("proof not bound to this ballot");
        if (nullifierUsed[id][proof.nullifier]) revert NullifierUsed();

        bool ok = semaphoreVerifier.verifyProof(
            [proof.points[0], proof.points[1]],
            [[proof.points[2], proof.points[3]], [proof.points[4], proof.points[5]]],
            [proof.points[6], proof.points[7]],
            [proof.merkleTreeRoot, proof.nullifier, _hashField(proof.message), _hashField(proof.scope)],
            proof.merkleTreeDepth
        );
        if (!ok) revert BadEligibilityProof("invalid zk proof");
        nullifierUsed[id][proof.nullifier] = true;

        PrecinctState storage ps = precinctState[id][precinctId];
        Ciphertext[] memory agg = _loadAggregate(id);
        bytes32 code = _append(id, precinctId, ps, ballot, agg);
        _storeAggregate(id, agg);
        emit PilotBallotCast(id, precinctId, proof.nullifier, code);
    }

    /// @notice The Semaphore "message" a pilot voter must sign over, so a proof
    /// cannot be lifted and reused with a different ballot.
    function ballotDigest(uint256 id, uint32 precinctId, EncryptedBallot calldata ballot)
        public
        pure
        returns (uint256)
    {
        return uint256(keccak256(abi.encode(id, precinctId, ballot.selections, keccak256(ballot.validityProof))));
    }

    // ------------------------------------------------------------------
    // Internals
    // ------------------------------------------------------------------

    function _append(
        uint256 id,
        uint32 precinctId,
        PrecinctState storage ps,
        EncryptedBallot calldata ballot,
        Ciphertext[] memory agg
    ) internal returns (bytes32 code) {
        uint256 c = agg.length;
        if (ballot.selections.length != c) revert BadBallot("selection count");
        if (ballot.validityProof.length > MAX_PROOF_BYTES) revert BadBallot("proof too large");

        // Homomorphic sum. The precompile also rejects any point off the curve.
        for (uint256 j = 0; j < c; j++) {
            Ciphertext calldata s = ballot.selections[j];
            agg[j].a = agg[j].a.add(s.a);
            agg[j].b = agg[j].b.add(s.b);
        }

        code = keccak256(
            abi.encode(TRACKING_TAG, id, precinctId, ps.head, ballot.selections, keccak256(ballot.validityProof))
        );
        if (_indexPlusOne[id][code] != 0) revert BadBallot("duplicate tracking code");

        uint256 globalIndex = _codes[id].length;
        _codes[id].push(code);
        _precinctOfIndex[id].push(precinctId);
        _indexPlusOne[id][code] = globalIndex + 1;
        ps.head = code;
        ps.posted++;

        emit BallotPosted(id, precinctId, code, globalIndex, ps.posted - 1, ballot.selections, ballot.validityProof);
    }

    function _loadAggregate(uint256 id) internal view returns (Ciphertext[] memory agg) {
        Ciphertext[] storage s = _aggregate[id];
        uint256 c = s.length == 0 ? registry.numCandidates(id) : s.length;
        agg = new Ciphertext[](c);
        for (uint256 j = 0; j < s.length; j++) {
            agg[j] = s[j];
        }
    }

    function _storeAggregate(uint256 id, Ciphertext[] memory agg) internal {
        Ciphertext[] storage s = _aggregate[id];
        if (s.length == 0) {
            for (uint256 j = 0; j < agg.length; j++) s.push(agg[j]);
        } else {
            for (uint256 j = 0; j < agg.length; j++) s[j] = agg[j];
        }
    }

    function _requireMode(uint256 id, Mode m) internal view {
        if (registry.mode(id) != m || !_exists(id)) revert WrongMode();
    }

    function _requirePhase(uint256 id, Phase p) internal view {
        Phase cur = registry.phase(id);
        if (cur != p) revert WrongPhase(cur);
    }

    function _requireOffice(uint256 id, uint32 precinctId) internal view {
        uint32 county = registry.countyOfPrecinct(id, precinctId);
        if (county == 0) revert UnknownPrecinct();
        if (registry.officeOf(id, county) != msg.sender) revert NotCountyOffice();
    }

    function _exists(uint256 id) internal view returns (bool) {
        return registry.exists(id);
    }

    /// Same field hash Semaphore.sol applies to message and scope.
    function _hashField(uint256 x) internal pure returns (uint256) {
        return uint256(keccak256(abi.encodePacked(x))) >> 8;
    }

    // ------------------------------------------------------------------
    // Views (public read)
    // ------------------------------------------------------------------

    function ballotCount(uint256 id) external view returns (uint256) {
        return _codes[id].length;
    }

    function codeAt(uint256 id, uint256 index) external view returns (bytes32) {
        return _codes[id][index];
    }

    function precinctOfIndex(uint256 id, uint256 index) external view returns (uint32) {
        return _precinctOfIndex[id][index];
    }

    /// @notice Voter lookup: is my tracking code on the board, and where?
    function lookup(uint256 id, bytes32 code) external view returns (bool found, uint256 globalIndex, uint32 precinctId) {
        uint256 ip1 = _indexPlusOne[id][code];
        if (ip1 == 0) return (false, 0, 0);
        return (true, ip1 - 1, _precinctOfIndex[id][ip1 - 1]);
    }

    function aggregate(uint256 id) external view returns (Ciphertext[] memory) {
        return _aggregate[id];
    }
}
