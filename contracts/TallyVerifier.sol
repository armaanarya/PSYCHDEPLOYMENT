// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {BN254} from "./lib/BN254.sol";
import {Proofs} from "./lib/Proofs.sol";
import {Phase, Ciphertext} from "./interfaces/Types.sol";
import {IElectionRegistry, IBallotBoard, ITallyVerifier} from "./interfaces/IModules.sol";

/// @title Tally verifier
/// @notice Trustees decrypt only the total, never a single ballot, and the
/// contract checks the math before it accepts a result.
///
/// 1. The ballot board already holds the homomorphic sum (A_j, B_j) of every
///    ciphertext for each candidate j.
/// 2. Each trustee i posts D_ij = s_i * A_j with a Chaum-Pedersen proof that
///    it used the same secret s_i behind its public share h_i = s_i * G.
/// 3. Once k trustees have posted, anyone submits the counts t_j. The contract
///    combines the shares with Lagrange coefficients, gets s * A_j, and checks
///    B_j - s * A_j == t_j * G for every candidate.
///
/// What this does not check: that each ballot encrypts a single 0-or-1 choice.
/// Those validity proofs are published on the ballot board and re-verified by
/// the proof auditor agent and anyone else, with separately written code.
contract TallyVerifier is ITallyVerifier {
    using BN254 for BN254.Point;

    IElectionRegistry public immutable registry;
    IBallotBoard public immutable ballotBoard;

    mapping(uint256 => mapping(uint8 => BN254.Point[])) internal _shares;
    mapping(uint256 => uint8[]) internal _submitted;
    mapping(uint256 => uint256[]) internal _result;
    mapping(uint256 => bool) public isFinalized;
    mapping(uint256 => uint256) public ballotsCounted;

    event DecryptionSharePosted(uint256 indexed id, uint8 indexed trusteeIndex, BN254.Point[] shares);
    event TallyFinalized(uint256 indexed id, uint256[] counts, uint8[] trusteesUsed, uint256 ballots);

    error WrongPhase(Phase current);
    error NotTrustee();
    error AlreadyPosted();
    error BadShare(string reason);
    error NotEnoughShares();
    error AlreadyFinalized();
    error CountMismatch(uint256 candidate);
    error TooManyVotes();

    constructor(IElectionRegistry registry_, IBallotBoard board_) {
        registry = registry_;
        ballotBoard = board_;
    }

    function shareContext(uint256 id, uint8 trusteeIndex, uint256 candidate) public view returns (bytes32) {
        return keccak256(abi.encode("NVP.decrypt.v1", block.chainid, address(this), id, trusteeIndex, candidate));
    }

    function postDecryptionShare(uint256 id, BN254.Point[] calldata d, Proofs.ChaumPedersen[] calldata proofs)
        external
    {
        Phase p = registry.phase(id);
        if (p != Phase.Tally) revert WrongPhase(p);
        if (isFinalized[id]) revert AlreadyFinalized();
        uint8 idx = registry.trusteeIndexOf(id, msg.sender);
        if (idx == 0) revert NotTrustee();
        if (_shares[id][idx].length != 0) revert AlreadyPosted();

        Ciphertext[] memory agg = _aggregate(id);
        if (d.length != agg.length || proofs.length != agg.length) revert BadShare("length");

        BN254.Point memory h = registry.trusteePublicShare(id, idx);
        for (uint256 j = 0; j < agg.length; j++) {
            if (!Proofs.verifyChaumPedersen(shareContext(id, idx, j), h, agg[j].a, d[j], proofs[j])) {
                revert BadShare("proof failed");
            }
            _shares[id][idx].push(d[j]);
        }
        _submitted[id].push(idx);
        emit DecryptionSharePosted(id, idx, d);
    }

    /// @notice Anyone may finalize once k valid shares are in. The counts are
    /// found off-chain (a small discrete log); the contract only checks them.
    function finalize(uint256 id, uint256[] calldata counts) external {
        Phase p = registry.phase(id);
        if (p != Phase.Tally) revert WrongPhase(p);
        if (isFinalized[id]) revert AlreadyFinalized();

        uint8 k = registry.threshold(id);
        uint8[] storage submitted = _submitted[id];
        if (submitted.length < k) revert NotEnoughShares();

        Ciphertext[] memory agg = _aggregate(id);
        if (counts.length != agg.length) revert CountMismatch(type(uint256).max);

        // Use the first k trustees who posted.
        uint8[] memory used = new uint8[](k);
        for (uint256 i = 0; i < k; i++) used[i] = submitted[i];
        uint256[] memory lambda = _lagrangeAtZero(used);

        uint256 ballots = ballotBoard.ballotCount(id);
        uint256 total;
        for (uint256 j = 0; j < agg.length; j++) {
            BN254.Point memory sA = BN254.infinity();
            for (uint256 i = 0; i < k; i++) {
                sA = sA.add(_shares[id][used[i]][j].mul(lambda[i]));
            }
            BN254.Point memory m = agg[j].b.sub(sA);
            if (counts[j] > ballots) revert CountMismatch(j);
            if (!m.eq(BN254.generator().mul(counts[j]))) revert CountMismatch(j);
            total += counts[j];
        }
        // One selection per ballot at most (undervotes allowed).
        if (total > ballots) revert TooManyVotes();

        isFinalized[id] = true;
        ballotsCounted[id] = ballots;
        _result[id] = counts;
        emit TallyFinalized(id, counts, used, ballots);
    }

    /// lambda_i = prod_{j != i} x_j / (x_j - x_i)  (mod R), evaluated at 0.
    function _lagrangeAtZero(uint8[] memory xs) internal view returns (uint256[] memory l) {
        l = new uint256[](xs.length);
        for (uint256 i = 0; i < xs.length; i++) {
            uint256 num = 1;
            uint256 den = 1;
            for (uint256 j = 0; j < xs.length; j++) {
                if (i == j) continue;
                num = mulmod(num, xs[j], BN254.R);
                den = mulmod(den, (uint256(xs[j]) + BN254.R - xs[i]) % BN254.R, BN254.R);
            }
            l[i] = mulmod(num, BN254.invR(den), BN254.R);
        }
    }

    function _aggregate(uint256 id) internal view returns (Ciphertext[] memory agg) {
        agg = ballotBoard.aggregate(id);
        // No ballots posted: the sum of nothing is the point at infinity.
        if (agg.length == 0) agg = new Ciphertext[](registry.numCandidates(id));
    }

    // ---- views ----

    function result(uint256 id) external view returns (uint256[] memory) {
        return _result[id];
    }

    function submittedTrustees(uint256 id) external view returns (uint8[] memory) {
        return _submitted[id];
    }

    function shareOf(uint256 id, uint8 trusteeIndex) external view returns (BN254.Point[] memory) {
        return _shares[id][trusteeIndex];
    }
}
