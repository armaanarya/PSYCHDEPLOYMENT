// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Phase} from "./interfaces/Types.sol";
import {IElectionRegistry, IVoterListRoot} from "./interfaces/IModules.sol";

/// @title Voter-list root
/// @notice Each county keeps its voter roll off-chain. When a voter enrolls,
/// their app makes a random Semaphore identity and the county adds only its
/// commitment to the county's list. This contract stores the Merkle root of
/// that list, never names, ID numbers or SSNs (not even hashed).
///
/// Every update records how many entries were added and removed and a hash of
/// the change log the office already keeps. The roll watcher agent reads these
/// updates to spot bursts, odd-hour changes and counts that do not add up.
contract VoterListRoot is IVoterListRoot {
    struct RootUpdate {
        uint256 root;
        uint8 depth;
        uint64 size;
        uint64 added;
        uint64 removed;
        uint64 timestamp;
        uint64 blockNumber;
        bytes32 changeLogHash;
    }

    /// Semaphore v4 supports trees of depth 1 to 32.
    uint8 public constant MAX_DEPTH = 32;

    IElectionRegistry public immutable registry;
    mapping(uint256 => mapping(uint32 => RootUpdate[])) internal _history;

    event RootPosted(
        uint256 indexed id,
        uint32 indexed countyId,
        uint256 version,
        uint256 root,
        uint8 depth,
        uint64 size,
        uint64 added,
        uint64 removed,
        bytes32 changeLogHash
    );

    error NotCountyOffice();
    error RollsFrozen(Phase current);
    error BadUpdate(string reason);

    constructor(IElectionRegistry registry_) {
        registry = registry_;
    }

    /// @notice Post a new root for a county's list of eligible-voter commitments.
    /// Allowed during Setup and Enrollment; the lists freeze when voting starts.
    /// @param size Number of commitments in the list after this update.
    /// @param added Commitments added since the last update.
    /// @param removed Commitments removed since the last update.
    /// @param changeLogHash Hash of the office's own change log for this update.
    function postRoot(
        uint256 id,
        uint32 countyId,
        uint256 root,
        uint8 depth,
        uint64 size,
        uint64 added,
        uint64 removed,
        bytes32 changeLogHash
    ) external {
        if (registry.officeOf(id, countyId) != msg.sender || msg.sender == address(0)) revert NotCountyOffice();
        Phase p = registry.phase(id);
        if (p != Phase.Setup && p != Phase.Enrollment) revert RollsFrozen(p);
        if (root == 0) revert BadUpdate("zero root");
        if (depth == 0 || depth > MAX_DEPTH) revert BadUpdate("depth");
        if (size > (uint256(1) << depth)) revert BadUpdate("size exceeds tree");

        RootUpdate[] storage h = _history[id][countyId];
        uint64 prevSize = h.length == 0 ? 0 : h[h.length - 1].size;
        if (uint256(prevSize) + added < removed || prevSize + added - removed != size) {
            revert BadUpdate("size does not match added and removed");
        }

        h.push(
            RootUpdate({
                root: root,
                depth: depth,
                size: size,
                added: added,
                removed: removed,
                timestamp: uint64(block.timestamp),
                blockNumber: uint64(block.number),
                changeLogHash: changeLogHash
            })
        );
        emit RootPosted(id, countyId, h.length - 1, root, depth, size, added, removed, changeLogHash);
    }

    function hasRoot(uint256 id, uint32 countyId) external view returns (bool) {
        return _history[id][countyId].length != 0;
    }

    function currentRoot(uint256 id, uint32 countyId) external view returns (uint256 root, uint8 depth, uint64 size) {
        RootUpdate[] storage h = _history[id][countyId];
        if (h.length == 0) return (0, 0, 0);
        RootUpdate storage u = h[h.length - 1];
        return (u.root, u.depth, u.size);
    }

    function historyLength(uint256 id, uint32 countyId) external view returns (uint256) {
        return _history[id][countyId].length;
    }

    function updateAt(uint256 id, uint32 countyId, uint256 version) external view returns (RootUpdate memory) {
        return _history[id][countyId][version];
    }

    /// @notice Total eligible voters across all counties: the ceiling for ballots.
    function totalEligible(uint256 id) external view returns (uint256 total) {
        uint256 n = registry.countyCount(id);
        for (uint256 i = 0; i < n; i++) {
            RootUpdate[] storage h = _history[id][registry.countyAt(id, i)];
            if (h.length != 0) total += h[h.length - 1].size;
        }
    }
}
