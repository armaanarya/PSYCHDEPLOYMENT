// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {BN254} from "../lib/BN254.sol";
import {Phase, Mode, AuditOutcome, Ciphertext} from "./Types.sol";

interface IElectionRegistry {
    function exists(uint256 id) external view returns (bool);
    function phase(uint256 id) external view returns (Phase);
    function mode(uint256 id) external view returns (Mode);
    function numCandidates(uint256 id) external view returns (uint8);
    function threshold(uint256 id) external view returns (uint8);
    function trusteeIndexOf(uint256 id, address who) external view returns (uint8);
    function trusteePublicShare(uint256 id, uint8 index) external view returns (BN254.Point memory);
    function electionKey(uint256 id) external view returns (BN254.Point memory);
    function officeOf(uint256 id, uint32 countyId) external view returns (address);
    function countyOfPrecinct(uint256 id, uint32 precinctId) external view returns (uint32);
    function countyCount(uint256 id) external view returns (uint256);
    function countyAt(uint256 id, uint256 i) external view returns (uint32);
    function precinctCount(uint256 id) external view returns (uint256);
    function isBoardMember(uint256 id, address who) external view returns (bool);
    function isElectionAdmin(address who) external view returns (bool);
}

interface IVoterListRoot {
    function hasRoot(uint256 id, uint32 countyId) external view returns (bool);
    function currentRoot(uint256 id, uint32 countyId) external view returns (uint256 root, uint8 depth, uint64 size);
}

interface IBallotBoard {
    function ballotCount(uint256 id) external view returns (uint256);
    function closedPrecinctCount(uint256 id) external view returns (uint256);
    function aggregate(uint256 id) external view returns (Ciphertext[] memory);
    function codeAt(uint256 id, uint256 index) external view returns (bytes32);
    function precinctOfIndex(uint256 id, uint256 index) external view returns (uint32);
}

interface ITallyVerifier {
    function isFinalized(uint256 id) external view returns (bool);
}

interface IAuditSeed {
    function outcome(uint256 id) external view returns (AuditOutcome);
}
