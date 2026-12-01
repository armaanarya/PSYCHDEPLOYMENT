// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

// Pull Semaphore's audited Groth16 verifier into the build so tests and the
// deploy script can deploy it. We reuse it rather than write our own.
import {SemaphoreVerifier} from "@semaphore-protocol/contracts/base/SemaphoreVerifier.sol";
