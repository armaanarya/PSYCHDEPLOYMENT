// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {BN254} from "../lib/BN254.sol";

/// Phases follow the full protocol flow in the architecture doc, in order.
/// Setup: ballots, precincts, trustee key. Enrollment: voter-list roots.
/// Voting: paper on Election Day (nothing posted in Official mode).
/// Posting: offices post encrypted records. Tally: trustees decrypt the total.
/// Audit: public seed picks the paper sample. Certified: humans signed off.
enum Phase {
    Setup,
    Enrollment,
    Voting,
    Posting,
    Tally,
    Audit,
    Certified
}

/// Official: paper ballots are the record, offices post scans after polls close.
/// Pilot: low-stakes only (ASB, YBA). Voters post their own encrypted ballot with
/// a Semaphore zero-knowledge proof of eligibility.
enum Mode {
    Official,
    Pilot
}

enum AuditOutcome {
    None,
    RiskLimitMet,
    FullHandCount,
    /// Pilot elections have no paper to audit; the ledger checks still apply.
    PilotNoPaper
}

/// Exponential ElGamal ciphertext: a = r*G, b = m*G + r*K, K = election key.
struct Ciphertext {
    BN254.Point a;
    BN254.Point b;
}

/// One ciphertext per candidate (1 = selected, 0 = not). The validity proof
/// shows each selection is 0 or 1 and at most one is 1. It is published for
/// the proof auditor and anyone else to check off-chain.
struct EncryptedBallot {
    Ciphertext[] selections;
    bytes validityProof;
}
