// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {BN254} from "./BN254.sol";

/// @title Sigma-protocol verifiers (non-interactive, Fiat-Shamir with keccak256).
/// @notice Textbook proofs, the same kind ElectionGuard uses, checked with the
/// BN254 precompiles. The JS prover in lib/crypto.js builds the same transcripts.
library Proofs {
    using BN254 for BN254.Point;

    /// Schnorr proof of knowledge of x where X = x*G.
    /// Prover: pick w, T = w*G, c = H(ctx, X, T), z = w + c*x.
    struct Schnorr {
        BN254.Point t;
        uint256 z;
    }

    /// Chaum-Pedersen proof that log_G(H) == log_A(D).
    /// Prover: pick w, T1 = w*G, T2 = w*A, c = H(ctx, H, A, D, T1, T2), z = w + c*s.
    struct ChaumPedersen {
        BN254.Point t1;
        BN254.Point t2;
        uint256 z;
    }

    function verifySchnorr(bytes32 ctx, BN254.Point memory x, Schnorr memory p) internal view returns (bool) {
        if (p.z >= BN254.R) return false;
        uint256 c = BN254.challenge(abi.encode(ctx, x, p.t));
        BN254.Point memory lhs = BN254.generator().mul(p.z);
        BN254.Point memory rhs = p.t.add(x.mul(c));
        return lhs.eq(rhs);
    }

    function verifyChaumPedersen(
        bytes32 ctx,
        BN254.Point memory h,
        BN254.Point memory a,
        BN254.Point memory d,
        ChaumPedersen memory p
    ) internal view returns (bool) {
        if (p.z >= BN254.R) return false;
        uint256 c = BN254.challenge(abi.encode(ctx, h, a, d, p.t1, p.t2));
        if (!BN254.generator().mul(p.z).eq(p.t1.add(h.mul(c)))) return false;
        return a.mul(p.z).eq(p.t2.add(d.mul(c)));
    }
}
