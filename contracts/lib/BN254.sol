// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title BN254 (alt_bn128) group operations through the EVM precompiles.
/// @notice Used for exponential ElGamal ballots and the proofs around them.
/// The precompiles reject points that are not on the curve, so every point
/// that goes through add() or mul() is also validated.
library BN254 {
    /// Base field modulus.
    uint256 internal constant P = 21888242871839275222246405745257275088696311157297823662689037894645226208583;
    /// Group order (scalar field).
    uint256 internal constant R = 21888242871839275222246405745257275088548364400416034343698204186575808495617;

    struct Point {
        uint256 x;
        uint256 y;
    }

    error InvalidPoint();
    error PrecompileFailed();
    error NotInvertible();

    function generator() internal pure returns (Point memory) {
        return Point(1, 2);
    }

    function infinity() internal pure returns (Point memory) {
        return Point(0, 0);
    }

    function isInfinity(Point memory p) internal pure returns (bool) {
        return p.x == 0 && p.y == 0;
    }

    function eq(Point memory a, Point memory b) internal pure returns (bool) {
        return a.x == b.x && a.y == b.y;
    }

    function add(Point memory a, Point memory b) internal view returns (Point memory out) {
        uint256[4] memory input = [a.x, a.y, b.x, b.y];
        bool ok;
        assembly {
            ok := staticcall(gas(), 0x06, input, 0x80, out, 0x40)
        }
        if (!ok) revert InvalidPoint();
    }

    function mul(Point memory a, uint256 s) internal view returns (Point memory out) {
        uint256[3] memory input = [a.x, a.y, s];
        bool ok;
        assembly {
            ok := staticcall(gas(), 0x07, input, 0x60, out, 0x40)
        }
        if (!ok) revert InvalidPoint();
    }

    function neg(Point memory a) internal pure returns (Point memory) {
        if (isInfinity(a)) return a;
        return Point(a.x, P - (a.y % P));
    }

    function sub(Point memory a, Point memory b) internal view returns (Point memory) {
        return add(a, neg(b));
    }

    /// @dev Reverts unless the point is on the curve (or the point at infinity).
    function validate(Point memory a) internal view {
        add(a, infinity());
    }

    /// @dev Modular inverse mod R using the modexp precompile (Fermat).
    function invR(uint256 a) internal view returns (uint256 out) {
        a = a % R;
        if (a == 0) revert NotInvertible();
        bytes memory input = abi.encode(uint256(32), uint256(32), uint256(32), a, R - 2, R);
        bool ok;
        assembly {
            ok := staticcall(gas(), 0x05, add(input, 0x20), 0xc0, 0x00, 0x20)
            out := mload(0x00)
        }
        if (!ok) revert PrecompileFailed();
    }

    /// @dev Fiat-Shamir challenge: hash reduced into the scalar field.
    function challenge(bytes memory transcript) internal pure returns (uint256) {
        return uint256(keccak256(transcript)) % R;
    }
}
