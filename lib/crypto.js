// Off-chain side of the protocol's cryptography: trustee key generation,
// ballot encryption, decryption shares and the proofs the contracts check.
// Transcripts are hashed exactly as the Solidity verifiers hash them.
const { bn254 } = require("@noble/curves/bn254");
const { randomBytes } = require("crypto");
const { AbiCoder, keccak256, toUtf8Bytes } = require("ethers");

const coder = AbiCoder.defaultAbiCoder();
const Point = bn254.G1.ProjectivePoint;
const R = bn254.fields.Fr.ORDER;
const G = Point.BASE;

const mod = (a, m = R) => ((a % m) + m) % m;

function randScalar() {
  let x = 0n;
  while (x === 0n) x = mod(BigInt("0x" + randomBytes(48).toString("hex")));
  return x;
}

function mul(P, s) {
  s = mod(s);
  return s === 0n ? Point.ZERO : P.multiply(s);
}

/** Projective point -> {x, y} as the contracts expect. Infinity is (0, 0). */
function toSol(P) {
  if (P.equals(Point.ZERO)) return { x: 0n, y: 0n };
  const a = P.toAffine();
  return { x: a.x, y: a.y };
}

function fromSol(p) {
  const x = BigInt(p.x ?? p[0]);
  const y = BigInt(p.y ?? p[1]);
  if (x === 0n && y === 0n) return Point.ZERO;
  return Point.fromAffine({ x, y });
}

const ptTypes = ["uint256", "uint256"];
const ptVals = (P) => {
  const p = toSol(P);
  return [p.x, p.y];
};

function challenge(types, values) {
  return mod(BigInt(keccak256(coder.encode(types, values))));
}

// ---- Schnorr proof of knowledge: X = x*G ----

function schnorrProve(ctx, x) {
  const X = mul(G, x);
  const w = randScalar();
  const T = mul(G, w);
  const c = challenge(["bytes32", ...ptTypes, ...ptTypes], [ctx, ...ptVals(X), ...ptVals(T)]);
  return { t: toSol(T), z: mod(w + c * x) };
}

// ---- Chaum-Pedersen: log_G(h) == log_A(d) ----

function chaumPedersenProve(ctx, s, A) {
  const h = mul(G, s);
  const d = mul(A, s);
  const w = randScalar();
  const t1 = mul(G, w);
  const t2 = mul(A, w);
  const c = challenge(
    ["bytes32", ...ptTypes, ...ptTypes, ...ptTypes, ...ptTypes, ...ptTypes],
    [ctx, ...ptVals(h), ...ptVals(A), ...ptVals(d), ...ptVals(t1), ...ptVals(t2)]
  );
  return { d, proof: { t1: toSol(t1), t2: toSol(t2), z: mod(w + c * s) } };
}

function chaumPedersenVerify(ctx, h, A, d, proof) {
  const t1 = fromSol(proof.t1);
  const t2 = fromSol(proof.t2);
  const z = BigInt(proof.z);
  const c = challenge(
    ["bytes32", ...ptTypes, ...ptTypes, ...ptTypes, ...ptTypes, ...ptTypes],
    [ctx, ...ptVals(h), ...ptVals(A), ...ptVals(d), ...ptVals(t1), ...ptVals(t2)]
  );
  return mul(G, z).equals(t1.add(mul(h, c))) && mul(A, z).equals(t2.add(mul(d, c)));
}

// ---- Trustee key generation (Pedersen DKG, Feldman commitments) ----

/** One trustee's dealing: a random polynomial of degree k-1. */
function dealPolynomial(k) {
  const coeffs = Array.from({ length: k }, randScalar);
  return { coeffs, commitments: coeffs.map((a) => mul(G, a)) };
}

function evalPoly(coeffs, x) {
  let acc = 0n;
  let pow = 1n;
  for (const a of coeffs) {
    acc = mod(acc + a * pow);
    pow = mod(pow * BigInt(x));
  }
  return acc;
}

/** Trustee i checks a received share against the dealer's commitments. */
function verifyDealtShare(share, commitments, i) {
  let rhs = Point.ZERO;
  let pow = 1n;
  for (const C of commitments) {
    rhs = rhs.add(mul(C, pow));
    pow = mod(pow * BigInt(i));
  }
  return mul(G, share).equals(rhs);
}

function lagrangeAtZero(indices) {
  return indices.map((i) =>
    indices.reduce((acc, j) => {
      if (j === i) return acc;
      const num = BigInt(j);
      const den = mod(BigInt(j) - BigInt(i));
      return mod(acc * num * modInv(den));
    }, 1n)
  );
}

function modInv(a, m = R) {
  let [t, newT, r, newR] = [0n, 1n, m, mod(a, m)];
  while (newR !== 0n) {
    const q = r / newR;
    [t, newT] = [newT, t - q * newT];
    [r, newR] = [newR, r - q * newR];
  }
  if (r !== 1n) throw new Error("not invertible");
  return mod(t, m);
}

// ---- Exponential ElGamal ----

function encrypt(K, m, r = randScalar()) {
  return { a: mul(G, r), b: mul(G, BigInt(m)).add(mul(K, r)), r };
}

/** One-hot ballot: 1 for the chosen candidate, 0 elsewhere. choice = -1 is a blank. */
function encryptBallot(K, choice, numCandidates) {
  return Array.from({ length: numCandidates }, (_, j) => encrypt(K, j === choice ? 1 : 0));
}

function ciphertextToSol(ct) {
  return { a: toSol(ct.a), b: toSol(ct.b) };
}

/** Small discrete log: find t with t*G == M, for t in [0, max]. */
function discreteLog(M, max) {
  let acc = Point.ZERO;
  for (let t = 0; t <= max; t++) {
    if (acc.equals(M)) return t;
    acc = acc.add(G);
  }
  throw new Error("count not found below " + max);
}

// ---- Tracking codes (same hash as BallotBoard._append) ----

const TRACKING_TAG = keccak256(toUtf8Bytes("NVP.track.v1"));
const CT_TUPLE = "tuple(tuple(uint256 x,uint256 y) a,tuple(uint256 x,uint256 y) b)[]";

function trackingCode(electionId, precinctId, prevHead, selectionsSol, validityProof = "0x") {
  return keccak256(
    coder.encode(
      ["bytes32", "uint256", "uint32", "bytes32", CT_TUPLE, "bytes32"],
      [TRACKING_TAG, electionId, precinctId, prevHead, selectionsSol, keccak256(validityProof)]
    )
  );
}

/** Semaphore message for a pilot ballot (same as BallotBoard.ballotDigest). */
function ballotDigest(electionId, precinctId, selectionsSol, validityProof = "0x") {
  return BigInt(
    keccak256(
      coder.encode(["uint256", "uint32", CT_TUPLE, "bytes32"], [electionId, precinctId, selectionsSol, keccak256(validityProof)])
    )
  );
}

/** Audit sample: ballot index for sample number k (same as AuditSeed.sampledIndex). */
function sampledIndex(seed, k, ballots) {
  return Number(BigInt(keccak256(coder.encode(["bytes32", "uint256"], [seed, k]))) % BigInt(ballots));
}

function seedCommitment(secret, member, electionId) {
  return keccak256(coder.encode(["bytes32", "address", "uint256"], [secret, member, electionId]));
}

module.exports = {
  Point,
  G,
  R,
  mod,
  mul,
  randScalar,
  toSol,
  fromSol,
  schnorrProve,
  chaumPedersenProve,
  chaumPedersenVerify,
  dealPolynomial,
  evalPoly,
  verifyDealtShare,
  lagrangeAtZero,
  modInv,
  encrypt,
  encryptBallot,
  ciphertextToSol,
  discreteLog,
  trackingCode,
  ballotDigest,
  sampledIndex,
  seedCommitment,
  TRACKING_TAG,
};
