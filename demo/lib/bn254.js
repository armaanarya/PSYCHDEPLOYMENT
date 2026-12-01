// Minimal BN254 math for re-checking the tally in the browser.
// Written separately from the contracts and from lib/crypto.js on purpose:
// a second, independent implementation is the point of "anyone can recheck".
(function () {
  const P = 21888242871839275222246405745257275088696311157297823662689037894645226208583n;
  const R = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
  const mod = (a, m = P) => ((a % m) + m) % m;

  function inv(a, m = P) {
    let [t, nt, r, nr] = [0n, 1n, m, mod(a, m)];
    while (nr) {
      const q = r / nr;
      [t, nt] = [nt, t - q * nt];
      [r, nr] = [nr, r - q * nr];
    }
    return mod(t, m);
  }

  // Points are {x, y} BigInts; null is the point at infinity (0, 0 on-chain).
  const pt = (x, y) => {
    x = BigInt(x);
    y = BigInt(y);
    return x === 0n && y === 0n ? null : { x, y };
  };

  function dbl(p) {
    if (!p || p.y === 0n) return null;
    const l = mod(3n * p.x * p.x * inv(2n * p.y));
    const x = mod(l * l - 2n * p.x);
    return { x, y: mod(l * (p.x - x) - p.y) };
  }

  function add(p, q) {
    if (!p) return q;
    if (!q) return p;
    if (p.x === q.x) return mod(p.y + q.y) === 0n ? null : dbl(p);
    const l = mod((q.y - p.y) * inv(q.x - p.x));
    const x = mod(l * l - p.x - q.x);
    return { x, y: mod(l * (p.x - x) - p.y) };
  }

  const neg = (p) => (p ? { x: p.x, y: mod(-p.y) } : null);

  function mul(p, k) {
    k = mod(BigInt(k), R);
    let out = null;
    let a = p;
    while (k > 0n) {
      if (k & 1n) out = add(out, a);
      a = dbl(a);
      k >>= 1n;
    }
    return out;
  }

  const eq = (p, q) => (!p || !q ? p === q : p.x === q.x && p.y === q.y);
  const G = { x: 1n, y: 2n };

  // Lagrange coefficients at 0 for trustee indices xs, mod the group order.
  const lagrange = (xs) =>
    xs.map((i) =>
      xs.reduce((acc, j) => (j === i ? acc : mod(acc * BigInt(j) * inv(mod(BigInt(j) - BigInt(i), R), R), R)), 1n)
    );

  window.BN254 = { P, R, G, pt, add, neg, mul, eq, lagrange };
})();
