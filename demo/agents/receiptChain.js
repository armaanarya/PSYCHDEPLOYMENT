// Placeholder check 2, built differently from check 1. It never looks at
// check-ins. It recomputes each precinct's tracking-code chain from the posted
// ciphertexts and matches the codes voters reported from their receipts.
const C = require("../../lib/crypto");
const { ZeroHash } = require("ethers");

module.exports = {
  id: "receipt-chain",
  name: "Receipt and chain recomputation",
  builtAs: "independent hash-chain recomputation",
  run(obs) {
    const findings = [];
    for (const p of obs.precincts) {
      // 1. Recompute the chain. A mismatch means the board's own record is inconsistent.
      let head = ZeroHash;
      for (const r of p.records) {
        head = C.trackingCode(obs.electionId, p.id, head, r.selections, r.validityProof);
        if (head !== r.code) {
          findings.push({ precinct: p.id, kind: "chain-broken", detail: `record ${r.precinctIndex} does not hash to its code` });
          break;
        }
      }
      if (p.records.length && head !== p.head) {
        findings.push({ precinct: p.id, kind: "chain-broken", detail: "recomputed head differs from the board's head" });
      }

      // 2. Match voter receipts against posted codes.
      const postedCodes = new Set(p.records.map((r) => r.code));
      const receipts = obs.receiptReports.filter((r) => Number(r.precinct) === p.id).map((r) => r.code);
      const receiptSet = new Set(receipts);
      const missing = receipts.filter((c) => !postedCodes.has(c));
      const unreceipted = p.records.filter((r) => !receiptSet.has(r.code));

      if (missing.length > 0) {
        const firstBad = receipts.findIndex((c) => !postedCodes.has(c));
        findings.push({
          precinct: p.id,
          kind: "missing-ballots",
          detail: `${missing.length} voter receipt(s) not on the board, starting at receipt #${firstBad + 1}`,
        });
      }
      // Records with no receipt beyond what a broken chain explains are extra ballots.
      if (unreceipted.length > missing.length) {
        findings.push({
          precinct: p.id,
          kind: "excess-ballots",
          detail: `${unreceipted.length - missing.length} posted record(s) match no voter receipt`,
        });
      }
    }
    return findings;
  },
};
