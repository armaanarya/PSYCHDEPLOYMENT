// Placeholder check 1, rule-based. Compares ballots posted with poll-book
// check-ins in each precinct. Sources: BallotBoard counts and CheckinsPosted.
module.exports = {
  id: "count-rules",
  name: "Posted vs check-ins",
  builtAs: "rule-based count comparison",
  run(obs) {
    const findings = [];
    for (const p of obs.precincts) {
      if (!p.checkinsPosted) continue;
      if (p.posted > p.checkins) {
        findings.push({
          precinct: p.id,
          kind: "excess-ballots",
          detail: `${p.posted} ballots posted but only ${p.checkins} voters checked in`,
        });
      } else if (p.posted < p.checkins) {
        findings.push({
          precinct: p.id,
          kind: "missing-ballots",
          detail: `${p.checkins} voters checked in but only ${p.posted} ballots posted`,
        });
      }
    }
    return findings;
  },
};
