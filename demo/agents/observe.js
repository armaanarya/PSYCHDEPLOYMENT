// Builds the observation that every check reads. It uses only public data:
// what is on the chain, plus tracking codes that voters chose to report.
// Codes reveal nothing about how anyone voted, and no check ever sees a ballot.

/** Convert an ethers Result for Ciphertext[] into plain {a:{x,y}, b:{x,y}} objects. */
function plainSelections(sel) {
  return sel.map((c) => ({ a: { x: c.a.x, y: c.a.y }, b: { x: c.b.x, y: c.b.y } }));
}

async function observe({ registry, board, electionId, receiptReports, fromBlock = 0 }) {
  const id = electionId;
  const posted = await board.queryFilter(board.filters.BallotPosted(id), fromBlock);
  const checkinEvents = await board.queryFilter(board.filters.CheckinsPosted(id), fromBlock);

  const precinctIds = new Set();
  for (const e of posted) precinctIds.add(Number(e.args.precinctId));
  for (const e of checkinEvents) precinctIds.add(Number(e.args.precinctId));
  for (const r of receiptReports) precinctIds.add(Number(r.precinct));

  const precincts = [];
  for (const p of [...precinctIds].sort((a, b) => a - b)) {
    const st = await board.precinctState(id, p);
    const records = posted
      .filter((e) => Number(e.args.precinctId) === p)
      .sort((a, b) => Number(a.args.precinctIndex) - Number(b.args.precinctIndex))
      .map((e) => ({
        code: e.args.trackingCode,
        precinctIndex: Number(e.args.precinctIndex),
        selections: plainSelections(e.args.selections),
        validityProof: e.args.validityProof,
      }));
    precincts.push({
      id: p,
      county: Number(await registry.countyOfPrecinct(id, p)),
      checkins: Number(st.checkins),
      checkinsPosted: st.checkinsPosted,
      posted: Number(st.posted),
      head: st.head,
      records,
    });
  }
  return { electionId: Number(id), precincts, receiptReports };
}

module.exports = { observe };
