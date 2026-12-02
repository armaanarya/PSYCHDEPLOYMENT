// Election verification demo page.
// Reads the public chain only. Data that only a simulation can know (who voted
// what on paper, the planted attack, voter receipts, the checks' report) comes
// from the simulation log and is labeled that way on the page.
"use strict";

const PHASES = [
  { name: "Setup", who: "State office and trustees", what: "The state office creates the election and its precincts. Three trustees build the election key together, so no single person ever holds it." },
  { name: "Enrollment", who: "County offices", what: "Each county posts a fingerprint (Merkle root) of its voter list. No names, ID numbers or SSNs go on-chain." },
  { name: "Voting", who: "Voters", what: "Voters mark paper ballots. The scanner encrypts each one offline and prints a tracking code. Nothing goes on-chain." },
  { name: "Posting", who: "County offices", what: "After polls close, offices post the encrypted records and their poll-book check-in counts." },
  { name: "Tally", who: "Trustees", what: "Two of three trustees decrypt only the total. The contract checks the math before it accepts the result." },
  { name: "Audit", who: "Board and county offices", what: "The board's revealed secrets make a public random seed. It picks which paper ballots get compared with their records." },
  { name: "Certified", who: "Board and state office", what: "The bipartisan board signs the report, which lists every flag and its decision. Then the state certifies." },
];
const OUTCOMES = ["Not closed", "Risk limit met", "Full hand count", "Pilot, no paper"];
const KIND_LABEL = { "missing-ballots": "Ballots missing", "excess-ballots": "Extra ballots", "chain-broken": "Tracking-code chain broken" };
const TRACKING_TAG = ethers.keccak256(ethers.toUtf8Bytes("NVP.track.v1"));
const CT = "tuple(tuple(uint256 x,uint256 y) a,tuple(uint256 x,uint256 y) b)[]";

const ABI = {
  ElectionRegistry: [
    "function electionCount() view returns (uint256)",
    "function electionInfo(uint256) view returns (tuple(string name, bytes32 ballotStyleHash, uint8 mode, uint8 phase, uint8 numCandidates, uint8 threshold, uint8 trusteeCount, uint8 commitmentsPosted, uint8 boardQuorum, bool keyReady, uint64 createdAt, bytes32 certifiedReport, tuple(uint256 x, uint256 y) electionKey))",
    "function trustees(uint256) view returns (address[])",
    "function board(uint256) view returns (address[])",
    "event ElectionCreated(uint256 indexed id, string name, uint8 mode, uint8 numCandidates, bytes32 ballotStyleHash)",
    "event CountyAdded(uint256 indexed id, uint32 indexed countyId, address office)",
    "event PrecinctAdded(uint256 indexed id, uint32 indexed precinctId, uint32 indexed countyId)",
    "event KeyCommitmentPosted(uint256 indexed id, uint8 indexed trusteeIndex, tuple(uint256 x, uint256 y)[] commitments)",
    "event ElectionKeyReady(uint256 indexed id, tuple(uint256 x, uint256 y) electionKey)",
    "event PhaseAdvanced(uint256 indexed id, uint8 from, uint8 to, uint256 timestamp)",
    "event CertificationApproved(uint256 indexed id, address indexed boardMember, bytes32 reportHash)",
    "event Certified(uint256 indexed id, bytes32 reportHash, uint8 auditOutcome)",
  ],
  VoterListRoot: [
    "event RootPosted(uint256 indexed id, uint32 indexed countyId, uint256 version, uint256 root, uint8 depth, uint64 size, uint64 added, uint64 removed, bytes32 changeLogHash)",
  ],
  BallotBoard: [
    "function ballotCount(uint256) view returns (uint256)",
    "function precinctState(uint256,uint32) view returns (bytes32 head, uint64 posted, uint64 checkins, bool checkinsPosted, bool closed)",
    "function lookup(uint256,bytes32) view returns (bool found, uint256 globalIndex, uint32 precinctId)",
    "function aggregate(uint256) view returns (" + CT + ")",
    `event BallotPosted(uint256 indexed id, uint32 indexed precinctId, bytes32 indexed trackingCode, uint256 globalIndex, uint256 precinctIndex, ${CT} selections, bytes validityProof)`,
    "event BatchPosted(uint256 indexed id, uint32 indexed precinctId, uint256 count, bytes32 newHead)",
    "event PilotBallotCast(uint256 indexed id, uint32 indexed precinctId, uint256 nullifier, bytes32 trackingCode)",
    "event CheckinsPosted(uint256 indexed id, uint32 indexed precinctId, uint64 count, uint64 previous, bool correction)",
    "event PrecinctClosed(uint256 indexed id, uint32 indexed precinctId, uint64 ballots, uint64 checkins, bytes32 head)",
  ],
  TallyVerifier: [
    "function isFinalized(uint256) view returns (bool)",
    "function result(uint256) view returns (uint256[])",
    "event DecryptionSharePosted(uint256 indexed id, uint8 indexed trusteeIndex, tuple(uint256 x, uint256 y)[] shares)",
    "event TallyFinalized(uint256 indexed id, uint256[] counts, uint8[] trusteesUsed, uint256 ballots)",
  ],
  AuditSeed: [
    "function seed(uint256) view returns (bytes32)",
    "function ballotsAtSeed(uint256) view returns (uint256)",
    "function plan(uint256) view returns (uint32 sampleSize, uint16 riskLimitBps, bool set)",
    "function outcome(uint256) view returns (uint8)",
    "event SeedCommitted(uint256 indexed id, address indexed member, bytes32 commitment)",
    "event SeedRevealed(uint256 indexed id, address indexed member, bytes32 secret)",
    "event SeedFinalized(uint256 indexed id, bytes32 seed, uint256 contributors, uint256 ballots)",
    "event PlanSet(uint256 indexed id, uint32 sampleSize, uint16 riskLimitBps, bool escalation)",
    "event ComparisonRecorded(uint256 indexed id, uint256 indexed sampleNumber, uint256 ballotIndex, bytes32 trackingCode, int8 discrepancy, bytes32 evidenceHash)",
    "event AuditClosed(uint256 indexed id, uint8 outcome, bytes32 reportHash)",
  ],
};
const CONTRACT_ROLE = {
  ElectionRegistry: "Elections, counties, precincts, trustee key, phases, certification",
  VoterListRoot: "Fingerprints of each county's voter list",
  BallotBoard: "Encrypted ballots, tracking codes, check-ins",
  TallyVerifier: "Trustee decryption shares and the checked result",
  AuditSeed: "Public random seed, audit sample and paper comparisons",
  SemaphoreVerifier: "Zero-knowledge proof checker, reused from Semaphore (pilot mode only)",
};

// ---------------------------------------------------------------- helpers
const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const short = (h, a = 8, b = 6) => (h && h.length > a + b + 3 ? `${h.slice(0, a)}...${h.slice(-b)}` : h || "");
const fmt = (n) => Number(n).toLocaleString();
const plural = (n, one, many = one + "s") => `${fmt(n)} ${Number(n) === 1 ? one : many}`;
const status = (kind, text) => `<span class="status ${kind}">${esc(text)}</span>`;
const sourceTag = (what) => `<span class="source">${what === "chain" ? "Source: public chain" : what === "both" ? "Source: chain and simulation log" : "Source: simulation log"}</span>`;
const time = (ts) => (ts ? new Date(Number(ts) * 1000).toLocaleTimeString([], { hour: "numeric", minute: "2-digit", second: "2-digit" }) : "");

const S = {}; // page state

function explorerLink(kind, value, label) {
  const ex = S.net.explorer;
  const text = esc(label || short(value));
  return ex ? `<a class="mono" href="${ex}/${kind}/${value}" target="_blank" rel="noopener">${text}</a>` : `<span class="mono">${text}</span>`;
}

function copyBtn(value) {
  return `<button class="copy" type="button" data-copy="${esc(value)}" aria-label="Copy ${esc(short(value))}">Copy</button>`;
}

// ---------------------------------------------------------------- loading
async function getLogsChunked(address, fromBlock, toBlock) {
  const step = S.net.logChunk || 0;
  if (!step) return S.provider.getLogs({ address, fromBlock, toBlock });
  const out = [];
  for (let start = fromBlock; start <= toBlock; start += step) {
    const end = Math.min(toBlock, start + step - 1);
    out.push(...(await S.provider.getLogs({ address, fromBlock: start, toBlock: end })));
  }
  return out;
}

async function load() {
  const key = new URLSearchParams(location.search).get("network") || "localhost";
  S.netKey = window.NVP_NETWORKS[key] ? key : "localhost";
  S.net = window.NVP_NETWORKS[S.netKey];
  renderNetworkPicker();

  const dep = await fetch(S.net.deployment, { cache: "no-store" }).then((r) => (r.ok ? r.json() : null)).catch(() => null);
  if (!dep) return renderNotDeployed();
  S.dep = dep;
  S.log = await fetch(S.net.simulationLog, { cache: "no-store" }).then((r) => (r.ok ? r.json() : null)).catch(() => null);
  if (S.log && S.log.contracts && S.log.contracts.ElectionRegistry !== dep.contracts.ElectionRegistry) S.log = null; // stale log from another run

  S.provider = new ethers.JsonRpcProvider(S.net.rpc, undefined, { staticNetwork: true });
  try {
    S.head = await S.provider.getBlockNumber();
  } catch (e) {
    return renderOffline();
  }
  S.c = {};
  S.iface = {};
  for (const [name, abi] of Object.entries(ABI)) {
    S.iface[name] = new ethers.Interface(abi);
    S.c[name] = new ethers.Contract(dep.contracts[name], abi, S.provider);
  }

  const qId = new URLSearchParams(location.search).get("election");
  S.id = BigInt(qId || (await S.c.ElectionRegistry.electionCount()));
  if (S.id === 0n) return renderEmpty("No election yet", "The contracts are deployed, but no election has been created. Run the simulation to create one.");
  S.info = await S.c.ElectionRegistry.electionInfo(S.id);
  S.phase = Number(S.info.phase);

  // all events for this election, decoded
  // Read from where this election's run started if the log says so; otherwise from the deployment.
  const from = Number((S.log?.election?.id === Number(S.id) && S.log.election.fromBlock) || dep.deployBlock || 0);
  S.ev = {};
  S.feed = [];
  for (const name of Object.keys(ABI)) {
    const logs = await getLogsChunked(dep.contracts[name], from, S.head);
    for (const lg of logs) {
      let parsed;
      try { parsed = S.iface[name].parseLog(lg); } catch { continue; }
      if (!parsed) continue;
      if (parsed.args.id !== undefined && parsed.args.id !== S.id) continue;
      const item = { contract: name, name: parsed.name, args: parsed.args, block: lg.blockNumber, tx: lg.transactionHash, index: lg.index };
      (S.ev[parsed.name] ||= []).push(item);
      S.feed.push(item);
    }
  }
  const ev = (n) => S.ev[n] || [];

  // derived state
  S.candidates = S.log?.election?.candidates || Array.from({ length: Number(S.info.numCandidates) }, (_, j) => `Candidate ${j + 1}`);
  const countyName = (id) => S.log?.election?.counties?.find((c) => c.id === Number(id))?.name || `County ${id}`;
  S.counties = ev("CountyAdded").map((e) => ({ id: Number(e.args.countyId), name: countyName(e.args.countyId), office: e.args.office, precincts: [], roots: [] }));
  for (const e of ev("PrecinctAdded")) S.counties.find((c) => c.id === Number(e.args.countyId))?.precincts.push(Number(e.args.precinctId));
  for (const e of ev("RootPosted")) S.counties.find((c) => c.id === Number(e.args.countyId))?.roots.push(e.args);
  S.precincts = [];
  for (const c of S.counties) {
    for (const p of c.precincts) {
      const st = await S.c.BallotBoard.precinctState(S.id, p);
      S.precincts.push({ id: p, county: c, head: st.head, posted: Number(st.posted), checkins: Number(st.checkins), checkinsPosted: st.checkinsPosted, closed: st.closed });
    }
  }
  S.ballots = Number(await S.c.BallotBoard.ballotCount(S.id));
  S.postedCodes = new Set(ev("BallotPosted").map((e) => e.args.trackingCode));
  S.eligible = S.counties.reduce((n, c) => n + Number(c.roots.at(-1)?.size || 0), 0);
  S.trustees = await S.c.ElectionRegistry.trustees(S.id);
  S.boardMembers = await S.c.ElectionRegistry.board(S.id);
  S.finalized = await S.c.TallyVerifier.isFinalized(S.id);
  S.result = S.finalized ? (await S.c.TallyVerifier.result(S.id)).map(Number) : null;
  S.seed = await S.c.AuditSeed.seed(S.id);
  S.plan = await S.c.AuditSeed.plan(S.id);
  S.outcome = Number(await S.c.AuditSeed.outcome(S.id));
  S.receipts = (S.log?.receipts || []).map((r) => ({ ...r, found: S.postedCodes.has(r.code) }));
  S.flags = S.log?.detection?.flags || [];

  $("loading").hidden = true;
  renderMeta();
  renderAll();
  selectTab(location.hash.slice(1) || "overview");
}

// ---------------------------------------------------------------- frame
function renderNetworkPicker() {
  $("network").innerHTML = Object.entries(window.NVP_NETWORKS)
    .map(([k, n]) => `<option value="${k}" ${k === S.netKey ? "selected" : ""}>${esc(n.short)}${n.ready ? "" : " (not set up yet)"}</option>`)
    .join("");
}

function renderMeta() {
  $("title").textContent = S.info.name || "Election verification";
  document.title = `${S.info.name} · verification demo`;
  const phaseName = PHASES[S.phase].name;
  $("meta").innerHTML = [
    `<span class="chip"><span class="dot"></span>${esc(S.net.label)}</span>`,
    `<span class="chip">Election <b>#${S.id}</b></span>`,
    `<span class="chip">Phase <b>${esc(phaseName)}</b></span>`,
    `<span class="chip">Mode <b>${Number(S.info.mode) === 0 ? "Official (paper)" : "Pilot (app)"}</b></span>`,
    `<span class="chip hide-sm">Block <b>${fmt(S.head)}</b></span>`,
  ].join("");
  const flagTab = document.querySelector('[data-tab="flags"]');
  flagTab.innerHTML = `Flags${S.flags.length ? `<span class="count">${S.flags.length}</span>` : ""}`;
}

function selectTab(name) {
  if (!$("panel-" + name)) name = "overview";
  document.querySelectorAll(".tab").forEach((t) => t.setAttribute("aria-selected", String(t.dataset.tab === name)));
  document.querySelectorAll(".panel").forEach((p) => (p.hidden = p.id !== "panel-" + name));
  if (location.hash.slice(1) !== name) history.replaceState(null, "", location.pathname + location.search + "#" + name);
}

function renderAll() {
  renderOverview();
  renderVoter();
  renderPrecincts();
  renderTally();
  renderFlags();
  renderAudit();
  renderRecord();
}

function scenarioBanner() {
  const p = S.log?.planted;
  if (!S.log) return `<div class="banner info"><span class="icon">i</span><div><b>Reading the chain only.</b> No simulation log for this run, so receipts, paper counts and flag reports are not shown.</div></div>`;
  if (p) return `<div class="banner attack"><span class="icon">!</span><div><b>Demo setting: attack planted.</b> The ${esc(S.counties.find((c) => c.precincts.includes(p.precinct))?.name || "county")} office ${esc(p.detail.replace(/^office /, ""))} in precinct ${p.precinct}. Everything below shows how it gets caught.</div></div>`;
  return `<div class="banner honest"><span class="icon">&#10003;</span><div><b>Demo setting: honest run.</b> No attack planted. Use it to compare against the attack runs.</div></div>`;
}

// ---------------------------------------------------------------- overview
function renderOverview() {
  const ev = (n) => S.ev[n] || [];
  const reached = { 0: Number(S.info.createdAt) };
  for (const e of ev("PhaseAdvanced")) reached[Number(e.args.to)] = Number(e.args.timestamp);
  const voted = S.log?.election?.voted;
  const missing = S.receipts.filter((r) => !r.found).length;
  const hand = S.outcome === 2;
  const paper = S.log?.paperCounts;

  const winnerOf = (counts) => {
    if (!counts) return null;
    const max = Math.max(...counts);
    const ix = counts.indexOf(max);
    return counts.filter((c) => c === max).length > 1 ? "Tie" : S.candidates[ix];
  };
  const certifiedCounts = S.phase === 6 ? (hand && paper ? paper : S.result) : null;

  const tiles = [
    {
      label: "Certified result",
      value: certifiedCounts ? esc(winnerOf(certifiedCounts)) : "Not yet",
      text: true,
      note: certifiedCounts ? (hand ? "From the paper hand count" : "From the verified tally") : `Now in ${PHASES[S.phase].name}`,
    },
    {
      label: "Ballots on the board",
      value: fmt(S.ballots),
      note: voted != null ? (voted === S.ballots ? `Same as the ${fmt(voted)} paper ballots` : `${fmt(Math.abs(S.ballots - voted))} ${S.ballots > voted ? "more" : "fewer"} than the ${fmt(voted)} paper ballots`) : `${fmt(S.eligible)} eligible`,
    },
    {
      label: "Flags sent to the board",
      value: S.log ? fmt(S.flags.length) : "n/a",
      note: S.flags.length ? "Two checks agreed" : S.log ? "No problem both checks confirm" : "No report loaded",
    },
    {
      label: "Audit",
      value: esc(OUTCOMES[S.outcome]),
      text: true,
      note: S.plan.set ? `${fmt(S.plan.sampleSize)} paper ballots sampled` : "Not planned yet",
    },
  ];

  const evidence = [
    `${plural(ev("KeyCommitmentPosted").length, "trustee key commitment")}, ${plural(ev("PrecinctAdded").length, "precinct")}`,
    `${plural(ev("RootPosted").length, "voter-list root")} from ${plural(S.counties.length, "county", "counties")}`,
    "Nothing posted, by design",
    `${plural(ev("BallotPosted").length, "encrypted ballot")}, ${plural(ev("PrecinctClosed").length, "precinct")} closed`,
    `${plural(ev("DecryptionSharePosted").length, "decryption share")}${ev("TallyFinalized").length ? ", result accepted" : ""}`,
    `${plural(ev("SeedRevealed").length, "seed secret")} revealed, ${plural(ev("ComparisonRecorded").length, "paper comparison")}`,
    `${plural(ev("CertificationApproved").length, "board approval")}${ev("Certified").length ? ", certified" : ""}`,
  ];
  const tabFor = ["record", "precincts", "voter", "precincts", "tally", "audit", "audit"];

  $("panel-overview").innerHTML = `
    ${scenarioBanner()}
    <div class="grid four" style="margin-top:16px">
      ${tiles.map((t) => `<div class="tile"><span class="label">${t.label}</span><span class="value ${t.text ? "text" : ""}">${t.value}</span><span class="note">${esc(t.note)}</span></div>`).join("")}
    </div>
    ${missing ? `<div class="banner attack" style="margin-top:16px"><span class="icon">!</span><div><b>${plural(missing, "voter receipt")} not on the board.</b> Those voters hold a code the public record doesn't have. <button class="btn link" data-goto="voter">See which ones</button></div></div>` : ""}
    <div class="grid two" style="margin-top:16px">
      <div class="card">
        <div class="card-head"><div><h2>How this election ran</h2><p class="muted small">Seven phases. The contracts refuse to skip one or go back.</p></div>${sourceTag("chain")}</div>
        <ol class="journey">
          ${PHASES.map((p, i) => `
            <li class="${i <= S.phase ? "done" : ""} ${i === S.phase ? "current" : ""}">
              <span class="step-num">${i + 1}</span>
              <div>
                <h3>${p.name}</h3>
                <div class="who">${esc(p.who)}</div>
                <p class="small" style="margin-top:4px">${esc(p.what)}</p>
                <p class="evidence">On-chain: ${esc(evidence[i])} <button class="btn link small" data-goto="${tabFor[i]}">View</button></p>
              </div>
              <span class="when">${i <= S.phase ? time(reached[i]) : "Not yet"}</span>
            </li>`).join("")}
        </ol>
      </div>
      <div>
        <div class="card" id="verify-card">
          <div class="card-head"><div><h2>Re-check it yourself</h2><p class="muted small">Your browser redoes the math from public data, with code written separately from the contracts.</p></div></div>
          <button class="btn" id="run-verify" type="button">Run all checks</button>
          <ul class="checklist" id="verify-list" style="margin-top:12px"></ul>
        </div>
        <div class="card">
          <h2 style="margin-bottom:10px">What's on-chain, and what never is</h2>
          <div class="grid two" style="gap:12px">
            <div><h3 class="small" style="margin-bottom:6px">Public on the chain</h3>
              <ul class="small" style="margin:0;padding-left:18px">
                <li>Encrypted ballots and their tracking codes</li><li>Voter-list fingerprints and sizes</li><li>Check-in counts per precinct</li><li>Decryption shares and the checked total</li><li>Audit seed, sample and paper results</li><li>Board approvals and certification</li>
              </ul></div>
            <div><h3 class="small" style="margin-bottom:6px">Never on the chain</h3>
              <ul class="small" style="margin:0;padding-left:18px">
                <li>Names, ID numbers, SSNs, even hashed</li><li>How any one person voted</li><li>Which receipt belongs to whom</li><li>The election key's secret (split among trustees)</li><li>Anything the AI agents write: they hold no keys</li>
              </ul></div>
          </div>
        </div>
      </div>
    </div>`;
  $("run-verify").addEventListener("click", runVerification);
  renderVerifyList(defaultChecks());
}

// ---------------------------------------------------------------- re-check
function defaultChecks() {
  return [
    { id: "chain", title: "Tracking-code chains", desc: "Rebuild every precinct's chain of codes from the posted ballots and compare with the head on-chain." },
    { id: "sum", title: "Encrypted total", desc: "Add up every posted ciphertext and compare with the total the board keeps." },
    { id: "tally", title: "Decrypted result", desc: "Combine the trustees' public decryption shares and solve for the counts." },
    { id: "sample", title: "Audit sample", desc: "Recompute which ballots the seed picks and compare with the ones the offices checked." },
    { id: "eligible", title: "Ballots vs eligible voters", desc: "Ballots on the board must not exceed the voters on the posted lists." },
    { id: "receipts", title: "Voter receipts", desc: "Every receipt from this run should be on the board." },
  ];
}

function renderVerifyList(checks) {
  $("verify-list").innerHTML = checks
    .map((c) => {
      const m = c.state === "good" ? ["good", "&#10003;"] : c.state === "bad" ? ["bad", "!"] : c.state === "run" ? ["run", "&hellip;"] : ["", ""];
      return `<li><span class="mark ${m[0]}" aria-hidden="true">${m[1]}</span><div><b class="small">${esc(c.title)}</b>${c.state ? ` <span class="sr-only">${c.state === "good" ? "passed" : c.state === "bad" ? "failed" : "running"}</span>` : ""}
        <div class="small muted">${esc(c.result || c.desc)}</div></div></li>`;
    })
    .join("");
}

async function runVerification() {
  const btn = $("run-verify");
  btn.disabled = true;
  btn.textContent = "Checking...";
  const checks = defaultChecks();
  const set = (id, state, result) => {
    Object.assign(checks.find((c) => c.id === id), { state, result });
    renderVerifyList(checks);
  };
  const tick = () => new Promise((r) => setTimeout(r, 30));
  const B = window.BN254;
  const coder = ethers.AbiCoder.defaultAbiCoder();
  const posted = (S.ev.BallotPosted || []).slice().sort((a, b) => Number(a.args.globalIndex) - Number(b.args.globalIndex));

  try {
    // 1. chains
    set("chain", "run");
    await tick();
    const heads = {};
    let bad = 0;
    for (const e of posted) {
      const p = Number(e.args.precinctId);
      const prev = heads[p] || ethers.ZeroHash;
      const sel = e.args.selections.map((c) => [[c.a.x, c.a.y], [c.b.x, c.b.y]]);
      const code = ethers.keccak256(coder.encode(["bytes32", "uint256", "uint32", "bytes32", CT, "bytes32"], [TRACKING_TAG, S.id, p, prev, sel, ethers.keccak256(e.args.validityProof)]));
      if (code !== e.args.trackingCode) bad++;
      heads[p] = code;
    }
    const headMismatch = S.precincts.filter((p) => (heads[p.id] || ethers.ZeroHash) !== p.head).length;
    set("chain", bad || headMismatch ? "bad" : "good", bad || headMismatch ? `${bad} codes and ${headMismatch} heads don't match` : `${plural(posted.length, "code")} in ${plural(S.precincts.length, "precinct")} rebuilt, every head matches`);

    // 2. encrypted total
    set("sum", "run");
    await tick();
    const n = Number(S.info.numCandidates);
    const sum = Array.from({ length: n }, () => ({ a: null, b: null }));
    for (const e of posted) {
      e.args.selections.forEach((c, j) => {
        sum[j].a = B.add(sum[j].a, B.pt(c.a.x, c.a.y));
        sum[j].b = B.add(sum[j].b, B.pt(c.b.x, c.b.y));
      });
    }
    const agg = await S.c.BallotBoard.aggregate(S.id);
    const sumOk = agg.length === 0 ? posted.length === 0 : agg.every((c, j) => B.eq(sum[j].a, B.pt(c.a.x, c.a.y)) && B.eq(sum[j].b, B.pt(c.b.x, c.b.y)));
    set("sum", sumOk ? "good" : "bad", sumOk ? `Sum of ${plural(posted.length, "ballot")} matches the board's encrypted total` : "The board's total differs from the posted ballots");

    // 3. tally
    set("tally", "run");
    await tick();
    const fin = (S.ev.TallyFinalized || [])[0];
    if (!fin) {
      set("tally", "", "No result posted yet");
    } else {
      const used = fin.args.trusteesUsed.map(Number);
      const lam = B.lagrange(used);
      const shares = {};
      for (const e of S.ev.DecryptionSharePosted || []) shares[Number(e.args.trusteeIndex)] = e.args.shares;
      const counts = [];
      for (let j = 0; j < n; j++) {
        let sA = null;
        used.forEach((t, i) => (sA = B.add(sA, B.mul(B.pt(shares[t][j].x, shares[t][j].y), lam[i]))));
        const M = B.add(sum[j].b, B.neg(sA));
        let acc = null;
        let t = 0;
        while (!B.eq(acc, M) && t <= posted.length) {
          acc = B.add(acc, B.G);
          t++;
        }
        counts.push(t <= posted.length ? t : NaN);
        await tick();
      }
      const ok = counts.every((c, j) => c === S.result[j]);
      set("tally", ok ? "good" : "bad", ok ? `Got ${counts.map((c, j) => `${S.candidates[j]} ${c}`).join(", ")} from trustees ${used.join(" and ")}, same as the contract` : `Browser got ${counts.join(", ")}, contract says ${S.result.join(", ")}`);
    }

    // 4. sample
    set("sample", "run");
    await tick();
    if (S.seed === ethers.ZeroHash) {
      set("sample", "", "Seed not public yet");
    } else {
      const N = BigInt(await S.c.AuditSeed.ballotsAtSeed(S.id));
      const comps = S.ev.ComparisonRecorded || [];
      const wrong = comps.filter((e) => BigInt(ethers.keccak256(coder.encode(["bytes32", "uint256"], [S.seed, e.args.sampleNumber]))) % N !== e.args.ballotIndex).length;
      set("sample", wrong ? "bad" : "good", wrong ? `${wrong} checked ballots were not the ones the seed picks` : `All ${plural(comps.length, "checked ballot")} are the ones the seed picks`);
    }

    // 5. eligibility
    const over = S.ballots > S.eligible;
    set("eligible", over ? "bad" : "good", `${fmt(S.ballots)} ballots, ${fmt(S.eligible)} eligible voters`);

    // 6. receipts
    if (!S.receipts.length) set("receipts", "", "No receipts in this run's log");
    else {
      const miss = S.receipts.filter((r) => !r.found).length;
      set("receipts", miss ? "bad" : "good", miss ? `${miss} of ${S.receipts.length} receipts are missing from the board` : `All ${S.receipts.length} receipts are on the board`);
    }

    const anyBad = checks.some((c) => c.state === "bad");
    const mathOk = ["chain", "sum", "tally", "sample"].every((id) => checks.find((c) => c.id === id).state !== "bad");
    const note = document.createElement("p");
    note.className = "small";
    note.style.marginTop = "10px";
    note.innerHTML = mathOk && anyBad
      ? "<b>The math checks out, and something is still wrong.</b> The cryptography proves the count matches what was posted. Only receipts, check-ins and paper show what was never posted, or posted without a voter behind it."
      : anyBad ? "<b>A check failed.</b> In a real election this goes to the agents and then the human board." : "<b>Everything checks out.</b> Anyone can run this against the public chain.";
    $("verify-list").after(note);
  } catch (e) {
    console.error(e);
    const note = document.createElement("p");
    note.className = "small";
    note.style.color = "var(--bad)";
    note.textContent = "The check stopped with an error: " + e.message;
    $("verify-list").after(note);
  }
  btn.textContent = "Run again";
  btn.disabled = false;
  btn.onclick = () => {
    document.querySelectorAll("#verify-card > p.small").forEach((p) => p.remove());
    runVerification();
  };
  btn.removeEventListener("click", runVerification);
}

// ---------------------------------------------------------------- voter
function renderVoter() {
  const precincts = [...new Set(S.receipts.map((r) => r.precinct))].sort((a, b) => a - b);
  $("panel-voter").innerHTML = `
    <div class="card">
      <div class="card-head"><div><h2>Check that your ballot was posted</h2><p class="muted small">Type the code printed on your paper receipt. The code proves your ballot is on the public record. It never shows how you voted.</p></div>${sourceTag("chain")}</div>
      <form id="lookup-form" class="field" autocomplete="off">
        <label class="sr-only" for="code">Tracking code</label>
        <input id="code" type="text" inputmode="text" spellcheck="false" placeholder="0x followed by 64 letters and numbers">
        <button class="btn" type="submit">Look up</button>
      </form>
      <div id="lookup-result" aria-live="polite"></div>
    </div>
    <div class="card">
      <div class="card-head"><div><h2>Receipts from this run</h2><p class="muted small">In a real election only you have your receipt. The demo shows all of them so you can try any code. Click a row to look it up.</p></div>${sourceTag("log")}</div>
      ${S.receipts.length ? `
      <div class="filters" role="group" aria-label="Filter receipts">
        <button class="pill" aria-pressed="true" data-filter="all">All ${S.receipts.length}</button>
        <button class="pill" aria-pressed="false" data-filter="missing">Not on board ${S.receipts.filter((r) => !r.found).length}</button>
        ${precincts.map((p) => `<button class="pill" aria-pressed="false" data-filter="${p}">Precinct ${p}</button>`).join("")}
      </div>
      <div class="table-wrap" style="max-height:420px;overflow:auto"><table>
        <thead><tr><th>Voter</th><th>Precinct</th><th class="hide-sm">Tracking code</th><th>On the board?</th></tr></thead>
        <tbody id="receipt-rows"></tbody></table></div>` : `<p class="muted">No simulation log, so there are no receipts to show. You can still look up any code above.</p>`}
    </div>`;

  const drawRows = (filter) => {
    const rows = S.receipts.filter((r) => filter === "all" || (filter === "missing" ? !r.found : String(r.precinct) === filter));
    if (!rows.length) {
      $("receipt-rows").innerHTML = `<tr><td colspan="4" class="muted" style="text-align:center;padding:20px">${filter === "missing" ? "Every receipt is on the board." : "No receipts here."}</td></tr>`;
      return;
    }
    $("receipt-rows").innerHTML = rows
      .map((r) => `<tr class="${r.found ? "" : "flagged"}" data-code="${r.code}" tabindex="0" style="cursor:pointer"><td style="white-space:nowrap">${esc(r.voter)}</td><td>${r.precinct}</td><td class="mono hide-sm">${short(r.code, 10, 8)}</td><td>${r.found ? status("good", "Found") : status("bad", "Not found")}</td></tr>`)
      .join("");
  };
  if (S.receipts.length) {
    drawRows("all");
    document.querySelectorAll("[data-filter]").forEach((b) =>
      b.addEventListener("click", () => {
        document.querySelectorAll("[data-filter]").forEach((x) => x.setAttribute("aria-pressed", String(x === b)));
        drawRows(b.dataset.filter);
      })
    );
    $("receipt-rows").addEventListener("click", (e) => pickReceipt(e.target.closest("tr")));
    $("receipt-rows").addEventListener("keydown", (e) => e.key === "Enter" && pickReceipt(e.target.closest("tr")));
  }
  $("lookup-form").addEventListener("submit", (e) => {
    e.preventDefault();
    doLookup();
  });
}

function pickReceipt(tr) {
  if (!tr) return;
  $("code").value = tr.dataset.code;
  doLookup();
  $("code").scrollIntoView({ behavior: "smooth", block: "center" });
}

async function doLookup() {
  const code = $("code").value.trim();
  const out = $("lookup-result");
  if (!code) {
    out.innerHTML = `<div class="result">Paste a code first. It starts with 0x. Or click a receipt below.</div>`;
    return;
  }
  if (!ethers.isHexString(code, 32)) {
    out.innerHTML = `<div class="result bad">That isn't a full tracking code. A code is 0x followed by exactly 64 letters and numbers (you entered ${Math.max(0, code.length - 2)}).</div>`;
    return;
  }
  out.innerHTML = `<div class="result">Checking the public record...</div>`;
  const r = await S.c.BallotBoard.lookup(S.id, code);
  const receipt = S.receipts.find((x) => x.code.toLowerCase() === code.toLowerCase());
  if (r.found) {
    out.innerHTML = `<div class="result good">${status("good", "Found")} <b>Your ballot is on the public record.</b>
      <p class="small" style="margin-top:6px">Ballot ${fmt(Number(r.globalIndex) + 1)} of ${fmt(S.ballots)}, precinct ${r.precinctId}. It is encrypted and included in the checked total.</p></div>`;
  } else {
    const p = receipt ? S.precincts.find((x) => x.id === receipt.precinct) : null;
    out.innerHTML = `<div class="result bad">${status("bad", "Not found")} <b>This code is not on the public record.</b>
      <p class="small" style="margin-top:6px">${receipt ? `This is a real receipt from precinct ${receipt.precinct}, where ${p ? `${p.checkins} voters checked in and ${p.posted} ballots were posted` : "the posting is incomplete"}. ` : ""}Report it to the election office. Missing receipts are the evidence the posting checks use.</p></div>`;
  }
}

// ---------------------------------------------------------------- charts
function barChart({ categories, series, unit }) {
  const max = Math.max(1, ...series.flatMap((s) => s.values.filter((v) => v != null)));
  const legend = series.length > 1 ? `<div class="legend">${series.map((s) => `<span><i style="background:${s.color}"></i>${esc(s.name)}</span>`).join("")}</div>` : "";
  const rows = categories
    .map((cat, i) => {
      const lines = series
        .filter((s) => s.values[i] != null)
        .map((s) => {
          const v = s.values[i];
          const off = s.flagIndex?.includes(i);
          const tip = `${cat.label}: ${s.name} ${fmt(v)} ${unit}`;
          return `<div class="bar-line"><div class="bar" style="width:calc(${(100 * v) / max}% - 40px);background:${s.color}" data-tip="${esc(tip)}"></div><span class="bar-val ${off ? "off" : ""}">${fmt(v)}${off ? " !" : ""}</span></div>`;
        })
        .join("");
      return `<div class="cat">${esc(cat.label)}${cat.sub ? `<small>${esc(cat.sub)}</small>` : ""}</div><div class="bar-group">${lines}</div>`;
    })
    .join("");
  const table = `<details class="table-view"><summary>Show as a table</summary><div class="table-wrap" style="margin-top:8px"><table>
    <thead><tr><th></th>${series.map((s) => `<th class="r">${esc(s.name)}</th>`).join("")}</tr></thead>
    <tbody>${categories.map((c, i) => `<tr><td>${esc(c.label)}</td>${series.map((s) => `<td class="r">${s.values[i] == null ? "n/a" : fmt(s.values[i])}</td>`).join("")}</tr>`).join("")}</tbody></table></div></details>`;
  return legend + `<div class="bars">${rows}</div>` + table;
}

// ---------------------------------------------------------------- precincts
function renderPrecincts() {
  const flagged = new Set(S.flags.map((f) => f.precinct));
  const ps = S.precincts;
  const chart = barChart({
    unit: "",
    categories: ps.map((p) => ({ label: `Precinct ${p.id}`, sub: p.county.name })),
    series: [
      { name: "Voters checked in (poll book)", color: "var(--series-1)", values: ps.map((p) => p.checkins) },
      { name: "Ballots posted on the board", color: "var(--series-2)", values: ps.map((p) => p.posted), flagIndex: ps.map((p, i) => (p.posted !== p.checkins ? i : -1)).filter((i) => i >= 0) },
    ],
  });
  $("panel-precincts").innerHTML = `
    <div class="card">
      <div class="card-head"><div><h2>Check-ins vs ballots posted</h2><p class="muted small">Every voter who checked in should have exactly one ballot on the board. A gap is the first sign of a dropped or stuffed ballot.</p></div>${sourceTag("chain")}</div>
      ${chart}
    </div>
    <div class="card">
      <div class="card-head"><h2>Precinct details</h2>${sourceTag("chain")}</div>
      <div class="table-wrap"><table>
        <thead><tr><th>Precinct</th><th>County</th><th class="r">Checked in</th><th class="r">Posted</th><th class="r">Gap</th><th class="hide-sm">Last tracking code</th><th>Status</th></tr></thead>
        <tbody>${ps.map((p) => {
          const gap = p.posted - p.checkins;
          return `<tr class="${gap || flagged.has(p.id) ? "flagged" : ""}"><td><b>${p.id}</b></td><td>${esc(p.county.name)}</td><td class="r">${p.checkins}</td><td class="r">${p.posted}</td>
            <td class="r">${gap ? status("bad", (gap > 0 ? "+" : "") + gap) : "0"}</td><td class="mono hide-sm">${short(p.head)}</td>
            <td>${flagged.has(p.id) ? status("bad", "Flagged") : p.closed ? status("good", "Closed") : status("warn", "Open")}</td></tr>`;
        }).join("")}</tbody></table></div>
    </div>
    <div class="card">
      <div class="card-head"><div><h2>Voter lists</h2><p class="muted small">Each county posts only the Merkle root of its list of anonymous voter commitments, plus how many entries were added and removed. The roll watcher agent reads these updates.</p></div>${sourceTag("chain")}</div>
      <div class="table-wrap"><table>
        <thead><tr><th>County</th><th class="r">Voters on list</th><th class="r">Updates</th><th class="hide-sm">Current root</th><th class="hide-sm">Office address</th></tr></thead>
        <tbody>${S.counties.map((c) => `<tr><td>${esc(c.name)}</td><td class="r">${fmt(c.roots.at(-1)?.size || 0)}</td><td class="r">${c.roots.length}</td>
          <td class="mono hide-sm">${short(ethers.toBeHex(c.roots.at(-1)?.root || 0n, 32))}</td><td class="hide-sm">${explorerLink("address", c.office)}</td></tr>`).join("")}</tbody></table></div>
    </div>`;
}

// ---------------------------------------------------------------- tally
function renderTally() {
  const ev = (n) => S.ev[n] || [];
  if (!S.finalized) {
    $("panel-tally").innerHTML = `<div class="card empty"><h2>No result yet</h2><p class="muted">The trustees decrypt the total in the Tally phase. The election is in ${PHASES[S.phase].name}.</p></div>`;
    return;
  }
  const paper = S.log?.paperCounts;
  const showPaper = paper && paper.length === S.result.length;
  const diff = showPaper ? S.result.map((v, j) => (v !== paper[j] ? j : -1)).filter((j) => j >= 0) : [];
  const fin = ev("TallyFinalized")[0];
  const used = fin ? fin.args.trusteesUsed.map(Number) : [];
  const posted = new Set(ev("DecryptionSharePosted").map((e) => Number(e.args.trusteeIndex)));
  const committed = new Set(ev("KeyCommitmentPosted").map((e) => Number(e.args.trusteeIndex)));

  $("panel-tally").innerHTML = `
    <div class="card">
      <div class="card-head"><div><h2>Result</h2><p class="muted small">${showPaper ? "The ledger's checked total next to the paper count. Paper is the official record and wins any dispute." : "The total the trustees decrypted, checked by the contract."}</p></div>${sourceTag(showPaper ? "both" : "chain")}</div>
      ${barChart({
        unit: "votes",
        categories: S.candidates.map((c) => ({ label: c })),
        series: [
          { name: "Ledger total (checked on-chain)", color: "var(--series-1)", values: S.result, flagIndex: diff },
          ...(showPaper ? [{ name: "Paper ballots (simulation)", color: "var(--series-2)", values: paper }] : []),
        ],
      })}
      ${diff.length ? `<div class="banner attack" style="margin-top:14px"><span class="icon">!</span><div><b>The ledger and the paper disagree for ${diff.map((j) => esc(S.candidates[j])).join(", ")}.</b> The math was right about what was posted. What was posted was wrong. The hand count of the paper decides.</div></div>` : showPaper ? `<div class="banner honest" style="margin-top:14px"><span class="icon">&#10003;</span><div><b>Ledger and paper agree.</b></div></div>` : ""}
    </div>
    <div class="grid two">
      <div class="card">
        <h2 style="margin-bottom:6px">How the total was decrypted</h2>
        <ol class="small" style="margin:0;padding-left:18px">
          <li>Each ballot is encrypted, so the board adds them up without opening any of them.</li>
          <li>Each trustee uses their piece of the key on the total only, and posts a proof they used the right piece.</li>
          <li>Any ${S.info.threshold} of ${S.info.trusteeCount} pieces unlock the total. The contract combines them and checks the counts before accepting.</li>
        </ol>
        <p class="small muted" style="margin-top:10px">${fmt(fin ? fin.args.ballots : S.ballots)} ballots counted. No single ballot was ever decrypted.</p>
      </div>
      <div class="card">
        <div class="card-head"><h2>Trustees</h2>${sourceTag("chain")}</div>
        <div class="table-wrap"><table><thead><tr><th>Trustee</th><th>Key piece</th><th>Decryption share</th></tr></thead><tbody>
          ${S.trustees.map((a, i) => `<tr><td>${i + 1}. ${explorerLink("address", a)}</td><td>${committed.has(i + 1) ? status("good", "Posted, proof checked") : status("neutral", "Missing")}</td>
            <td>${used.includes(i + 1) ? status("good", "Used") : posted.has(i + 1) ? status("neutral", "Posted, not needed") : status("neutral", "Not needed")}</td></tr>`).join("")}
        </tbody></table></div>
      </div>
    </div>`;
}

// ---------------------------------------------------------------- flags
function renderFlags() {
  if (!S.log) {
    $("panel-flags").innerHTML = `<div class="card empty"><h2>No flag report loaded</h2><p class="muted">The checks run off-chain and publish a report. No report was found for this run.</p></div>`;
    return;
  }
  const det = S.log.detection;
  const byId = Object.fromEntries(det.results.map((r) => [r.id, r]));
  const decision = (f) => (S.log.boardDecisions || []).find((d) => d.precinct === f.precinct && d.kind === f.kind);
  $("panel-flags").innerHTML = `
    <div class="banner info"><span class="icon">i</span><div><b>These are placeholder checks.</b> Two simple checks stand in for the five AI agents until the swarm is built. The rule stays the same: a flag counts only when two differently built checks agree, a human board decides, and no check can write to the chain.</div></div>
    <div class="grid two" style="margin-top:16px">
      ${det.results.map((r) => `<div class="card">
        <div class="card-head"><div><h2>${esc(r.name)}</h2><p class="muted small">Built as: ${esc(r.builtAs)}</p></div>${r.findings.length ? status("bad", plural(r.findings.length, "finding")) : status("good", "No findings")}</div>
        <p class="small">${r.id === "count-rules" ? "Compares each precinct's poll-book check-ins with the ballots posted on the board." : "Rebuilds each precinct's chain of tracking codes and looks for voter receipts that never appear. It never looks at check-ins."}</p>
        ${r.findings.length ? `<ul class="small" style="margin:8px 0 0;padding-left:18px">${r.findings.map((f) => `<li>Precinct ${f.precinct}: ${esc(f.detail)}</li>`).join("")}</ul>` : ""}
      </div>`).join("")}
    </div>
    ${S.flags.length ? S.flags.map((f) => {
      const d = decision(f);
      return `<div class="flag-card" style="margin-top:16px">
        <div class="card-head"><h2>${esc(KIND_LABEL[f.kind] || f.kind)} in precinct ${f.precinct}</h2>${status("bad", "Flag")}</div>
        <div class="agree">
          ${f.agreeing.map((a, i) => `${i ? '<span class="plus">+</span>' : ""}<div class="check-box"><b class="small">${esc(byId[a.check]?.name || a.check)}</b><p class="small muted">${esc(a.builtAs)}</p><p class="small" style="margin-top:6px">${esc(a.detail)}</p></div>`).join("")}
        </div>
        <div class="arrow-down">&darr; Both agree, so it goes to the human board &darr;</div>
        <div class="decision"><b>Board decision:</b> ${d ? esc(d.decision) : "pending"} <span class="muted small">(${esc(d?.decidedBy || "bipartisan board")})</span></div>
      </div>`;
    }).join("") : `<div class="card" style="margin-top:16px"><h2>No flags</h2><p class="muted small" style="margin-top:4px">Neither check found a problem the other confirms.</p></div>`}
    ${(det.singles || []).length ? `<div class="card"><h2>Seen by one check only</h2><p class="small muted">Logged and published, but not a flag, since a second check did not agree.</p><ul class="small">${det.singles.map((s) => `<li>${esc(KIND_LABEL[s.kind] || s.kind)} in precinct ${s.precinct}</li>`).join("")}</ul></div>` : ""}`;
}

// ---------------------------------------------------------------- audit
function renderAudit() {
  const ev = (n) => S.ev[n] || [];
  const comps = ev("ComparisonRecorded").slice().sort((a, b) => Number(a.args.sampleNumber) - Number(b.args.sampleNumber));
  const mism = comps.filter((e) => Number(e.args.discrepancy) !== 0);
  const commits = ev("SeedCommitted");
  const reveals = new Set(ev("SeedRevealed").map((e) => e.args.member));
  const approvals = ev("CertificationApproved");
  const cert = ev("Certified")[0];
  const hand = S.outcome === 2;
  const paper = S.log?.paperCounts;

  const compRow = (e) => {
    const d = Number(e.args.discrepancy);
    return `<tr class="${d ? "flagged" : ""}"><td class="r">${Number(e.args.sampleNumber) + 1}</td><td class="r">${fmt(Number(e.args.ballotIndex) + 1)}</td><td class="mono">${short(e.args.trackingCode, 10, 6)}</td>
      <td>${d === 0 ? status("good", "Paper matches") : status("bad", `Off by ${d > 0 ? "+" : ""}${d}`)}</td></tr>`;
  };

  $("panel-audit").innerHTML = `
    <div class="grid two">
      <div class="card">
        <div class="card-head"><div><h2>The public random seed</h2><p class="muted small">Like rolling dice in public. Each board member commits to a secret before the audit, then reveals it. The seed mixes all of them, so one honest member is enough.</p></div>${sourceTag("chain")}</div>
        <div class="table-wrap"><table><thead><tr><th>Board member</th><th>Committed</th><th>Revealed</th></tr></thead><tbody>
          ${S.boardMembers.map((a, i) => `<tr><td>${i + 1}. ${explorerLink("address", a)}</td><td>${commits.some((c) => c.args.member === a) ? status("good", "Yes") : status("neutral", "No")}</td><td>${reveals.has(a) ? status("good", "Yes") : status("neutral", "No")}</td></tr>`).join("")}
        </tbody></table></div>
        <p class="small" style="margin-top:10px">Seed: ${S.seed === ethers.ZeroHash ? "not public yet" : `<span class="mono">${short(S.seed, 12, 8)}</span> ${copyBtn(S.seed)}`}</p>
      </div>
      <div class="card">
        <div class="card-head"><h2>Audit result</h2>${S.outcome ? status(S.outcome === 1 ? "good" : "warn", OUTCOMES[S.outcome]) : status("neutral", "Not closed")}</div>
        <div class="grid two" style="gap:10px">
          <div class="tile"><span class="label">Sample size</span><span class="value">${fmt(S.plan.sampleSize)}</span><span class="note">Risk limit ${(Number(S.plan.riskLimitBps) / 100).toFixed(0)}%</span></div>
          <div class="tile"><span class="label">Paper mismatches</span><span class="value">${fmt(mism.length)}</span><span class="note">of ${plural(comps.length, "comparison")}</span></div>
        </div>
        <p class="small" style="margin-top:12px">The contract picks each sampled ballot from the seed, so no office chooses which ballots get checked. ${hand ? "The board ordered a full hand count, so the paper count is what gets certified." : S.outcome === 1 ? "Every sampled ballot matched, so the audit confirmed the result." : ""}</p>
      </div>
    </div>
    <div class="card">
      <div class="card-head"><div><h2>Paper vs record, ballot by ballot</h2><p class="muted small">${mism.length ? "Mismatches first." : "Every sampled paper ballot matched its encrypted record."} The same ballot can be drawn twice, which is normal for this kind of sample.</p></div>${sourceTag("chain")}</div>
      ${mism.length ? `<div class="table-wrap"><table><thead><tr><th class="r">Draw</th><th class="r">Ballot</th><th>Tracking code</th><th>Result</th></tr></thead><tbody>${mism.map(compRow).join("")}</tbody></table></div>` : ""}
      <details class="table-view"><summary>Show all ${plural(comps.length, "draw")}</summary><div class="table-wrap" style="margin-top:8px;max-height:420px;overflow:auto"><table>
        <thead><tr><th class="r">Draw</th><th class="r">Ballot</th><th>Tracking code</th><th>Result</th></tr></thead><tbody>${comps.map(compRow).join("")}</tbody></table></div></details>
    </div>
    <div class="card">
      <div class="card-head"><div><h2>Certification</h2><p class="muted small">The board approves a report hash. The report lists every flag and the board's decision. Certification needs ${S.info.boardQuorum} matching approvals.</p></div>${cert ? status("good", "Certified") : status("neutral", "Not certified")}</div>
      <div class="table-wrap"><table><thead><tr><th>Board member</th><th>Approved report</th></tr></thead><tbody>
        ${S.boardMembers.map((a, i) => {
          const ap = approvals.filter((e) => e.args.boardMember === a).at(-1);
          return `<tr><td>${i + 1}. ${explorerLink("address", a)}</td><td>${ap ? `${status(cert && ap.args.reportHash === cert.args.reportHash ? "good" : "neutral", "Approved")} <span class="mono">${short(ap.args.reportHash)}</span>` : status("neutral", "No")}</td></tr>`;
        }).join("")}
      </tbody></table></div>
      ${cert ? `<p class="small" style="margin-top:10px">${hand && paper ? `Certified on the paper hand count: ${paper.map((n, j) => `${esc(S.candidates[j])} ${n}`).join(", ")}.` : `Certified on the checked tally: ${S.result.map((n, j) => `${esc(S.candidates[j])} ${n}`).join(", ")}.`}</p>` : ""}
    </div>`;
}

// ---------------------------------------------------------------- public record
function describe(e) {
  const a = e.args;
  const cn = (id) => S.counties.find((c) => c.id === Number(id))?.name || `County ${id}`;
  switch (e.name) {
    case "ElectionCreated": return `State office created "${esc(a.name)}"`;
    case "CountyAdded": return `${esc(cn(a.countyId))} office accredited`;
    case "PrecinctAdded": return `Precinct ${a.precinctId} added to ${esc(cn(a.countyId))}`;
    case "KeyCommitmentPosted": return `Trustee ${a.trusteeIndex} posted their key commitment and proof`;
    case "ElectionKeyReady": return "Election key ready. No one holds its secret";
    case "PhaseAdvanced": return `Phase moved to <b>${PHASES[Number(a.to)].name}</b>`;
    case "RootPosted": return `${esc(cn(a.countyId))} posted voter-list root: ${fmt(a.size)} voters (+${a.added}, -${a.removed})`;
    case "BallotPosted": return `Encrypted ballot posted in precinct ${a.precinctId}, code <span class="mono">${short(a.trackingCode)}</span>`;
    case "BatchPosted": return `Precinct ${a.precinctId}: batch of ${a.count} ballots posted`;
    case "PilotBallotCast": return `Pilot ballot cast with a zero-knowledge proof in precinct ${a.precinctId}`;
    case "CheckinsPosted": return `Precinct ${a.precinctId}: ${a.count} check-ins posted${a.correction ? ` (corrected from ${a.previous})` : ""}`;
    case "PrecinctClosed": return `Precinct ${a.precinctId} closed: ${a.ballots} ballots, ${a.checkins} check-ins`;
    case "DecryptionSharePosted": return `Trustee ${a.trusteeIndex} posted a decryption share, proof checked`;
    case "TallyFinalized": return `Result accepted after the contract checked it: ${a.counts.map((c, j) => `${esc(S.candidates[j])} ${c}`).join(", ")}`;
    case "SeedCommitted": return "Board member committed to an audit-seed secret";
    case "SeedRevealed": return "Board member revealed their seed secret";
    case "SeedFinalized": return `Audit seed made public from ${a.contributors} secrets`;
    case "PlanSet": return `Audit planned: ${a.sampleSize} ballots, ${(Number(a.riskLimitBps) / 100).toFixed(0)}% risk limit`;
    case "ComparisonRecorded": return `Paper ballot ${Number(a.ballotIndex) + 1} compared: ${Number(a.discrepancy) === 0 ? "matches" : `off by ${a.discrepancy}`}`;
    case "AuditClosed": return `Audit closed: ${OUTCOMES[Number(a.outcome)]}`;
    case "CertificationApproved": return "Board member approved the certification report";
    case "Certified": return "<b>State certified the election</b>";
    default: return esc(e.name);
  }
}

function renderRecord() {
  const feed = S.feed.slice().sort((a, b) => b.block - a.block || b.index - a.index);
  const kinds = [...new Set(feed.map((e) => e.contract))];
  $("panel-record").innerHTML = `
    <div class="card">
      <div class="card-head"><div><h2>Contracts</h2><p class="muted small">Five contracts, deployed at block ${fmt(S.dep.deployBlock ?? 0)} on ${esc(S.net.label)}. Anyone can read them. Only election offices, trustees and board members can write, each to their own part.</p></div>${sourceTag("chain")}</div>
      <div class="table-wrap"><table><thead><tr><th>Contract</th><th class="hide-sm">What it holds</th><th>Address</th></tr></thead><tbody>
        ${Object.entries(S.dep.contracts).map(([n, addr]) => `<tr><td><b>${esc(n)}</b></td><td class="small hide-sm">${esc(CONTRACT_ROLE[n] || "")}</td><td>${explorerLink("address", addr)} ${copyBtn(addr)}</td></tr>`).join("")}
      </tbody></table></div>
    </div>
    <div class="card">
      <div class="card-head"><div><h2>Everything posted, newest first</h2><p class="muted small">${plural(feed.length, "event")} for this election. This is the record the AI agents read. They read it, and nothing more.</p></div>${sourceTag("chain")}</div>
      <div class="filters" role="group" aria-label="Filter by contract">
        <button class="pill" aria-pressed="true" data-feed="all">All</button>
        ${kinds.map((k) => `<button class="pill" aria-pressed="false" data-feed="${k}">${esc(k)}</button>`).join("")}
      </div>
      <ul class="feed" id="feed"></ul>
      <button class="btn secondary" id="feed-more" type="button" style="margin-top:10px">Show more</button>
    </div>`;
  let filter = "all";
  let limit = 40;
  const draw = () => {
    const rows = feed.filter((e) => filter === "all" || e.contract === filter);
    $("feed").innerHTML = rows
      .slice(0, limit)
      .map((e) => `<li><span class="blk">Block ${fmt(e.block)}</span><div><span class="ct">${esc(e.contract.replace(/([a-z])([A-Z])/g, "$1 $2"))}</span>${describe(e)} ${S.net.explorer ? `<a class="small" href="${S.net.explorer}/tx/${e.tx}" target="_blank" rel="noopener">tx</a>` : ""}</div></li>`)
      .join("");
    $("feed-more").hidden = rows.length <= limit;
  };
  draw();
  $("feed-more").addEventListener("click", () => {
    limit += 60;
    draw();
  });
  document.querySelectorAll("[data-feed]").forEach((b) =>
    b.addEventListener("click", () => {
      document.querySelectorAll("[data-feed]").forEach((x) => x.setAttribute("aria-pressed", String(x === b)));
      filter = b.dataset.feed;
      limit = 40;
      draw();
    })
  );
}

// ---------------------------------------------------------------- empty and error states
function showOnly(html) {
  $("loading").hidden = true;
  document.querySelector(".tabs").hidden = true;
  $("main").insertAdjacentHTML("beforeend", html);
}

function renderNotDeployed() {
  $("meta").innerHTML = `<span class="chip offline"><span class="dot"></span>${esc(S.net.label)}</span>`;
  const cmd = S.netKey === "localhost" ? "npm run demo" : `DEPLOYER_KEY=0x... npx hardhat run scripts/deploy.js --network ${S.netKey}`;
  showOnly(`<div class="card empty"><h2>Not deployed to ${esc(S.net.short)} yet</h2>
    <p class="muted" style="margin-bottom:14px">There is no deployment file at <span class="mono">${esc(S.net.deployment)}</span>. ${S.net.ready ? "" : "This network is set up in the page but not switched on yet."}</p>
    <div class="code-block">${esc(cmd)}</div>
    <p style="margin-top:14px"><a href="?network=localhost">Switch to the local test chain</a></p></div>`);
}

function renderOffline() {
  $("meta").innerHTML = `<span class="chip offline"><span class="dot"></span>${esc(S.net.label)}: not reachable</span>`;
  showOnly(`<div class="card empty"><h2>Can't reach the chain</h2>
    <p class="muted" style="margin-bottom:14px">Nothing answered at <span class="mono">${esc(S.net.rpc)}</span>. ${S.netKey === "localhost" ? "Start the local chain and the demo with:" : "The network may be down, or blocked on this connection."}</p>
    ${S.netKey === "localhost" ? '<div class="code-block">npm run demo</div>' : ""}
    <p style="margin-top:14px"><button class="btn secondary" onclick="location.reload()">Try again</button></p></div>`);
}

function renderEmpty(title, body) {
  showOnly(`<div class="card empty"><h2>${esc(title)}</h2><p class="muted">${esc(body)}</p></div>`);
}

// ---------------------------------------------------------------- wiring
document.addEventListener("click", (e) => {
  const tab = e.target.closest(".tab");
  if (tab) selectTab(tab.dataset.tab);
  const go = e.target.closest("[data-goto]");
  if (go) {
    selectTab(go.dataset.goto);
    window.scrollTo({ top: 0, behavior: "smooth" });
  }
  const cp = e.target.closest("[data-copy]");
  if (cp) {
    navigator.clipboard?.writeText(cp.dataset.copy);
    cp.textContent = "Copied";
    setTimeout(() => (cp.textContent = "Copy"), 1200);
  }
});
document.addEventListener("keydown", (e) => {
  const tab = e.target.closest?.(".tab");
  if (!tab || !["ArrowRight", "ArrowLeft"].includes(e.key)) return;
  const tabs = [...document.querySelectorAll(".tab")];
  const next = tabs[(tabs.indexOf(tab) + (e.key === "ArrowRight" ? 1 : tabs.length - 1)) % tabs.length];
  next.focus();
  selectTab(next.dataset.tab);
});
document.addEventListener("mouseover", (e) => {
  const t = e.target.closest("[data-tip]");
  const tip = $("tooltip");
  if (!t) return (tip.hidden = true);
  tip.textContent = t.dataset.tip;
  tip.hidden = false;
  const r = t.getBoundingClientRect();
  tip.style.left = Math.min(window.innerWidth - 270, r.left + r.width / 2) + "px";
  tip.style.top = r.top - 34 + "px";
});
$("network").addEventListener("change", (e) => {
  location.search = "?network=" + e.target.value;
});
$("refresh").addEventListener("click", () => location.reload());
window.addEventListener("hashchange", () => S.info && selectTab(location.hash.slice(1)));

load().catch((e) => {
  console.error(e);
  showOnly(`<div class="card empty"><h2>Something went wrong reading the chain</h2><p class="muted">${esc(e.message)}</p>
    <p style="margin-top:14px"><button class="btn secondary" onclick="location.reload()">Try again</button></p></div>`);
});
