# Handoff: build the agent swarm, the measurements and the write-up

This is the brief for continuing the project in Claude Code on Armaan's Mac. Read all of it before changing anything.

## The project in one paragraph

A Presidential SI Challenge entry (Trailblazer track, high school). The PDF and video are due **Dec 23, 2026 at 2pm PT**, and registration with the adult Team Leader closes **Dec 18**. The design is a verification and audit layer for paper-based elections: paper ballots stay the official record, and a permissioned-write, public-read rollup that settles to Ethereum holds encrypted ballot records, voter-list fingerprints and tally proofs. No IDs or SSNs go on-chain, even hashed; eligibility uses zero-knowledge proofs. A five-agent AI swarm audits the public record: a flag counts only when two differently built agents agree, a human board decides, and no agent sees a ballot or holds a key. Remote voting is only for low-stakes pilots (ASB, YBA chapters). The architecture doc is the Claude Doc "National voting protocol architecture" at https://claude.ai/artifact/4nJMYZkcc6jSWaLgRyV8pS. Read it if you have a docs connector; the essentials are in this file.

The honest claim for the PDF: "a verification and audit layer for paper-based elections, with remote voting only for low-stakes pilots." Never claim "no recounts" or "vote on your phone in the midterms".

## What exists (all on `main`)

| Path | What it is |
|---|---|
| `contracts/` | Five contracts: `ElectionRegistry` (elections, counties, precincts, phases, k-of-n trustee key generation with Feldman commitments and Schnorr proofs, board sign-off, certification), `VoterListRoot` (Merkle roots of voter commitments, with added/removed counts), `BallotBoard` (append-only encrypted ballots, chained tracking codes, homomorphic sum, check-ins, Semaphore ZK eligibility for pilot mode), `TallyVerifier` (Chaum-Pedersen decryption shares, Lagrange combine, checks counts on-chain), `AuditSeed` (commit-reveal seed from the board, on-chain sample selection, paper comparisons, audit outcome). `lib/` has BN254 precompile wrappers and proof verifiers. |
| `lib/crypto.js` | Off-chain crypto that matches the contracts' transcripts: DKG, ElGamal encryption, proofs, tracking codes, sampling. |
| `test/` | 36 Hardhat tests, including real Semaphore proofs. `npx hardhat test` must stay green. |
| `scripts/simulate.js` | Full simulated election with fake data and planted attacks (`ATTACK=none|drop|stuff`). Local: 65 voters, fresh deploy. Testnet: reuses `deployments/<network>.json`, makes nine role wallets in `.testnet-wallets/` (git-ignored), 27 voters, audit capped at 12 draws. Writes `demo/out/run-<attack>[-<network>].json`. |
| `demo/agents/` | Two **placeholder** checks (count rules, receipt chain) behind a small interface. The real swarm replaces these. |
| `demo/` | Static verification page with seven tabs and a browser-side re-check (`demo/lib/bn254.js`, written separately on purpose). `demo/config.js` lists networks. |
| `deployments/arbitrumSepolia.json` | Live deployment on Arbitrum Sepolia, deploy block 334501475, deployer `0xe56CAa3DC6b3F7F83778f31E57c93De64ce969D7`. |

Commands: `npm test`, `npm run demo[:drop|:stuff]` (local chain + page), `npm run sim:arb[:drop|:stuff]` (testnet run), `npm run page` then `http://127.0.0.1:8080/?network=arbitrumSepolia`, `npm run wallet -- --network arbitrumSepolia`.

Known gaps already documented in the README: no DKG complaint round, one contest per election, one scanner chain per precinct, no Benaloh challenge, ballot validity proofs not generated yet (the `validityProof` field is empty bytes).

## Ground rules

1. **Keys.** Never ask for, print, read or paste a private key or recovery phrase. The deploy key lives in Hardhat vars (`npx hardhat vars set DEPLOYER_KEY`), which Armaan runs in Terminal themselves. Never run `vars set` or `vars get` yourself. Never commit `.testnet-wallets/`, `.env` or anything with a key in it. Check `git status` before every commit.
2. **Testnet ETH.** Runs on Arbitrum Sepolia spend test ETH from Armaan's wallet (about 0.001 ETH per run after the first). Say before you start a testnet run. Do the many-run measurement on the local in-process chain, never on the testnet.
3. **No agent writes to the chain.** Agents only read public data: chain events and state, voter-reported tracking codes, and published office change logs. They never get ciphertexts' plaintexts, trustee shares, or which voter cast what. Keep it that way in code, not just in comments.
4. **Two to flag.** A finding becomes a flag only when two detectors that are built differently report the same problem in the same scope. "Built differently" means a different method (rule-based vs statistical vs language model) or a different data source, not two copies of one rule. Single findings are logged and shown, never escalated.
5. **Humans decide.** Flags go to the simulated bipartisan board. Board decisions stay labeled "simulated" everywhere.
6. **Stay honest in numbers.** Never invent results. Every number in the README, page or PDF comes from a script that wrote it to a file.
7. **Keep `npx hardhat test` green**, and add tests for each new piece. Don't change the contracts unless a step below says so; if you think one must change, ask first.
8. **Writing style for docs, UI copy and commit messages:** plain words, sentence-case headings, active voice, no em dashes, no hype. If the `/unslop` skill is installed, apply it to anything written for people.
9. Commit in small steps to `main` with clear messages and push. Show Armaan the commands for anything they have to run themselves.

## Step 0: confirm the testnet run

1. `git pull`, then `npm run sim:arb:drop`. Expect one flag in precinct 202 and a full hand count.
2. `npm run page`, open `http://127.0.0.1:8080/?network=arbitrumSepolia`, click "Run all checks" on the Overview tab.
3. If the page can't reach the Arbitrum RPC from the browser (CORS), add a `/rpc` proxy route to `scripts/serve-demo.js` that forwards JSON-RPC POSTs only to the configured network's RPC URL, and point `demo/config.js` at it. Read-only methods only (`eth_call`, `eth_getLogs`, `eth_blockNumber`, `eth_chainId`, `eth_getBlockByNumber`); reject anything that sends a transaction.
4. Commit `demo/out/run-drop-arbitrumSepolia.json` so the testnet run is part of the record.

## Step 1: ballot validity proofs

Each encrypted ballot is one ElGamal ciphertext per candidate. Today nothing proves a ciphertext encrypts 0 or 1, or that a ballot has at most one 1. Add that, so the proof auditor has something real to check.

- In `lib/crypto.js`: a disjunctive Chaum-Pedersen proof that each selection encrypts 0 or 1, plus a proof that the sum of selections encrypts 0 or 1 (blank or one choice). Use the same Fiat-Shamir style as the contracts (keccak over `abi.encode`, reduced mod the group order), with a context that binds the election id, precinct and selection index.
- Define a byte encoding for `validityProof` (ABI-encode a struct is simplest) and document it in `docs/validity-proofs.md`.
- `scripts/simulate.js` generates the proof for every ballot. Add an attack `ATTACK=overvote` where an office posts a ballot that encrypts 2 for one candidate, with a forged or missing proof.
- Contracts stay unchanged: `validityProof` is already published bytes and already part of the tracking code. On-chain verification would cost about 200k gas per ballot; say in the README that the proof auditor and anyone else check it off-chain.
- Tests: valid proofs verify, a ballot encrypting 2 fails, a proof copied onto another ballot fails.

## Step 2: the five-agent swarm

Replace `demo/agents/` with an `agents/` package. Keep the interface small: each agent exposes `id`, `name`, and a list of detectors; each detector has `builtAs` (`"rules"`, `"statistics"` or `"language model"`) and `run(observation) -> findings[]`, where a finding is `{ agent, detector, kind, scope, severity, evidence, detail }`. `scope` is a canonical string such as `precinct:202` or `county:2`, so findings from different agents can be matched. A swarm module merges findings, applies the two-to-flag rule from the ground rules, and writes `demo/out/flags-<run>.json`.

The observation is built only from public data (extend `demo/agents/observe.js`): chain events from the election's first block, precinct state, roots and their update history, voter-reported codes, and the off-chain change logs offices publish.

| Agent | Watches | Detectors (at least two, built differently) | Flags |
|---|---|---|---|
| Roll watcher | `RootPosted` history and the office change logs whose hashes are on-chain | Rules: change-log hash matches the on-chain hash, sizes add up, the same commitment appears in two counties' logs. Statistics: update bursts and odd-hour updates against the county's own baseline. | Duplicate enrollments, bursts, updates at odd times, logs that don't match their hash |
| Posting watcher | Ballots posted per precinct, check-ins, receipts | Rules: posted vs check-ins (the current count check). Independent: rebuild code chains and match receipts (the current receipt check). Statistics: posting-time spikes. | Gaps, stuffing, receipts that never appear (censorship), timing spikes |
| Proof auditor | Every ballot and tally proof | Rules, with code written separately from `lib/crypto.js` (reuse the approach of `demo/lib/bn254.js`): verify each validity proof, recompute the encrypted sum, verify DKG Schnorr proofs and decryption shares, recombine and solve for counts. | Any proof that fails, explained in plain language for reporters |
| Audit planner | Margin, plan, seed, comparisons | Rules: recompute the sample indices from the seed. Statistics: recompute the sample size from the margin (Kaplan-Markov or the Stark ballot-comparison formula already in `simulate.js`) and the risk measure from the recorded discrepancies. | A plan smaller than the margin needs, an audit closed as "risk limit met" when the math says it isn't, sampled paper that doesn't match |
| Voter helper | Questions and public claims | Language model answering only from `agents/voter-helper/sources/` (an official FAQ you write) plus chain lookups, and a rules check of claims against the record (for example, "precinct 101 had 40 ballots" vs the on-chain count). | Claims going viral that the public record contradicts |

Add simulated inputs for the new attacks in `scripts/simulate.js`: `dupenroll` (one identity enrolled in two counties), `rollburst` (a burst of additions at 3am), `auditcheat` (an office records "matches" for a sampled ballot that has no paper), `misinfo` (a fake viral claim). Keep the existing `drop` and `stuff`, and `overvote` from Step 1.

### The language-model part

- Cheap checks run on everything. The model runs only on what they flag, and on the voter helper's questions. Write that in the README; it is part of the energy and cost argument in the doc.
- Before writing any SDK code, **load the `claude-api` skill** and follow it for SDK calls, model ids, structured outputs and error handling. Use the official `@anthropic-ai/sdk` package. Put the model id in one config constant (`agents/config.js`), with the default the skill recommends, overridable by an `NVP_MODEL` environment variable. Use structured outputs so each response is validated JSON (finding or explanation, `confidence`, `citations` to the evidence ids you passed in). Check the stop reason before reading content.
- What the model sees: the detector's structured evidence and the public facts it cites. Never ciphertexts, never anything that could identify a voter.
- It must work with no credentials: if none are configured, the swarm runs rules and statistics only, and the page says the language-model detectors were off for that run. Credentials: Armaan runs `ant auth login` themselves (or sets `ANTHROPIC_API_KEY`). Don't ask them to paste a key into the chat. If Claude Code warns that its own `/login` is expiring, tell them to run `/login` first.
- Log tokens used per call, so the measurement step can report cost.

## Step 3: measurement (this is the Use and Validation evidence, 20 points)

Write `scripts/measure.js`. It runs on the in-process Hardhat chain (fast, free) and loops over attacks (`none` plus every planted attack) and seeds (at least 30 per attack; make it a flag). For each run, record:

- whether the planted attack was flagged (two agents agreed), and by which agents
- false flags (a flag on an honest run, or on a scope with no attack)
- single-agent findings that did not become flags
- time to flag, in phase and in blocks after the attack's transaction
- language-model calls and tokens, when the model is on

Write `results/runs.csv` and `results/summary.json`, then generate `results/summary.md` with per-agent and swarm tables: detection rate, false flags per run, median time to flag. Produce two or three charts (detection by attack and agent; false flags, swarm vs single agents). Run the rules-only swarm at full scale. Run the model-on swarm on a smaller sample and say how many runs. Don't fake or round away failures; a missed attack is a finding for the "what failed in testing" section.

## Step 4: page and repo

- The Flags tab shows each agent, its detectors, how it was built, findings, flags and board decisions. Keep the "placeholder" wording out once the real swarm is in.
- Add a "Results" tab, or a section of the Overview, that reads `results/summary.json`.
- Update the README: the swarm, the attacks, how to reproduce `results/`, and the known gaps.
- Re-record a short walkthrough if Armaan asks (Playwright with `recordVideo`; captions overlaid only in the recording).

## Step 5: the PDF and the video

Draft `docs/paper-draft.md` in the challenge's required section order (check the official scoring guide for Trailblazer; the doc lists the rubric: SI Solution 20, Use and Validation 20, Research Supporting Novelty 15, Process and Learning 15, Challenge Definition and National Relevance 10, Safety 10, Video Quality 10). Ten pages maximum. Use only numbers from `results/`. Group Safety under physical safety, emotional safety and data security, as the doc says. Cite the sources listed in the doc (National Academies 2018, Park et al. 2021, the Voatz paper, VVSG 2.0, ElectionGuard, MACI, Semaphore, ISO 18013-5/7). Armaan edits and owns the final text.

Video, under 4 minutes: the problem, paper as the record, the testnet demo, a planted attack caught by two agents, a human decision, and the honest limits. The video link goes on the PDF's title page.

## Definition of done

- `npx hardhat test` green, with new tests for validity proofs and each agent.
- `npm run demo:<attack>` works for every attack. Flags appear only when an attack is planted, or the false flags are reported as such.
- `results/` regenerated by one command and referenced by the README and the paper draft.
- A testnet run committed in `demo/out/`.
- Nothing secret in git.

After each step, tell Armaan in a few lines what changed, what you verified (with the real output), and what they have to do, if anything.
