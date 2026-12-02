# National voting protocol: testnet contracts

This is the smart-contract layer of a verification and audit system for paper-based elections. It is the testnet prototype for a Presidential SI Challenge entry in the Trailblazer track. Paper ballots stay the official record. The chain is a public, append-only record that anyone can check. Only election offices can write to it, anyone can read it, and it is built to run on a rollup that settles to Ethereum.

It covers the five contracts the architecture doc marks for testnet. The voter and election-office scripts and the five-agent audit swarm are not built yet. They will run against these contracts.

## The five contracts

| Contract | Flow phase | What it does |
|---|---|---|
| `ElectionRegistry` | 1. Set up, 7. Certify | Creates elections, accredits county offices, maps precincts to counties and moves the election through its phases. Trustees build the election key here with a k-of-n distributed key generation, so nobody ever holds the whole secret. The bipartisan board signs certification here. |
| `VoterListRoot` | 2. Enroll | Each county posts the Merkle root of its list of voter commitments. It never posts names, ID numbers or SSNs, hashed or otherwise. Every update logs how many entries were added and removed, which is what the roll watcher reads. Roots freeze when voting starts. |
| `BallotBoard` | 4. Post | Append-only encrypted ballots. In official elections, county offices post scanner exports after polls close. Each tracking code chains to the previous ballot in its precinct, so a dropped ballot breaks every later receipt. The board keeps a running encrypted sum per candidate. |
| `TallyVerifier` | 5. Tally | Trustees post decryption shares of the encrypted sum, each with a Chaum-Pedersen proof. With k shares, anyone submits the counts and the contract checks them. No single ballot is ever decrypted. |
| `AuditSeed` | 6. Audit | Board members commit to secrets and then reveal them, which builds the public random seed for the risk-limiting audit. The contract computes which ballots are sampled, so an office can't pick its own. Offices record each paper-versus-record comparison. |

`SemaphoreVerifier` comes straight from `@semaphore-protocol/contracts`. I reused it instead of writing new ZK code.

## Rules the code enforces

- AI agents hold no role in any contract. A test checks that an agent address can't post, check in or change phase.
- Phases only move forward. Each step checks that the previous phase's work is done. Tally waits for every precinct to close, and Audit waits for a verified tally.
- Nothing posts during Voting in official mode. Voting machines stay air-gapped, as VVSG 2.0 requires.
- Certification needs a closed audit and a board quorum that signed the same report hash. That report lists every agent flag and the board's decision on it.
- Official elections must audit paper. Pilot mode skips the paper audit, and it is only for ASB or YBA chapter elections.

## Pilot mode (ZK eligibility)

In pilot elections a voter's app posts its own encrypted ballot with a Semaphore v4 proof. The proof shows the voter is on their county's list without saying which entry. The nullifier is scoped to the election, so one identity votes once across every county. The proof's message is a hash of the ballot, so nobody can lift a proof and attach it to a different ballot.

## Cryptography, in plain terms

Ballots use exponential ElGamal on the BN254 curve, the curve the EVM has precompiles for. It is the same family of scheme ElectionGuard uses. Encrypted ballots add up without being decrypted. Trustees then decrypt only the sum, and the contract checks each step with the precompiles.

What the contracts do not check on-chain: that every ballot encrypts exactly one 0-or-1 choice. Each ballot carries a `validityProof` field for that. The proof auditor agent and any outside verifier will check those proofs off-chain with separately written code. The tally contract still rejects totals larger than the ballot count.

`lib/crypto.js` is the JavaScript side. It builds the same proof transcripts the contracts hash.

## Run it

```bash
npm install
node scripts/fetch-zk-artifacts.js 16   # Semaphore proving files, from npm
npx hardhat test                        # 36 tests
npx hardhat run scripts/deploy.js       # local deploy
```

Hardhat compiles with the `solc` npm package, so it works on networks that block the normal compiler download.

## Demo

One command starts a local chain, runs a full simulated election with fake data, and serves a page that reads the chain.

```bash
npm install
node scripts/fetch-zk-artifacts.js 16
npm run demo          # honest run
npm run demo:drop     # county 2 skips one ballot record in precinct 202
npm run demo:stuff    # county 1 adds 3 ballots in precinct 101
```

Then open http://127.0.0.1:8080/. Ctrl-C stops the chain and the page.

The simulation (`scripts/simulate.js`) runs all seven phases. It enrolls 65 synthetic voters (`V-0001` and up) in three counties as Semaphore identities. About 85% vote on paper, and the scanner prints each voter a tracking-code receipt. Then offices post, voters look up their codes, trustees decrypt the total, the board builds the audit seed, offices compare the sample with paper, and the board and state certify. Every step, every receipt and every flag goes to `demo/out/run-<attack>.json`. The log never records how anyone voted.

The five-agent swarm isn't built yet. Two placeholder checks in `demo/agents/` stand in for it. One compares ballots posted with poll-book check-ins. The other ignores check-ins: it recomputes each precinct's tracking-code chain and matches voter receipts. A flag counts only when both report the same problem in the same precinct. The board then decides, and an upheld flag orders a full hand count of the paper. The real agents will plug into the same interface in `demo/agents/index.js`.

Results from seed 7:

| Run | Flags | Tally on the board | Paper | Audit outcome |
|---|---|---|---|---|
| honest | 0 | 18 / 27 / 9 | 18 / 27 / 9 | risk limit met |
| drop | 1, missing ballots in 202 | 18 / 26 / 9 | 18 / 27 / 9 | full hand count |
| stuff | 1, excess ballots in 101 | 18 / 30 / 9 | 18 / 27 / 9 | full hand count (2 sampled records had no paper) |

### The page

The page has seven tabs. Each one says where its data comes from: the public chain, or the simulation log (paper ballots, receipts, the planted attack and the checks' report, which only a simulation knows).

- **Overview:** the result, ballot count, flags and audit outcome up top, then the seven phases with the on-chain evidence for each. A "Re-check it yourself" button makes the browser redo the math from public data. It rebuilds every tracking-code chain, re-adds the encrypted ballots, recombines the trustees' shares to recover the counts, and recomputes the audit sample. That code (`demo/lib/bn254.js`) is separate from both the contracts and `lib/crypto.js`.
- **Check my ballot:** look up a tracking code, or click any receipt from the run.
- **Precincts:** check-ins vs ballots posted per precinct, and each county's voter-list root.
- **Tally:** the checked ledger total next to the paper count, and which trustees' shares were used.
- **Flags:** what each check found, and how two agreeing checks become a flag for the board.
- **Audit:** the seed ceremony, paper mismatches first, and the board's certification sign-off.
- **Public record:** contract addresses and every event for the election in plain English.

In an attack run, the re-check shows the math passing and the receipts failing. That's the point the demo makes. The cryptography proves the count matches what was posted. Only receipts, check-ins and paper catch what was never posted, or posted without a voter behind it.

### Testnet-ready, not wired yet

`demo/config.js` lists the local chain, Arbitrum Sepolia and OP Sepolia. Pick one with the dropdown or `?network=arbitrumSepolia`. Until a network has a deployment file, the page shows "not deployed yet" with the command to run. The page only reads, never asks for a wallet, and reads events in block ranges that public RPCs accept, starting from the `deployBlock` the deploy script records.

The receipt check assumes every voter looks up their code. In a real election only some voters do, so it would catch a dropped ballot only when an affected voter checks.

### Deploy to a public L2 testnet

Use a MetaMask account made only for this project, funded with Arbitrum Sepolia test ETH from a faucet. On your own computer, in this folder:

```bash
npx hardhat vars set DEPLOYER_KEY        # paste the account's private key when asked
npm run wallet -- --network arbitrumSepolia   # shows the address and test ETH balance
npm run deploy:arb
```

Hardhat keeps the key in its own settings on your computer, outside this project, so it never lands in git or your shell history. Remove it later with `npx hardhat vars delete DEPLOYER_KEY`. Addresses land in `deployments/arbitrumSepolia.json`, and the deployer becomes the simulated state election office.

### Run the simulated election on the testnet

The contracts are live on Arbitrum Sepolia (addresses in `deployments/arbitrumSepolia.json`). With the deploy key set as above:

```bash
npm run sim:arb:drop      # or sim:arb (honest) or sim:arb:stuff
npm run page              # then open http://127.0.0.1:8080/?network=arbitrumSepolia
```

Your deploy wallet acts as the state office. On the first run it creates nine role wallets (three trustees, three board members, three county offices) and sends each a little test ETH. Their keys stay in `.testnet-wallets/`, which git ignores. Every step is a real testnet transaction, so the testnet election is smaller (27 voters) and the audit sample is capped at 12 draws. The log says when the cap applied. A run takes about 61 transactions and 9.5M gas. The first run also spends about 0.016 test ETH funding the role wallets.

## Measured gas (local Hardhat, 3 candidates)

| Action | Gas |
|---|---|
| Post a batch of 6 ballots (`postBatch`) | about 476k to 872k, roughly 100k per ballot |
| Pilot ballot with ZK proof (`castPilot`) | about 440k to 680k |
| Trustee decryption share (`postDecryptionShare`) | about 200k to 380k |
| Verify and accept the tally (`finalize`) | about 220k to 330k |
| Record one audit comparison | about 143k |

## Known gaps, stated up front

- The trustee key generation has no complaint round. If a dealer sends a trustee a bad share, the trustee detects it off-chain but can't contest it on-chain yet.
- One contest per election, up to 8 candidates.
- One scanner chain per precinct.
- Voters can't yet challenge the scanner's encryption (a Benaloh challenge). The paper audit is what catches a scanner that encrypts the wrong choice.
- The seed survives one honest board member. A member who withholds a reveal can force a choice between two seeds, and the chain shows who withheld.
- No contract has been audited by a professional. This is a testnet prototype, not something to run a real election on.
