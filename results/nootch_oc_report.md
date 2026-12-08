# Real-World Case Study: TrustGate GenAI Audit on `nootch-oc`

- **Repository:** `nootch-oc (SwiftPM macOS application)`
- **Indexed Source Files:** **388** ({'py': 0, 'js': 0, 'java': 0, 'swift': 388})
- **Single-Pass Parallel Import Index Time:** **75.31 ms** (`O(files)`)
- **SwiftPM Dependencies Found (`Package.resolved`):** **22**
- **Branch-Tracked Unpinned Dependencies (Missing `V`):** **5**
- **Live OSV Advisory Matches:** **2**
- **Semantic Exploitability Analyses (openai/gpt-6.2-sol):** **1**

## Live OSV Advisory Verdicts
| Package | Version | Advisory | Raw LLM | Final Gated Verdict | AST Reachability |
|---|---|---|---|---|---|
| `github.com/sparkle-project/sparkle` | `2.9.2` | `GHSA-g3hp-f6mg-559v` | `NOT_AFFECTED_CONFIRMED` | **NOT_AFFECTED_CONFIRMED** | `REACHABLE_DIRECT (NotchNook/AppDelegate.swift:L10)` |
| `github.com/apple/swift-asn1` | `1.7.0` | `GHSA-w8xv-rwgf-4fwh` | `NOT_AFFECTED_CONFIRMED` | **NOT_AFFECTED_CONFIRMED** | `DECLARED_ONLY` |

## Real-World Branch-Tracked Unpinned Packages (Missing Version `V`)
- `github.com/lo-cafe/codeeditor` — Unpinned branch in `Package.resolved` (Reachability: `REACHABLE_DIRECT`, 7 Swift import sites) → **TrustGate enforces `INSUFFICIENT_EVIDENCE` if any advisory matches!**
- `github.com/sindresorhus/launchatlogin-modern` — Unpinned branch in `Package.resolved` (Reachability: `REACHABLE_DIRECT`, 1 Swift import sites) → **TrustGate enforces `INSUFFICIENT_EVIDENCE` if any advisory matches!**
- `github.com/ejbills/mediaremote-adapter` — Unpinned branch in `Package.resolved` (Reachability: `REACHABLE_DIRECT`, 1 Swift import sites) → **TrustGate enforces `INSUFFICIENT_EVIDENCE` if any advisory matches!**
- `github.com/lo-cafe/richtextkit` — Unpinned branch in `Package.resolved` (Reachability: `REACHABLE_DIRECT`, 7 Swift import sites) → **TrustGate enforces `INSUFFICIENT_EVIDENCE` if any advisory matches!**
- `github.com/lo-cafe/settings` — Unpinned branch in `Package.resolved` (Reachability: `REACHABLE_DIRECT`, 32 Swift import sites) → **TrustGate enforces `INSUFFICIENT_EVIDENCE` if any advisory matches!**

## GenAI 2-Role Semantic Exploitability Reasoning (Real Swift Code)
### `github.com/sparkle-project/sparkle` (`GHSA-g3hp-f6mg-559v` at `NotchNook/AppDelegate.swift:L10`)
- **Semantically Exploitable:** `UNCERTAIN_NEEDS_REVIEW`
- **Prosecutor Argument:** The non-Setapp branch declares an SPUStandardUpdaterController, stronger evidence of an intended updater integration than an import alone. If the shipped controller runs an affected Sparkle helper, the missing peer validation would be in that helper; AppDelegate need not expose an XPC endpoint itself.
- **Skeptic Critique:** The snippet ends before controller initialization and shows neither the resolved Sparkle version nor the contents of the shipped app. SETAPP_BUILD excludes this specific integration, but does not prove Sparkle is absent elsewhere. Review the dependency lockfile, updater initialization, and packaged helper before concluding that the vulnerable path is reachable.
- **Exploit Preconditions:** For the updater path shown, the shipped build must omit SETAPP_BUILD, bundle an affected Sparkle version, and run an update flow that reaches the vulnerable AppInstaller listener state. An unauthorized local process must also be able to reach that listener under the deployed macOS configuration. The snippet does not establish these runtime conditions.
- **Code-Level Mitigation:** Upgrade to a Sparkle release that fixes GHSA-g3hp-f6mg-559v and verify that the shipped app contains the patched installer helper. If maintaining a fork, enforce the required peer authorization on every new AppInstaller XPC connection, regardless of installation stage.

