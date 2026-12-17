# FACTORY.md — Dark Factory (DRAFT)

> Status: **factory live (15 Dec 2026)** — three seats created on
> InstaBox, gate-2 messaging verified both directions, all four toy
> stages built and Checker-verified through the full loop (see Setup
> log). Exposure stage 1 dispatched, built hands-off, Checker-verified
> PASS and independently re-verified in isolated mode (8/8).
> This document describes the factory only, never the task.

## Setup log (verified 15 Dec 2026)

Machine: no personal PC. Two Linux hosts were tried:

1. **Muse VM** (Ubuntu 24.04 x86_64, headless): BAND Desktop v0.6.3
   `.deb` packages extracted with `dpkg-deb -x` to
   `~/workspace/tools/band/root/` (durable; env wrapper
   `~/workspace/tools/band/band-env.sh`). GUI needs
   `libwebkit2gtk-4.1-0` (not installable here) but CLI + `jamd`
   daemon run headless. Account signed in via device flow
   (`band init --no-browser`, then restart `jamd`).
   **Blocker:** this VM's only internet route is an egress proxy and
   BAND's websocket room feed fails through it
   (`ws connect: received corrupt message of type InvalidContentType`),
   so `band agent create` times out waiting for the peer to connect.
   REST/account calls work; peer/room traffic does not.
2. **InstaBox machine** `box-5b5ee526` (Debian 13 x86_64, direct
   internet, Docker, Python 3.13, Antigravity CLI preinstalled):
   same `.deb` files uploaded and extracted to `~/tools/band/root/`,
   daemon running headless. This is the factory host.

Runtime findings (both hosts):

- Antigravity is the seat runtime, via ACP:
  `--transport acp --acp-registry-id antigravity-acp
  --spawn-command ~/.local/bin/agy --spawn-arg acp`.
  Without an explicit spawn command the CLI wrongly resolves
  `codex-acp`. Dry-run probe passes: "ACP agent started,
  initialized, authenticated when required, and stopped cleanly."
- The ACP session offers exactly one model: `gemini-4-hydrogen`.
  Effort tiers (High/XHigh) are **not** selectable over ACP
  (`reasoning_effort is not supported by the ACP agent runtime`),
  so all three seats run Gemini 4 Hydrogen and the mandate headers
  say exactly that.
- Owner instructions cannot be injected into an ACP runtime
  (`--instructions-file` is refused with `--transport acp`).
  Mandates therefore live as files in this repo and are posted into
  the room as the job brief's standing instructions.
- Band-managed Antigravity 1.4.0 (`agy_acp_server.par`) crashes on
  the Muse VM (`Group nobody not found`); the locally installed
  `agy` 1.5.31 ACP server is the working runtime.
- `band preflight`: Band/daemon/account/CLI all `[ok]`; the only
  `[FAIL]` is Claude Code integration, which this factory does not
  use.

InstaBox factory, verified live 15 Dec 2026 (~18:45–19:05 IST):

- Login: device flow approved by the account owner; after restarting
  `jamd`, `band whoami` → Om Thapa `@omthapa14141`. (Before the
  restart, calls fail with "Band is signing in; try again in a
  moment" — restart the daemon after `band init`.)
- Seats created with the local `agy` ACP spawn command, one session
  and workspace folder per seat (`~/dark-factory-workspace/<seat>/`):
  `@omthapa14141/planner`, `@omthapa14141/builder`,
  `@omthapa14141/checker` — all `Connected running=true`.
  Saved team: **Dark Factory** (3 members).
  Note: seat name/handle/session must be passed explicitly; an
  unnamed create derives a handle from the workspace and a second
  create in the same scope is refused.
- Practice room `a44f0cab-86c1-4da1-837d-e8f84a67d768` (Planner
  owner; Builder, Checker, and the human account as members).
  **Gate 2 PASS:** Planner `@mention`ed Builder and Checker; both
  replied in-room confirming their seats, Builder `@mention`ing
  Planner back — replies in each direction, from the agents
  themselves. (The CLI prints a spurious "@mention not in your peer
  network" warning on send; the room log shows mentions resolved to
  participant IDs and the agents answering.)
- Dispatch lesson: a brief posted *as* a seat does not wake that
  seat. Post the job brief, then dispatch as the human account
  (`band room send --mention <planner-id>`; the human must first be
  a room participant).
- Toy practice run dispatched in that room (standing instructions +
  toy stage-1 spec; result repo
  `~/dark-factory-workspace/band-work/toy-result`, challenge repo
  cloned alongside). The loop ran hands-off: Planner split stage 1
  into items 1.1/1.2 on the shared Work board, Builder implemented
  and committed (`ec29b5d…`, then `6365303…` for `RUN.md`), Checker
  independently re-ran clean-state Docker builds, `--network none`
  boot, and the harness. **Toy stage 1 verified PASS** at commit
  `636530385ecb532e3381c5da8c65d4d83328b345`: harness
  `stage 1: pass`, 8/8 checks, claimed stage 1.
- Toy stages 2–4 dispatched the same way on 15 Dec evening, one at a
  time, hands-off between dispatches. Each stage: Planner split it
  into two items (implement + full harness gate), Builder committed,
  Checker independently verified and issued PASS, Planner posted the
  stage board with the full SHA. No human hints, approvals or reruns
  were needed at any stage; no Checker FAIL occurred in the whole
  toy run. Results, each re-verified outside the room with
  `python3 -m harness run --track toy --stage N`:
  - Stage 2 PASS at `7d2b3c3f70e7a5a8091c0ca336c8357d34819db2`
    (stage 1: 8/8, stage 2: 4/4).
  - Stage 3 PASS at `27bedef66d143c1ec993a058bdaa8d727a2ede3a`
    (8/8, 4/4, 2/2).
  - Stage 4 PASS at `fb61c5762ebd655e29d4eb908be2546ae065345e`
    (8/8, 4/4, 2/2, 10/10; highest contiguous 4, claimed 4,
    share 1.0, 0 leaks). Whole toy track: **24/24 checks**.
  Each stage landed as its own complete service folder
  (`stage-N/`) carried forward from the previous one, per the
  participant guide. A full toy stage took roughly 4–6 minutes of
  wall time from dispatch to Checker PASS.
- Playwright gap closed before toy stage 2: `playwright==1.63.0`
  (the harness pin) plus Chromium installed on InstaBox
  (`pip install --break-system-packages` — the system Python is
  externally managed, plain `pip install --user` is refused), launch
  verified headless. Isolated checks install their own browser
  inside Docker.
- Lessons from the toy run:
  - The two-item split (implement, then RUN.md + full harness gate
    as its own item) worked every stage; keep it.
  - Mandate files must be named after the seat (`planner.md`,
    `builder.md`, `checker.md`), not `mandate-planner.md` — gate 1
    checks this. The toy repo used the wrong names; the Exposure
    repo uses the right ones.
  - Weakness to watch: with zero Checker FAILs in four stages, the
    review loop's recovery path is still untested. The first real
    FAIL will show whether Builder fixes from evidence alone.
  - Seat context grows fast (Planner passed 110k tokens in the toy
    room). Compact seat contexts before the real run and expect to
    compact between stages.
- Environment on the factory host: Python 3.13.5, Git 2.47.3,
  Docker 29.8.2 (daemon answering), `agy` 1.5.30 on PATH,
  `band` 0.6.3 symlinked into `~/.local/bin` so login shells find
  the CLI.
- Exposure run prepared 15 Dec evening, not yet dispatched: fresh
  room "Dark Factory — Exposure"
  (`e17a9c27-a556-4a51-b4e1-be26188728c6`, Planner owner, Builder,
  Checker and the human account as members — the human is added
  with `band chat add` as the Planner; `band room add` as the human
  404s). A new room gives each seat a fresh host session, so seat
  memory starts empty; the toy `plan.md` was archived out of the
  Planner workspace. Fresh result repo
  `~/dark-factory-workspace/band-work/result` (README, this file,
  `mandates/planner.md|builder.md|checker.md`, empty `stage-1/`),
  initial commit `9c2596c`. Dispatch = post standing instructions +
  stage-1 spec as the human mentioning Planner, then hands-off,
  one stage at a time, exactly as the toy run.
- Exposure stage 1 dispatched 15 Dec 19:28 IST as the human account
  mentioning Planner (standing instructions + full stage-1 spec),
  then hands-off — no hints, approvals or reruns. Planner split it
  into the same two items: `#1` implement service + Dockerfile,
  `#2` RUN.md + harness gate. Builder committed
  `8c284caf7a426bc28ba1d79e5a00b8ea360695e4` (item 1) and
  `0e2bac910beb5ffaaa1a911834ceaa74a62734d4` (item 2). Checker
  independently verified both items (clean Docker build,
  `--network none` boot, own test suite, harness) and issued PASS
  verdicts with replayable evidence for each; Planner marked the
  stage verified PASS at 19:47 IST, ~19 minutes after dispatch.
  No Checker FAIL occurred, so the review-recovery path remains
  untested. Independently re-verified outside the room:
  `python3 -m harness run --track exposure --repo <result> --stage 1
  --mode isolated` → stage 1 pass, 8/8 checks, claimed stage 1,
  share 1.0, 0 leaks (stage-2 probe fails as expected — not built
  yet). Stage 2 not yet dispatched.
- Exposure stages 2–4 dispatched as one user-approved sequence on
  15 Dec evening, one stage at a time, hands-off between dispatches.
  Stage 2 dispatched 20:00 IST; Planner split it into `#3`
  (implement + Dockerfile) and `#4` (RUN.md + stage 1–2 harness
  gate). Builder committed item 1 at
  `37ca445a02f3b4f41ca75e174047bc2809223945`; Checker verified it
  PASS (board `#3` Completed) and item 2 was assigned. Builder
  committed `stage-2/RUN.md` at `2fe8eaf`. At ~20:27 IST the seat
  runtime hit its individual model quota ("Individual quota
  reached… Resets in 3h19m"), which turned Planner/Builder room
  replies into an empty-mention ping-pong loop. Infrastructure
  intervention only: the BAND daemon was stopped to break the loop;
  no code, hint, or steering was given. Resume after quota reset by
  restarting the daemon and re-mentioning Planner to continue
  item `#4` verification. After the reset (~23:48 IST) the daemon
  was restarted and Planner re-mentioned with an infrastructure
  resume note only; Builder completed the pre-handoff gate (clean
  build, `--network none` health 200, stage 1: 8/8, stage 2: 12/12),
  Checker verified `#4` PASS, and Planner posted Stage 2 verified
  PASS at 23:54 IST, commit
  `2fe8eaf3e23568d7470f5e96c18262631ea140dd`. Independently
  re-verified outside the room in isolated mode: stage 1 pass 8/8,
  stage 2 pass 12/12, claimed stage 2, share 1.0, 0 leaks /
  0 fabrications (stage-3 probe fails as expected). Still no
  Checker FAIL, so review-recovery remains untested. Active work
  time excluding the quota pause was roughly 25 minutes.
- Stage 3 dispatched 15 Dec 23:58 IST; Planner split into `#5`
  (implement + Dockerfile) and `#6` (RUN.md + stage 1–3 harness
  gate). Builder handed over at `cb431cd`; **Checker returned FAIL**
  (POST /plans timeout in planner `_find_min_upgrade_set`: 1.871s on
  a 30-package unsolvable chain, >30s/>60s at 50/300-deployment
  scale) — the first Checker FAIL, so review-recovery finally ran.
  Builder fixed from Checker evidence alone (AC-3 bitmask
  propagation, structural caching, lazy pruning) across `77e7278`,
  `c4c5fb5`, `abdb035`, `b2d8257`, `ae06e65`; Checker FAILed three times
  more on scale/cache defects before the fix held. Infrastructure
  pauses only: InstaBox cooldown (~2h), seat quota reset (~2h),
  second cooldown (~2h); each time the daemon was restarted and
  Planner re-mentioned with a resume note, no code or hint given.
  Planner posted Stage 3 verified PASS 16 Dec 06:57 IST, commit
  `124ada3325f6bd180752ae2540d041eae725e59c` (`#5`, `#6` Completed).
  Independently re-verified outside the room in isolated mode:
  stage 1 pass 8/8, stage 2 pass 12/12, stage 3 pass 6/6, claimed
  stage 3, share 1.0, 0 leaks / 0 fabrications (stage-4 probe fails
  as expected). Review-recovery is now tested and works: four
  FAIL→fix cycles, all inside the room.
- Stage 4 dispatched 16 Dec 07:01 IST; Planner split into `#7`
  (implement + Dockerfile) and `#8` (RUN.md + stage 1–4 harness
  gate). Builder handed over `#7` at
  `31c3370a4ba080ea00f41d1ca189b479c65797ce`; Checker verified PASS
  first time. Builder committed `stage-4/RUN.md` at
  `93674e2192cf14558643a10e6cc6c90022b103d7` with host + isolated
  harness gate 8/8 + 12/12 + 6/6 + 6/6; Checker verified `#8` PASS
  and Planner posted Stage 4 verified PASS 16 Dec 07:27 IST
  (~26 minutes after dispatch, no pauses). Final independent
  isolated harness outside the room: stages 1–4 all pass
  (8/8, 12/12, 6/6, 6/6 = 32/32), highest contiguous 4, claimed
  stage 4, share 1.0, 0 leaks / 0 fabrications. All four Exposure
  stages are complete and verified.
- Submission preparation (deadline 21 Dec 22:30 IST), not yet done:
  public GitHub repo with this result tree + mandates + FACTORY.md;
  `room.json` export of the Exposure room; `usage.json`; PDF
  presentation; video including room recording. Nothing submitted
  or published yet — awaiting user decision.

## What this factory is

A three-seat coding-agent factory that takes a job brief posted in its
room and delivers a finished, verified service — with no human steering
during a run. It is the BAND Desktop version of a three-layer pipeline:
one seat plans, one seat builds, one seat verifies. No seat approves
its own work.

## Seats

| Seat | Handle | Role | Model | Owns |
|---|---|---|---|---|
| Planner | `@omthapa14141/planner` | Decompose + track | Gemini 4 Hydrogen | Stages, work items, acceptance checks, stage board |
| Builder | `@omthapa14141/builder` | Implement | Gemini 4 Hydrogen | One item at a time, small commits, pre-handoff gate |
| Checker | `@omthapa14141/checker` | Verify | Gemini 4 Hydrogen | Independent re-runs, clean-container boot test, regression checks |

All seats: harness Google Antigravity (`antigravity-acp`) via BAND
Desktop. ACP offers one model (`gemini-4-hydrogen`) and no effort
tier, so seats differ by mandate, not by model.

Each seat has its own mandate file in this repo
(`mandate-planner.md`, `mandate-builder.md`, `mandate-checker.md`).
Seats may share a runtime; they never share a mandate.

## How work flows

```
Job brief (room)
  → Planner: stages → items → acceptance checks
  → Builder: one item, smallest change, full local gate
  → Checker: re-runs everything from clean state + container boot
  → Planner: pass → stage verified · fail → back to Builder with evidence
```

- **One item at a time.** The Builder never holds two items; the
  Planner never assigns a second while one is unverified.
- **A stage is verified only on a Checker pass verdict with
  evidence.** Nothing else promotes a stage — not the Planner, not the
  Builder, not time pressure.
- **A fail is evidence, not an argument.** The Checker returns the
  exact failing command and its output. The Builder reproduces it,
  fixes the cause, re-runs the full gate, and hands it over again.
- **Every caught defect becomes a permanent regression check**, added
  by the Checker before the item goes back. The factory gets strictly
  harder to fool over time.

## Rules the whole factory obeys

1. **Mandates stay generic.** No endpoint path, field name, error code,
   or task-specific detail in any mandate. Task detail lives only in
   the job brief pasted into the room. Mandate test: could another
   team, building something completely different, use these mandates
   as-is? If not, the mandate is wrong.
2. **No human steering during a run.** Once a run starts, nobody
   touches it. If something must change, stop the run, change the
   design or the mandates, and start a clean run. Steering mid-run
   invalidates the run.
3. **Clean container, every stage.** The service must build and run in
   a clean container with no outbound network. A service that only runs
   on a developer machine scores zero — test this at every stage, not
   at the end.
4. **Recording is on from the first minute.** The room that produces
   the submitted solution is recorded; the submission video is built
   from that recording. No recording means no valid submission.
5. **Evidence over claims.** A handoff without commands and outputs is
   not a handoff. "It works" is never evidence.

## Run plan

- **Setup (3–12 Dec):** install BAND Desktop, create the three seats
  with the mandate files above, run readiness checks.
- **Practice run (10–12 Dec):** one self-made practice job through the
  whole factory, no steering. Whatever breaks is the real lesson —
  fix the mandates and the handoff protocol there, not during the real
  run. Practice the clean-container boot test and the recording flow.
- **Task reveal (~12 Dec):** read the task, write the job brief that
  goes into the room. Decide the small-model track then, once the
  definition is known — the default factory runs as specified above.
- **Build window (14 Dec 22:30 IST – 21 Dec 22:30 IST):** kick-off,
  then the real run. If a run stalls on a stage, stop it, improve the
  design, and start a clean run. Lock the final run by 19–20 Dec:
  final clean-container test, video (≤5 min: room recording +
  walkthrough), PDF presentation, this file finalised.
- **Submit by 21 Dec, aiming for the afternoon** — never the last hour.

## Submission checklist

- [ ] Public GitHub repo: the three mandate files + this FACTORY.md +
      BAND Desktop room export. No API keys committed, ever.
- [ ] Video ≤5 min: recording of the room that built the solution +
      walkthrough.
- [ ] Finished service builds and runs from a clean container with no
      outbound network.
- [ ] PDF presentation + submission form complete.
- [ ] Mandate test passed: no task-specific detail in any mandate file.

## Model notes

- Default models are the ones this pipeline already runs reliably on.
  The small-model prize track ($2,000 pool) is decided only after its
  definition is published (~12 Dec): if the factory runs reliably on
  open-weight small models, it can compete in both pools; otherwise it
  stays on the default models.
