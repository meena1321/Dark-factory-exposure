# Dark Factory — Exposure

A multi-agent software factory built for the Starfield Labs × BAND
Dark Factory hackathon (14–21 Dec 2026).

Three BAND seats — Planner, Builder, and Checker — work as a factory:
the Planner breaks each stage into work items, the Builder implements,
and the Checker independently verifies before anything is accepted.
The builder never approves its own work.

The product, Exposure, is a backend that tracks what software an
organization runs, which security advisories expose it, and what to
patch each day. It was built across four stages — deployments and
patch plans, multi-ecosystem packages with a dashboard, dependency
chains with historical reads, and amended advisories with accepted
risk — passing 32/32 isolated harness checks with 0 leaks.

During stage 3, the Checker failed the build three times on scale and
timeout defects; the Builder fixed each one from the Checker's
evidence alone, with no human input after dispatch.

## Repository layout

- `mandates/` — the generic seat mandates (`planner.md`, `builder.md`,
  `checker.md`), each starting with `Harness:` / `Model:` lines.
- `FACTORY.md` — how the factory was set up and run, stage by stage.
- `stage-1/` … `stage-4/` — the service at each stage, each with its
  own `Dockerfile` and `RUN.md`.
- `room.json` — export of the BAND room the factory worked in.
- `usage.json` — model usage report for the run.

## Verify with the harness

From a fresh clone, with the challenge harness available and Docker
running:

```bash
git clone https://github.com/meena1321/Dark-factory-exposure.git
python3 -m harness run --track exposure --repo Dark-factory-exposure --stage 4 --mode isolated
```

Expected: stages 1–4 pass (8/8 + 12/12 + 6/6 + 6/6 = 32/32),
claimed stage 4, share 1.0, 0 leaks.

Each stage can also be built and served on its own from a clean
container — see that stage's `RUN.md` (for example `stage-1/RUN.md`).
