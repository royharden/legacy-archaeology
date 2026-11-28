# Legacy archaeology

Local CLI and static report for a narrow synthetic fixed-width ASCII account ledger. It retains source bytes, proposes finite interpretations, records explicit rulings in SQLite, and creates hash-bound PostgreSQL migration candidates. Required concepts are account_ref, description, balance, effective_date and status. Ambiguity remains incomplete until resolved; unresolved raw bytes never become typed text.

Normal-mode validation is underway on Python 3.12.13 with pinned local dependencies. Public keyless intake, inference and CLI regression checks have executed; remaining failures and independent review are tracked by the delivery team. This does not establish database verification, benchmark success or product acceptance. No production migration is supported. Live provider activation remains closed. The inference wheel contains only `src/la`; evaluator code and fixtures remain separate.

Verified 2026-11-28 with Python 3.12.13, running each `tests/` leaf in its own unittest process as [environment setup](docs/ENVIRONMENT.md) describes: contracts 16, convert 33, inference 49, ingest 55, journey 61 (including a new-process ruling read-back), postgres 58 (39 skipped without a disposable database), providers 28, review 18 and sql 4 all pass. The evaluation leaf (73 errors) and one e2e case error because the optional `cryptography` package was not installed in that environment.

[Regression source and later commands](docs/TESTING.md) document the authored
contract/provider/journey cases and their commands. Test source alone is not evidence of a passing run.
[Explanation/target evidence consumers](docs/EVIDENCE.md) document bounded ambiguity
facts, signed target intent, common non-loadable evaluator targets and independent
effect grading. No real observations or authority are supplied by the source.

Portable archives, explicit target cleanup, protected T3 billing and permitted-sample preparation have source implementations. Their presence does not establish runtime or independent acceptance. Cleanup operations and paid provider calls are outside the current validation authority.

Use Python 3.12.13 and the pinned environment recipe in [environment setup](docs/ENVIRONMENT.md). Run the examples from the product root after installing the local package:

```console
la ingest source.dat --input-root fixtures/dev/account-dev-01 --brief brief.md --samples samples.json
la hypothesize RUN --mode rules
la questions RUN
la answer RUN QUESTION OPTION --actor actual-participant --reason "reviewed bytes" --revision 0 --request-id unique-request
la export RUN
la approve RUN --actor actual-participant --reason "reviewed complete mapping"
la transform RUN
la report RUN
```

`RUN` is the hash returned by ingest. All commands use the `.la-runs` store by default; set `--root PATH` before the command to declare another store. Input paths must resolve within `--input-root`; run/bundle paths must resolve within `--root`, including symlinks. Existing source and generation artifacts are preserved. Repeated exact answer requests return their historical receipt; stale generation or revision is rejected.

Samples must be an explicitly authorized JSON artifact with `source_sha256`, a nonempty `authorization` label, and exact record references/bytes/hashes. Partial-span authorization is supported: unauthorized bytes from the rest of a record never enter prompts. Deterministic selection uses at most64 distinct authorized records and a fixed prompt byte limit, with selection/omission pins. Rules/mock are distinctly labeled. Live mode is wired through explicit provider config/authority and refuses absent activation; it never silently becomes mock. [Provider activation](docs/PROVIDERS.md) documents the unverified Responses source adapter, conservative SQLite single-flight accounting, usage categories, unknown-liability stop/reconciliation and separate one-attempt B1 comparator. No API/model/price activation is approved here.

Limits: 5 MiB, 10,000 records, 256 bytes per record, 4,000-character brief, at most32 physical spans with bounded semantic/policy alternatives, 12 review questions, and three attempted product requests per layout. Consistent LF or CRLF with ASCII is supported; a valid final record can omit its terminal newline. Tied plausible widths stay unresolved; mixed separators, bare CR, empty/oversize input and unsupported declarations retain explicit refusal diagnostics. Every materialized row retains its ordinal, including identical duplicates and quarantines. Candidate recall is not measured: use unknown when no correct option exists. Arbitrary copybooks, EBCDIC, packed decimal and mixed layouts are excluded. See [limits](docs/LIMITS.md).

The report contains an escaped byte grid, partial typed preview, consequential offered choices, ruling history and six separate readiness dimensions. Load rows require explicit approval of the complete current mapping. Immutable bundles include actual generation/journal lineage; execution and evaluation create separate receipts. Source changes require a new run; changed interpretation/rulings invalidate dependent approval. [CLI and evaluator commands](docs/CLI.md) document the public failure walk, actual injected evaluator runners/replay, and separately authorized target execution/recovery source. Target readiness requires committed fresh readback and independent oracle/negative-effect evidence. No hidden custody, benchmark success or product acceptance is claimed. See [architecture](docs/ARCHITECTURE.md) for boundaries.

Ready future evaluator caller factories and non-secret configuration shapes are documented in [config/README.md](config/README.md). [Local result publication](docs/RESULTS.md) consumes immutable captures, retains failed arms and unknown costs, and requires signed approval for active hidden projections. [Public intake teaching examples](examples/intake/README.md) explain genuine partial-span authorization and explicit unsupported declarations; they are known, hand-authored material, not benchmark output. Evaluator commands require their declared inputs and authority; public development checks do not establish held-out performance.

[Shared wire contracts](docs/CONTRACTS.md) name the actual owner validators and closed nested forms. Supplied-only serialization preserves legacy absent-field hashes; vendor usage remains raw and unsupported costs stay unknown. Normal-mode public checks are in progress. Database effects, hidden custody, benchmark results and product acceptance require separate evidence.

[Capture/replay operator source](docs/CAPTURE-REPLAY.md) adds explicitly pinned experiment collection, offline inspection, read-only reconciliation and exact later-record selection. The same guide distinguishes public/retired replay from active hidden signed projections. Captured observations require their own candidate and authority pins; source availability does not prove a target effect.

Disposable namespace cleanup is a separate explicit operator command: see docs/CLEANUP.md (`scripts/cleanup.py`, inactive example `config/cleanup-grant.example.json`). Never run automatically after evaluation.
