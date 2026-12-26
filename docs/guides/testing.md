# Testing Guide

**Current for t-ron 2.2.6** (cyrius 6.7.24).

> ⚠️ **Rewritten at 2.1.9.** Every prior revision of this file was the
> **Rust-era** guide — `cargo test`, `make clippy`, `serde` round-trips,
> `TRon::new(...)` with `.await`. None of it applies: t-ron has been
> Cyrius since 2.0.0 and there is no `Cargo.toml` or `Makefile` in the
> tree. The Rust sources are archived under `rust-old/` at git tag
> `0.90.0`. The commands and idioms below are the ones this repo
> actually runs.

## Running tests

Four suites, run separately:

```sh
cyrius test tests/t-ron.tcyr          # 542 assertions — core pipeline
cyrius test tests/t-ron-crypto.tcyr   #  73 assertions — signing, signal, crypto, export
cyrius test tests/t-ron-safety.tcyr   # 324 assertions — AGNOS safety engine
cyrius test tests/t-ron-detect.tcyr   # 277 assertions — scanner, pattern, correlation, LLM scan
```

**1,216 assertions total** (542 + 73 + 324 + 277) across 258 groups. That total
is the **floor**, per `CLAUDE.md`: a change may raise it, never lower
it. Coverage target is 80 %.

Benchmarks are a separate harness:

```sh
cyrius bench tests/t-ron.bcyr         # 6 benchmarks: the pipeline and the safety injection check
./scripts/bench-history.sh            # same, and appends to bench-history.csv
```

The fuzz harness feeds generated text to the scanner, the injection
detector, the policy loader, the LLM-reply parser, the safety engine, the
gate (as a tool name) and the MCP tools (as an `agent_id` and in a policy),
and compares the correlation detector with a plain model of it over 20,000
calls. CI runs it with freed memory filled and every block guarded:

```sh
cyrius fuzz --poison                  # tests/t-ron.fcyr, about 2 s
```

## Suite layout

| Suite | Groups | Assertions | Covers |
|---|---:|---:|---|
| `tests/t-ron.tcyr` | 144 | 542 | error codes, gate verdicts and the bounded identifier check, policy engine and strict loader, rate limiter, scanner, pattern analyzer, audit ring buffer + libro chain, risk scoring, query API, correlation, middleware (including a key named twice), MCP tool definitions and results, allocation failure, a host's allocation scopes |
| `tests/t-ron-crypto.tcyr` | 22 | 73 | SIGHUP signalfd reload, ChaCha20, Ed25519 policy signing and signed mode, encrypted audit export round-trip, tamper rejection, escaping and sizing, scopes |
| `tests/t-ron-safety.tcyr` | 50 | 324 | safety policies, severity, enforcement, rule types and destructive-command detectors, scope normalisation, circuit breaker, injection detector and lookalike folding, output validation, idle rate buckets, allocation failure, scopes |
| `tests/t-ron-detect.tcyr` | 42 | 277 | scanner decoding and evasions, scanner DoS bounds, pattern hours, correlation and what it forgets, LLM-scan parsing and transport, scopes |

Since 2.2.3 every regression test for a security fix is checked against
the code before the fix: it must fail there, or the old code must crash.
A test that passes on both is a "stays clean" guard and is named as one.

## Testing failure paths

Five techniques the suites use, each so the old code fails visibly:

- **An allocation that fails.** `alloc` refuses any size above the
  stdlib global `ALLOC_MAX`. Lower it below the buffer under test but
  above the small fixed allocations around it (the suites use 3,000
  bytes against a 4,000-byte input), make the call, then restore it.
  Setting it to 0 fails every allocation, including the stdlib's own.
- **A freelist block that is refused.** `fl_fail_after(n)` serves the next
  `n` requests of `fl_alloc` and refuses the rest until
  `fl_fail_after(0 - 1)`. Walk `n` up from 0 until the call succeeds and
  every refusal has been tested; `fl_live_count()` around it, in poison
  mode, shows that a refused call left nothing behind.
- **A host's allocation scope.** `_t_host_call()` sends every `alloc` to
  an arena and `_t_host_done()` takes the arena back and writes over it.
  State a later call reads must survive that. `alloc_reset()` ends the
  whole heap, so a test that uses it runs last in its suite.
- **A read past the end.** Map two pages with `mmap_anon`, make the
  second unreadable with `cyr_mprotect(…, PROT_NONE)`, and place the
  input against the boundary. Code that reads too far faults.
- **A dependency's behaviour.** `cyrius test` re-vendors `lib/` from the
  lock, so a hand-swapped bundle is overwritten. To run a test against
  another dep version, use a copy whose `cyrius.cyml` and `cyrius.lock`
  pin it.

## Writing tests

Each suite is a `.tcyr` file that includes the same lib set as
`src/main.cyr`, then `src/*.cyr` directly. Group with `test_group`,
assert with `assert_eq` from `lib/assert.cyr`:

```cyrius
test_group("error codes");
assert_eq(TRON_ERR_NONE,   0, "err_none=0");
assert_eq(TRON_ERR_POLICY, 1, "err_policy=1");
assert_eq(streq(tron_error_label(TRON_ERR_POLICY), "policy"), 1, "label policy");
```

Every assertion takes a message — it is what prints on failure, so make
it identify the case, not restate the operator.

### Testing policy

```cyrius
var eng = tron_policy_engine_new();
policy_grant(eng, "test-agent", "my_tool");

var call = tool_call_new("test-agent", "my_tool", "{}", 0);
var v    = tron_check(t, call);
assert_eq(verdict_is_allowed(v), 1, "granted tool allowed");
```

### Verifying chain integrity

```cyrius
var log = audit_logger_new();
# ... log events ...
assert_eq(audit_verify_chain(log), 0, "chain verifies");
assert_eq(audit_chain_len(log), 3,   "three entries");
```

## Include lists in the harnesses

The harnesses carry their own include lists. `cyrius test`, `bench` and
`fuzz` also prepend every dependency in `cyrius.cyml`, in resolution
order, so nearly every `lib/` line repeats what is already there: a suite
passes with its `atomic` … `random` lines removed. (`lib/bench.cyr` is not
a dependency, and the bench needs its line.) The `src/` lines matter, since
nothing prepends them. When you change `src/main.cyr`'s `src/` list,
change the harnesses' too, and run them. A module that is missing is a
compile error that names the undefined function.

## Cleanliness check

Per the `CLAUDE.md` development loop, tests are one leg of a four-part
check that must be green before and after any audit phase:

```sh
cyrius deps --locked                                  # tags resolve to exactly cyrius.lock
CYRIUS_DCE=1 cyrius build src/main.cyr build/t-ron    # clean compile
CYRIUS_STATS=1 cyrius build src/main.cyr build/t-ron  # capacity meter
cyrius distlib && git diff --exit-code dist/t-ron.cyr # bundle matches source
```

CI runs all four plus the fuzz harness, a capacity gate (fails at ≥95 % on `fn_table` or
`identifiers`) and a dist-sidecar validity gate.

## See also

- [integration.md](integration.md) — embedding t-ron in a bote service
- [`docs/examples/`](../examples/) — four runnable end-to-end examples
- [`DEPS-PATTERN.md`](../../DEPS-PATTERN.md) — the consumer contract
