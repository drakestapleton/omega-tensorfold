# omega-tensorfold: Zero-Touch Zig ABI v2 Optimizer Plugin for TensorFold (`--backend omega`)

Optional, zero-touch drop-in plugin allowing **`TensorFold`** (Zig local LLM engine) and C/C++ hosts to consume compiled pure seeded-Omega (`OM-2`) subsystems over `omega-bridge` ABI v2 (`omega2_*`) without altering TensorFold's core inference loop, tokenizer, or output tokens.

Built standalone from the pinned seeded-Omega compiler (`omega-mv` commit `5132074dcc8a4a55e7acaa06be9d9b8698ead402`, `seed/out/omc` SHA-256 `85b84c6de85083e4d9d2368015c1ddcab3d863aada922be0e63d774dddf23134`, pinned in `OMEGA_CORE.lock`).

## What It Provides (Zero Core-Engine Drift)

1. **Zero-Drift Live Arboris MoE Prefetch (`omega2_tf_arboris_observe`, `omega2_tf_arboris_predict`)**:
   - Online Space-Saving `(count << 16) | target_eid` co-activation predictor operating exclusively on caller-owned `[]u32` state.
   - `tf_arboris_predict` accepts `table view uint *` (statically read-only in OM-2) and writes up to 16 predicted next-layer expert IDs to an ABI v2 `out uint 16` buffer — 100% pure prefetch hints, **zero modification to logits or generated tokens**.
2. **SM121 Scoreboard Stall-Floor & Basic-Block Pinning Verifier (`omega2_tf_sm121_check_stall`)**:
   - Enforces Blackwell SM121 `raw_floor >= 6` via an OM-2 executable `requires ge raw_floor 6` contract (traps `9` / `OmegaError.Requires` on any floor `< 6`), checks fixed-latency ALU stall floors (Antibodies #14/#15/#16), RAW spans across a 16-instruction window with WAW early stop, and strict basic-block pinning (`bb_id == orig_bb_id`, monotonic blocks).
3. **Standalone EGP3 Structural Proof Checker (`omega2_tf_egp3_check_cert`)**:
   - Verifies binary `EGP3` single-cert rewrite proofs across all 18 rules plus union-find root connectivity (`add(mul(a,b), c) = fma(a,b,c)`) before realizing fused kernels.
4. **Byte-Traceable Identity & Fail-Closed Lock (`omega2_ident_tf_omega_unit`, `omega2_tf_omega_ident`, `tf_lock_verify.om`)**:
   - Pins exact SHA-256 digests across `.om` source, `omc` compiler, `EGP3` cert, emitted machine-code `.bin`, ABI v2 `.c`, ELF `.o`, and Zig binding (`TF_OMEGA.lock` + `CHAIN_ROOT_SHA256`), failing closed on any 1-bit drift (`exit 100..108`).

## Verification Status (Honest Verdict Table)

Verdict vocabulary follows Omega's strict qualification rules (`PASS`, `FAIL`, `NOT_RUN`, `BLOCKED_HARDWARE`, `BLOCKED_OPERATOR`). Host/cross-emulated compiler checks are never reported as AArch64/GB10 hardware qualification.

| Check | Host / Target | Verdict | Notes |
| --- | --- | --- | --- |
| `OMEGA_CORE.lock` SHA-256 pin audit (`omc`, `bridge/native.om`, `tf_omega_unit.om`, `tf_lock_verify.om`) | Linux `x86_64` | `PASS` | Exact SHA-256 match against `omega-mv@5132074d` |
| 2x bit-identical pure-Omega compilation (`tf_lock_verify`, `native`, `tf_omega_unit` AArch64 + `x86linux`) | Linux `x86_64` (`qemu-aarch64-static omc`) | `PASS` | `a64=19588B`, `x86=123692B` — 2x byte-identical |
| ABI v2 binding generation (`c`, `h`, `zig`, `ident`) + `libtf_omega_native.a` (`-Wall -Wextra -Werror`) | Linux `x86_64` (`native c x86linux`) | `PASS` | Static archive built cleanly with `gcc -std=c11` |
| Native C ABI v2 verification (`tests/test_c_abiv2.c` + `tests/test_c_abi.c`, all 6 `omega2_*` exports) | Linux `x86_64` (native execution) | `PASS` | 40 checks in `test_c_abiv2` + 11 negative controls in `test_c_abi` (Trap-9 `REQUIRES`, `OMEGA_BAD_ARG=32`, out-buffer isolation, zero read-only mutation) |
| Pure-Omega `tf_lock_verify` lock generation, verification, and 5 fail-closed 1-bit tamper controls | Linux `x86_64` (native execution) | `PASS` | Refused 1-bit tamper in `.bin` (`106`), `.o` (`106`), `.om` (`101`), `.egp3` (`103`), and `CHAIN_ROOT_SHA256` (`108`) |
| Zig ABI v2 test suite (`zig test src/omega_plugin.zig libtf_omega_native.a -lc`) | Linux `x86_64` (this host) | `NOT_RUN` | `zig` compiler not installed in verification VM (`zig_tests=NOT_RUN (zig not installed)`) |
| Native Linux AArch64 DGX Spark run (`sh gate.sh` / `sh gate_tf_omega.sh` with native `omc` + `zig`) | Linux `aarch64` (DGX Spark) | `NOT_RUN` | Run on AArch64 host with Zig installed for native AArch64 + Zig qualification |

## Repository Layout

- `OMEGA_CORE.lock`: Pinned `omega-mv` commit, `seed/out/omc` SHA-256, and pure-Omega source SHA-256 hashes.
- `tf_omega_unit.om`: Pure seeded `OM-2` function-mode ABI v2 unit exporting all 5 plugin functions (`tf_arboris_observe`, `tf_arboris_predict`, `tf_sm121_check_stall`, `tf_egp3_check_cert`, `tf_omega_ident`).
- `tf_lock_verify.om`: Pure seeded `OM-2` streaming SHA-256 `EGP3` emitter, `TF_OMEGA.lock` generator, and fail-closed verifier.
- `bridge/native.om`: Pure seeded-Omega ABI v2 code generator (`omega-bridge`, supports both AArch64 `native c` and x86-64 `native c x86linux`).
- `include/tf_omega_plugin.h`: C/C++ ABI v2 header matching `native h`.
- `src/omega_plugin.zig`: Zero-touch Zig ABI v2 wrapper + embedded `zig test` suite matching `native zig`.
- `tests/test_c_abiv2.c`: Comprehensive native C ABI v2 harness exercising every exported `omega2_*` symbol, zero-mutation invariants, Trap-9 contracts, EGP3 proof checks, and alias/null `OMEGA_BAD_ARG` refusals.
- `tests/test_c_abi.c`: Original upstream C ABI v2 regression suite from `omega-mv`.
- `docs/ABI-V2-SPEC.md`: Formal Omega ABI v2 specification.
- `gate.sh`: Unified standalone verification gate for both Linux `aarch64` and Linux `x86_64`.
- `gate_tf_omega.sh`: DGX Spark Linux `aarch64` verification script.

## Standalone Usage & Verification

### Prerequisites

- **Pinned seeded `omc`**: built from [`drakestapleton/omega-mv`](https://github.com/drakestapleton/omega-mv) at commit `5132074dcc8a4a55e7acaa06be9d9b8698ead402` (`sh seed/omega-from-seed.sh`). By default `gate.sh` looks for `../omega-mv/seed/out/omc`, or you can set `OMEGA_OMC=/path/to/seed/out/omc`.
- **Linux `aarch64`**: `gcc`, `ar`, `sha256sum`, `sh` (and optional `zig` to execute `src/omega_plugin.zig` tests).
- **Linux `x86_64`**: `qemu-aarch64-static` (to run the AArch64 `omc` cross-compiler), `gcc`, `ar`, `sha256sum`, `sh` (and optional `zig`). Compiled `tf_lock_verify`, `native`, `libtf_omega_native.a`, and C ABI v2 tests execute **natively** on `x86_64` via `target x86linux` + `native c x86linux`.

### Run the Unified Verification Gate (`aarch64` or `x86_64`)

```sh
# With sibling ../omega-mv/seed/out/omc:
sh gate.sh

# Or with an explicit compiler path:
OMEGA_OMC=/path/to/omega-mv/seed/out/omc sh gate.sh
```

Generated artifacts (`libtf_omega_native.a`, `tf_omega_native.{c,h,zig}`, `tf_omega_unit.{a64,x86}.bin`, `tf_sample.egp3`, `TF_OMEGA.lock`) are placed in `work/` (override with `OMEGA_TF_WORK_DIR`).

## 60-Second Omega Rosetta Card (Prefix `.om` <-> Zig)

| Concept | Pure Seeded Omega (`.om`, OM-2) | Zig (`src/omega_plugin.zig`) |
| --- | --- | --- |
| Read-only slice | `cur_ids view uint *` (`len cur_ids`) | `cur_ids: []const u32` (`ptr`, `len`) |
| Mutable slice | `table edit uint *` | `table: []u32` (`ptr`, `len`) |
| Isolated output | `pred out uint 16` (copied ONLY on status `0`) | `var pred: [16]u32` (untouched on trap) |
| Executable contract | `requires ge raw_floor 6` (Trap 9) | `OmegaError.Requires` (`status == 9`) |
| Prefix arithmetic | `add mul a b c` | `a *% b +% c` |
| Checked index | `get table add base h` (Trap 3 OOB) | `OmegaError.Bounds` (`status == 3`) |
| Alias / null guard | Automatic in ABI v2 (`ombr2_overlap`) | `OmegaError.InvalidOrAlias` (`status == 32`) |

## Zero-Touch `--backend omega` Integration in TensorFold (`build.zig`)

TensorFold keeps its existing default engine untouched. When the user passes `-Domega=true` (or `--backend omega` at runtime):

1. Build and verify the locked static archive once via `sh gate.sh` (producing `work/libtf_omega_native.a` and `work/TF_OMEGA.lock`).
2. Link `libtf_omega_native.a` in TensorFold's `build.zig` behind an optional flag:
   ```zig
   const use_omega = b.option(bool, "omega", "Enable optional pure-Omega ABI v2 plugin") orelse false;
   if (use_omega) {
       exe.addObjectFile(b.path("vendor/omega-tensorfold/libtf_omega_native.a"));
       exe.linkLibC();
       exe.root_module.addAnonymousImport("omega_plugin", .{
           .root_source_file = b.path("vendor/omega-tensorfold/src/omega_plugin.zig"),
       });
   }
   ```
3. Call it strictly as an advisory prefetcher / verifier hook:
   ```zig
   const omega = @import("omega_plugin");
   try omega.verifyIdent(EXPECTED_LOCK_IDENT);
   _ = try prefetcher.observe(prev_expert, active_experts);
   const hints = try prefetcher.predict(active_experts);
   // Issue async DMA/prefetch for hints.slice(); never alter MoE routing or logits.
   ```

## License

The first-party software and accompanying documentation use the [MIT License](LICENSE). Sources copied from the specific revision in [OMEGA_CORE.lock](OMEGA_CORE.lock) retain their original notices. See [NOTICE](NOTICE).
