# compiler Module Specification

> Directory: `src/compiler/`

## Boundaries and Responsibilities

The compiler module is responsible for DTVM's multi-pass JIT compilation pipeline, compiling **WASM** or **EVM** bytecode into x86-64 or AArch64 machine code.

### Scope

- **WASM frontend**: Translate WASM bytecode to dMIR (`wasm_frontend/`, `frontend/`)
- **EVM frontend**: Translate EVM bytecode to dMIR (`evm_frontend/`, `evm_compiler.*`)
- **dMIR layer**: Intermediate representation (`mir/`), supporting constants, variables, basic blocks, instructions (including EVM-specific instructions such as `EvmUmul128Instruction`)
- **CgIR layer**: Code-generation-oriented IR (`cgir/`), containing basic blocks, instructions, registers
- **MIR→CgIR lowering**: `target/x86/x86lowering*.cpp`, `cgir/lowering.h`
- **Register allocation**: FastRA (`fast_ra`) and Greedy RA (`reg_alloc_greedy`)
- **x86 backend**: Machine code generation (`target/x86/x86_mc_lowering.cpp`, `x86_mc_inst_lower.*`), ELF output
- **AArch64 backend**: `target/llvm/` lowers dMIR to LLVM IR and links native code into module-owned pages. Wasm lazy stubs acquire-load atomic entry slots; only finalized code is published. EVM uses the eager path.
- **EVM gas register**: With `ZEN_ENABLE_EVM_GAS_REGISTER`, ARM64 promotes the gas local to LLVM SSA. The frontend flushes gas before gas-sensitive helpers, reloads after updates and synchronizes the message at call and exit boundaries. No fixed AArch64 register is required.
- **Hardened Apple Silicon**: With `ZEN_ENABLE_MAP_JIT`, MCJIT relocates temporary sections to their final addresses before a thread-local write window copies them into the arena. Restore execution and invalidate the instruction cache before returning any entry.
- **EVM JIT suitability analysis**: Detect RA-expensive patterns before compilation, decide whether to fall back to interpreter

### Out of Scope

- Interpreter execution (provided by `evm/`, `runtime/`)
- Singlepass JIT (located in `src/singlepass/`)
- Module loading, instance creation (provided by `runtime/`)

---

## Core Concepts

### Multi-pass Compilation Pipeline

1. **Frontend→dMIR**: `WasmMirBuilder` (with `WasmInliner` deterministic single-pass inlining) / `EVMMirBuilder` translate source/bytecode to `MModule` + `MFunction` (dMIR); in `UseSoftMemCheck`, static `min_size` bounds-check elimination skips checks for constant-base single-internal-memory accesses within `InitSize * 64 KiB`
2. **dMIR optimization**: `MVerifier`, `MIRPeephole` (ctz/clz-eq-0, select+icmp, local algebra, unsigned pow2 `udiv`/`urem`, u32 magic `udiv`/`urem`, signed positive-pow2 `sdiv`, add-imm reassoc, self-assigning pure integer binary-op commutation, constant `br_if`, `MIRLoopIdiom` Wasm loop memory idiom recognition, `MIRLoopOpt` bounds-check versioning/store promotion/scalar LICM, entry-wide FP-const hoist), `DeadMBasicBlockElim`, re-`MVerifier`
3. **dMIR→CgIR**: `X86CgLowering` (i32 add/sub-imm, non-self-assign i32 add, and scaled `base + (idx << 1|2|3)` → wrap-safe two-component/scaled three-address `LEA64_32r`, avoiding three-component slow LEA; `WasmCheckMemoryAccess` → `CMP64ri32` for static `Offset <= INT32_MAX` and `LEA64r` for dynamic `Base` + `Offset <= INT32_MAX`; constant integer rotates → BMI2 `RORX` when available; skip redundant `MOV32rr` when zero-extending `MOVZX32rr8`/`MOVZX32rr16` to i64; cmp+`br_if` → cmp+jcc when the compare result has not already been materialized), `X86CgPeephole` (including fallthrough `JCC` inversion)
4. **Register allocation**: `FastRA` (with dead-liveout pruning, loop-gated global CSR and call-free caller-saved pinning, and O(N) pinned `COPY`/`SUBREG_TO_REG`/self-update/direct-def coalescing) or `X86CgLoopOpt` (gas-safe, latch-dominance-guarded CgIR LICM + loop header/backedge alignment) + loop-aware `CgBranchProbabilityInfo` / `CgBlockFrequencyInfo` + `CgVirtRegAuxInfo` (via `isTriviallyReMaterializable`) + `CgRAGreedy` + `CgRegisterCoalescer`, `CgVirtRegMap`, `CgLiveIntervals`, etc.
5. **Post-RA processing**: `PrologEpilogInserter`, `ExpandPostRAPseudos`
6. **Machine code emission**: `X86MCLowering` (16B loop header alignment + 32B backedge branch-boundary guard in both ELF and Lazy DirectText) → ELF `.text` section
7. **Linking and memory protection**: `emitObjectBuffer`, `mprotect`

### Frontend Context

- **WasmFrontendContext**: WASM module reference, thread context
- **EVMFrontendContext**: EVM bytecode, Gas metering toggle, Gas chunk metadata, `evmc_revision`

### Bounded counted loops

For a single-block loop with a proven zero-based unit i32 induction and
an unsigned limit of 4 to 16, the direct emitter may expand one loop per
function into at most 512 bytes. This requires a fallthrough preheader,
an isolated self-edge and a straight-line scalar body. Keep each load in
its original order. Fold known indices into 32-bit address calculations
with modular displacement arithmetic, then restore the exit induction
value and flags. Any unaccounted induction use, branch or store prevents
the expansion. Preserve dMIR and the machine CFG.

### Wasm branch tables

Decode every branch depth before removing a suffix that targets the default.
The retained entries keep their unsigned selector indices. Selector evaluation
preserves traps and side effects even when all entries choose the same target.
Allocate branch targets and link dMIR successors in first bytecode occurrence
order. Resultless branches use the destination directly. Branches that carry a
result share the copy block for each depth.

A dense dMIR switch has one i32 selector operand and a destination list whose
positions give the case values. Its text dump includes those values. EVM and
text MIR use explicit case operands. MC lowering can reuse offset expressions
within a jump table while emitting every entry in order.

On x86, a dense switch of four or five cases can use a compare chain
when at least one entry aliases the default. Extend this choice to six
through eight cases only for a local selector when two non-default case
blocks begin by assigning different integer constants to that local.
This bounded check estimates the cost of dispatch. It does not prove a
state invariant. Omit the default aliases and compare the original i32
selector with the original case indices using short immediates. This
requires at most seven comparisons. Explicit case lists keep their
previous rules.

In Linux x86-64 Lazy Wasm direct text with a jump table, a trailing direct
branch can bypass a shared loop latch marked for backedge alignment.
The latch must be later in layout and consist of exactly one unconditional
jump to a block at or before the source. Redirect just the branch fixup
before relaxation and apply the usual backedge padding to the new branch
and its fusible comparison. Preserve the original latch, fallthrough,
table entries and both IR graphs during this step. The ELF fallback keeps
its original targets.

The same emitter may specialize an incoming edge when an i32 constant
assignment or a unique path from a taken equality test proves the next
arm. Replay the header comparison and exit branch before the original
position-independent loads and address calculations. Reject state alias
writes, ambiguous values and arms that do not immediately redefine flags.
Keep unknown entries on the original path. A conditional edge must preserve
its other successor. Limit specialization to the first candidate header,
eight copies per function and 32 bytes per prefix before branch relaxation.

For a function without a jump table, the same emitter can specialize a
forward edge to a shared latch when the source writes a constant i32
selector. Follow up to four fallthrough blocks and twelve instructions.
Copy only supported register moves, scalar memory accesses, address
calculations, comparisons and at most one conditional exit. Reject calls
and selector alias writes. Require a proven taken inequality backedge
whose target immediately compares and branches. Replay that guard, then
match up to eight equality tests in order. Skip at least two mismatches
and retain the selected comparison unless the destination redefines
flags before any read. In the latter case invert the header guard so its
taken edge enters the selected arm. When the next block specializes back
to the current arm, an equality transition can use a private label after
the final barrier to keep the recurring path contiguous. Limit the linear
instruction bytes to 40 before the final guards and specialize at most
ten edges per function. All copies use the normal branch fixups. This
changes only native text and leaves the shared path available to other
predecessors.
These bounds depend only on the generated instructions and block order.
The transformation leaves dMIR and the shared machine CFG unchanged.

Outside dWasm the Linux x64 Lazy direct emitter can shorten a register
mask by 255 followed by a byte-range immediate comparison and an unsigned
or equality branch. MOVZX preserves the full masked value on both edges.
A byte comparison preserves carry and zero but may change sign and overflow.
Also allow TEST in place of a standalone i32 comparison with zero before
a branch. For both forms require a fresh flag definition or return on
each edge within four blocks and sixteen instructions. Reject unrecognized
consumers, unsupported transfers and aligned backedge pairs. The original
CgIR remains available to dispatch specialization and fallback emission.

The Linux x64 direct emitter also recognizes bounded loops after register
allocation. These rules are disabled for dWasm.

- On a repeated state with a private side transition, move up to four
  leading i32 register copies or constants into that transition in order.
  Within four moves or address calculations on fallthrough each destination
  must be overwritten before any read, including a full-width address use.
  Cross at most six independent register operations. Preserve flags and
  adjust the offsets of all branches in the private copy.
- For an equality-terminated self-loop with at least two scalar FP loads,
  replace a leading unscaled i32 base plus counter with a running address.
  Require an invariant base, an otherwise unused counter, a nonzero signed
  byte stride and an immediate limit. Compare against the translated limit
  modulo 2^32. The lowest set bit of the stride toggles each iteration.
  If this bit differs between the initial counter and limit, enter the
  second copy of the body first. This preserves the first equality even
  across wraparound. An unreachable limit remains unreachable. Keep all
  memory and FP operations in order. Restore the final address, counter
  and equal flags. Limit matching to 16 instructions, 48 body bytes
  before the address update and four loops per function in layout order.
- A fixed-address load and one matching store can carry a value across
  a self-edge. Require equal base, index, scale and offset, invariant
  address registers and an unchanged store source through the branch.
  Full-width i32 and i64 updates require a definition in the load register.
  For byte and word loads extending to i32, re-extend the low byte or
  word from the actual store source on the backedge. This preserves the
  full result and flags on exit. Allow one preceding independent i32
  load (including zero-extended bytes or words). Repeat that load after
  recovering the accumulator, even if the load overwrites the store
  source. Skip this replay on ordinary entry. Bound each of the two
  candidate scans to 15 body instructions and 96 encoded body bytes.
  Additional 8-, 16-, 32- or 64-bit stores require the same address
  expression and disjoint byte ranges. Reject partial overlap and
  unknown aliases. Keep the initial load, every store and all other
  reads in order, even when a source read can overlap the accumulator.
  This assumes ordinary unshared memory and a call-free loop.
- When a loop starts with two i32 copies of one input, defer the second
  until fallthrough if the first copy survives and the second destination
  is neither read nor written in the body or needed on reentry. Use the
  saved copy on exit. The move leaves the branch flags unchanged.
- Fold a self-loop containing exactly a tied i32 or i64 memory add,
  a unit i32 decrement, a zero test and a nonzero backedge. Require
  invariant address registers independent of both the accumulator and
  the counter. Read the original address once even for zero input, multiply
  by the trip count and add modulo the operand width. Zero input means
  2^32 iterations. Restore the zero counter and exit flags. This requires
  ordinary unshared memory. Existing runtime alias guards and fallback
  paths remain in force.
- Fold a register add or subtract with the same unit countdown if
  the addend is loop invariant or the current i32 counter. For an i64
  counter contribution, require explicit zero extension into a separate
  scratch register and restore its last value (one). The accumulator,
  counter and scratch must not alias. Preserve modular arithmetic and
  the flags of the final zero test. Reject an accumulator used as its own
  contribution, sign extension and any additional instructions.
- Rotate register roles in simple i32 link reversals. Peel the first
  iteration to preserve the original full-width load index and the
  zero-extended store index. Subsequent iterations use the zero-extended
  cursor returned by each load. Keep each load, store and null test in
  order. Restore all exit copies and flags, including on a partial group.
  Limit three-way expansion to two reversals per function in layout order.
- For a dependent key lookup followed by a non-null link test, emit a
  private copy of both blocks before the original header. Both copies test
  the key before loading the link and keep both exits. Other entries to
  the latch remain valid. Allow at most two prefixes per function of at
  most 32 bytes each before branch relaxation.
- On x64 Lazy direct emission outside dWasm, a paired search can pass a
  checked cursor to a following link reversal using the same memory base.
  On private fallthrough, peel one advance and reuse a three-step loop.
  After four non-null advances, save the cursor in the upper half of the
  scratch register and count four more triples in the low byte. After
  sixteen advances, replace both fields with the zero-extended cursor.
  Keep the recurring search as the ordinary branch target. Skip the
  handoff for an incomplete first group or a final cursor at most four.
  After the peeled reversal step and one or five triples, compare the actual
  i32 cursor with the saved one. Only equality permits copying the saved
  value. Mismatch continues with the actual cursor. Preserve every load,
  store, null check and exit in order, including with overlapping links.
  Never assume a list is aligned, acyclic or immutable.
  Limit the plan to one reversal and two searches per function. Require
  covered incoming paths and scratch registers proven dead by bounded
  walks of up to 16 blocks and 80 instructions per liveness query.

- For eligible nested searches, separate proof validity from profitability.
  The matcher owns identity, immutability, exit reconstruction and scope.
  The shared loop proof policy prices construction and displacement in
  estimated probe steps. One exact reuse worth three steps repays a
  position. Two rejections worth eight steps each repay a summary and
  an occupied victim. These are lower-bound estimates. No cost decision
  can certify a load, change invalidation or suppress a trap. The unit
  countdown supplies a local clock. No evidence escapes the activation.
- A private read-only linear search can retain completed requests
  across a unit-countdown loop. Require guarded memory, fallthrough
  entry, and function-wide scratch checks for XMM0 through XMM4.
  Require a zero-extended i32 starting byte offset defined by a load
  or LEA, distinct base, offset, value, key and count registers, and
  a constant displacement on the i32 probe load. Accept equality
  with the key, an optional zero sentinel, and exhaustion at an
  immediate end offset. Advance by a positive immediate stride of at
  most 32 bytes, optionally masking the offset after each step.
  Reject stores, calls, base changes and consumers of incoming flags.
  Limit the combined prefix and latch to 32 instructions.
  Require at least 32 requests. Execute the request prefix each time
  and commit the latch exactly once. A completed search proves both
  the terminal offset and the last loaded word, including on exhaustion
  where the offset has advanced past the last load. Zero is valid.
  Evidence expires on exit. Cost estimates cannot authorize reuse.
  - If XMM5 through XMM8 are also dead, keep four positions, normally
    in FIFO order. Check the newest scan first. Then require an exact
    match of start and full key in the same occupied lane. Insert only
    on a miss and publish the lane only after normal completion.
    Limit the base version to 768 bytes before padding and exit. If scratch
    or space is insufficient, try the 512-byte adjacent-only version.
  - Renew a trial on a hit with estimated savings of at least three
    strides, applying the wrap mask to the displacement. After 32
    unproductive requests the compact version resumes the ordinary
    loop at the next request. When no occupied lane shows sufficient
    depth (signed comparison after masking or the ring test below),
    the wider version retires to the shallow path if available,
    otherwise to the ordinary loop. When depth is sufficient, suspend
    history updates outside samples.
    Sample when the remaining count modulo 64 is less than four.
    A productive sampled hit reactivates the full trial.
  - In both scans of the wider version, allow four-word SSE2 groups for
    unmasked four-byte strides without a sentinel, a nonnegative
    displacement and an end offset of at least 32 bytes. Prove that
    the end plus displacement fits in initial memory. Require the
    unsigned cursor to be strictly below end minus 16 before each
    unaligned load. Use the first matching word, or advance by 16.
    The scalar tail preserves the last loaded word and handles any
    start outside the proved prefix in guest order.
  - With a zero sentinel and a four-byte stride around a low-bit ring,
    the cold scan can test eight words at once. Require free XMM9, a
    mask of at least 63, an in-ring stop, a nonnegative displacement
    and the entire ring plus the last word in initial memory. Recognize
    an AND that also tests for a zero stop only for this version.
    During the trial OR newly observed terminal displacements together.
    After masking, a bit above the low nibble indicates at least one
    advance of four strides. This cost hint permits continued sampling.
    It never certifies occupancy. Below the stop or within 32 bytes of
    wrap, scan in guest order. At the stop itself a first load is due.
    Otherwise compare two unaligned groups against both key and zero.
    Only an all-clear result proves eight occupied nonmatches. On any
    match restore the earliest cursor and its actual word. Consume the
    latch exactly once. Do not retain occupancy across requests.
  - After an exact history miss in either grouped search, allow up to
    200 additional bytes to check and record a suffix of the newest completed
    search for the same full key. Let S and T be its start and terminal.
    For the new start D, require 0 < T-D < T-S using unsigned wrapping
    distances, with the ring mask applied to both differences for a
    ring. Require D itself in the ring before masking, and T-D divisible
    by four. This places D strictly after the first load and before T,
    including when S entered from outside the ring. A zero span proves
    nothing. Exhaustion did not load T. Require at least eight avoided
    strides. Give the history one request of credit per avoided scalar
    advance, capped at 32, without counting the terminal load. Restore
    the terminal and its last loaded word before committing the latch. A failed check learns from D.
    Record a proven D in lane one while keeping S in lane zero. Copy the
    key, terminal and last word from lane zero, shifting the two older
    entries and evicting the fourth. This preserves the original interval
    and lets repeated starts use exact lookup without rechecking it.
  - For grouped searches only, allow up to 224 additional bytes for a
    shallow path. Copy the prefix once per request and perform up to
    five ordinary probes with all exits in order. Shallow requests run
    no sampling checks. On continuation, resume the cold scan at the
    first unvisited word. Never publish the suffix as a complete search.
    Sample again from the next request. If this extension exceeds the
    budget, keep the original grouped plan and retirement edge.
- A repeated search and reversal may use a separate version entered only by
  fallthrough. Require a single defined memory with hardware bounds checks,
  a known instance base, no gas charges, growth or OSR, and no jump tables.
  Check the entry chain before any store. Each nonzero node must name an
  aligned eight-byte record containing a link and a pointer to an aligned
  four-byte payload. Require all records below all payloads and both within
  the initial memory, capped at 2 GiB. Require null termination in fewer
  than 4096 probes. On failure restore scratch registers and enter the
  original loop. Short chains below 20 nodes and loop bounds below 32 skip
  specialization. The bound is a profitability estimate only.
  Fuse the search and reversal up to the first match, then reverse the
  untouched suffix without further payload reads. At every backedge prove
  that the new head names the reversed chain, optionally after moving the
  matched node's successor just after that head. Require a complete splice
  in detach, read head link, insert order. Reject unknown guest stores,
  calls, other roots and incomplete paths. All facts expire on exit.
  Limit analysis to three candidates and one successful version per
  function, 32 blocks and 128 instructions per region, and normally 1536 bytes
  (1552 with cross-root history, 1744 with warm position reuse, or
  1856 with two banks of exact positions, plus at most 800 for the
  optional two-root membership filters, including 64 for the consumption
  gates and skipped padding before the existing initialization label)
  before final alignment and the exit jump.
  In a certified version, compare a loaded key directly in memory for
  full i32 equality. For byte and word equality require an immediate mask
  on the private incoming edge proving the comparison operand fits.
  Restore the final payload value on exit unless reversal overwrites it.
  When every search qualifies and the loop includes a proven splice,
  carry the current head link across iterations in the already reserved
  XMM0. Seed it after the guard. Record the last reversed node's
  predecessor before rotating registers and update it on the store that
  completes a splice. Only the first search lane on entry may skip the
  link load. In the suffix, forward a root load only if every path reaches
  that instruction before any splice write with the same root fact.
  In that case the dead reversal cursor can serve as the fourth rotating
  register. Peel four steps, issuing the next link before the independent
  payload load. Omit null tests only in this prefix. Every certified
  permutation preserves at least 20 nodes. Keep each equality test and
  reuse the corresponding ordinary hit exit. The recurring group checks
  each successor before advancing.

- Under the same memory and direct-emission restrictions, a search can
  reuse its first key, first successor and invariant key bits. Require a
  unit countdown, a common hit/miss continuation and a closed region of
  at most 48 instructions. Match a direct field or one level of indirection
  with a zero-extended byte, word or i32 comparison. Reject calls, live
  scratch vectors and changes to the memory base.
  For countdowns starting at 32 or more, observe in original demand order.
  Discard partial membership observations on a hit. A complete miss on
  at least two nodes proves termination and the bits shared by all visited keys.
  Compare the head first and reject a differing invariant bit. Any
  inconclusive comparison scans from the saved successor in order.
  Reconstruct the last loaded key, null cursor and condition flags on
  rejection. All state lives in dead registers and expires on exit.
- A lookup may use a separate copy of its i32 cursor shifted left by
  an immediate to address both the key and the link. Preserve wrapping,
  the full logical index and original offsets. Recompute the address on
  a head hit and restore the final address on a proven miss. Do not infer
  termination from the scaled offset.
- A single conditional update may follow the common continuation. Require
  an equality or inequality branch over straight-line code containing one
  or more 32-bit stores through the verified memory base. Preserve all reads,
  writes and exits in order. Forget the entire witness on the write edge
  except for the disjoint writes, key repairs and proven permutations below.
- Retain all facts when **every** store is disjoint from both fields.
  This exception is limited to direct indexed loads. Require a constant
  displacement and either no store index or an immediately preceding
  shift defining the index at scale one. Consecutive stores may share
  that shift. Compare four-byte footprints modulo the common
  power-of-two alignment, including both wrap directions. Treat a narrower
  read as four bytes. Even a disjoint store can change the next root.
- An unconditional output latch may store one or more such statically
  disjoint words. Copy the latch on every continuation exactly once.
  Read-only below refers to the observed link and key bytes. Reload
  the actual query and root even if a store may have changed their table.
- Tagged conditional outputs with the same static separation proof
  can use the two-root and position tiers if XMM8 through XMM15 are
  available. Execute the entire join, predicate, fallthrough effects
  and countdown on every latch path, including exact hits. Require the
  full continuation and prefix to preserve the comparison value before
  carrying it. A change of root or key after deep cold hits can sample
  history. Reuse still requires both identities. If any scratch, short
  branch or code-size check fails, try the single-root lowering.
- One final scale-one store with an unknown index can use a post-store
  guard on the single-root path. Require direct indexing, separated
  earlier stores, no promotion, unused XMM8 and a latch that overwrites
  flags before reading them. Subtract the store displacement from both
  field displacements. For each low-five-bit index, set a bit only if
  the entire four-byte store is separate from both field footprints
  modulo the smaller of the stride and 32. Projecting a larger stride
  is conservative. A register BT tests the actual index without any
  extra access to linear memory. Restore the full scratch register.
  Never repeat or reorder a guest store.
- A possible overlap normally retires the proof after the update. A
  single-root walk with unused XMM9 may instead repair a full 32-bit key
  replacement. Require a 32-bit key load, separate key and link words,
  a representable signed displacement difference and the actual stride
  for the key alignment test. A partial key, a possible link write or
  an unsupported address form still invalidates the proof.
  Preserve the successor and terminal address. Weaken the invariant mask
  to `mask & ~(head ^ stored)`, even when the write might belong to
  another chain. Every retained bit agrees with both the old keys and
  the replacement. Compare each endpoint with the full store address
  and update only matching cached keys. Scale the original logical root
  as a wrapping i32 before applying the displacement difference in i64.
  Use the saved root or the unchanged source register, even when another
  root issued the write. Preserve the entire borrowed register. This
  path has no cached exact hits, bounds or bitmaps.
- With metered key repair and a free XMM10, retain one exact absent key
  from a full miss even if writes clear every invariant bit. Only the
  active root can use it. After the ordinary rejection test fails, demand
  the second node and its link before consulting this key. A hit or null
  at this node exits directly. Otherwise exact reuse saves at least one
  link load. Restore the actual terminal address, last key, null cursor
  and flags. Retire on a possible insertion of the absent key even from
  a foreign request. Other possibly aliasing stores must still pass
  whole-key repair or retire the proof. Statically or dynamically
  disjoint metadata writes do not invalidate it. If XMM10 is live, keep
  the original repair without an exact negative.
  For a fixed root, duplicate the initial negative across four lanes.
  Rotate in a fresh exact negative on a completed warm miss. Compare
  full keys, including zero. If a replacement conflicts with part of
  the history, duplicate a surviving negative before the stride check.
  Retire when every lane conflicts. Tagged roots never share these
  exact witnesses.
- A proof only affects execution after the matcher independently proves
  identity, effects, bounds and reconstruction of the live outputs.
  Share a cost policy across carried positions and summaries. Prices
  estimate work in avoided probes, not elapsed time. Charge construction
  for a new fact or re-observation after invalidation, repair for a
  possible alias, and a displacement premium for an occupied victim.
  An invalidated fact is unusable regardless of its balance. Qualifying
  bypasses repay the estimate in discrete units. No credit is inferred
  from a mere candidate match. A carried position needs three saved
  strides. A deep summary uses the eight-probe threshold below.
- On a repairable walk with XMM7 free, also bound maintenance by requests
  since entry, the last actual rejection or resumed observation. For a
  trial T, use a limit of floor(T * saving / (saving + cost)). Repair and
  re-observation each cost one summary unit, so they get 32 requests
  out of 64. Charge this age only when maintenance is due. Check at age
  31 before the latch on the possible-alias edge, or 32 after the latch
  on the shared cold and invalidation continuation. Disjoint hot writes
  avoid that check. Any actual rejection renews this clock independently
  of the deeper displacement credits.
  On expiry restore the borrowed register and finish the committed
  update exactly once. Run the original prefix, demanded loads, join,
  conditional update and countdown without consulting a fact. The first
  complete miss restarts observation. Continue at its join with the
  terminal values and flags intact. Only a subsequent cold walk can
  publish again. A fixed root with live XMM7 retains unmetered repair.
- On a tagged repairable walk, a different root may start observation
  after three requests since the current observation began or last
  rejected a query. Check this on the foreign request after the
  consecutive-root test. Store its local timestamp above the root tag.
  A new observation does not replenish the global 64-request budget.
  Only a completed proof can reach reuse. Updating evidence does not
  establish validity or depend on host time.
- For an invariant root copied from an unchanged register, keep the
  next-multiple-of-eight limit unless maintenance is metered. A read-only
  lookup requires a mask that rejects the observed query. A mutable one
  may accept any complete miss of at least two nodes.
- Otherwise require a zero-extending i32 copy, load or address calculation
  defining the cursor, and three additional unused scratch vectors. Execute
  the original prefix once and compare the resulting cursor with the saved
  logical root. Never use facts from a different logical root. Unless
  the two-root policy below applies, a second consecutive request for
  another root may replace the witness through normal observation. A tagged observation
  normally needs an invariant bit, except for the aligned bitmap tier
  below. Stop relearning on a complete or
  partial observation once the unit countdown has advanced by 64 since
  entry or the last saved traversal (mask rejection or exact hit reuse),
  including any short observation charges below. Valid evidence can outlast this window.
  Neither the window nor the replacement policy is used as a correctness
  assumption.
- For read-only tagged chains with an additional dead vector (XMM8),
  the single-root policy measures the first four advances. Charge
  16 extra units of the 64-query observation budget for a chain of two
  to four nodes. A successful rejection restores the budget. Seeing a
  complete chain of five or more nodes disables future charges for this
  loop invocation. A hit never classifies the unseen suffix. Keep the
  original policy when the scratch register is unavailable.
- For a read-only tagged lookup with XMM8 through XMM10 unused, a deep
  hit can prove the first matching logical cursor for one exact query.
  In a warm scan, peel four probes in the single-root policy or
  two in the two-root policy described below. Only later
  hits qualify for reuse on the next identical request. A cached
  head precedes these probes.
  During observation require eight failed probes past the head (slot ten
  or later) before a hit can sustain further observation. Shift out one
  16-bit word per probe. In the single-root policy shift out four extra
  words on a complete miss to keep the original short-chain charge. Never read ahead to classify a hit.
  Execute the original latch and next prefix once. Require both the same
  logical root and the same i32 key, even if scaled addresses coincide.
  Use the scanned root for this check, including a pending foreign root.
  On a match restore the cursor, loaded key, address and flags, then renew
  the observation budget. Otherwise resume normal selection after the
  prefix. A hit supplies no membership information about the suffix.
  Keep the paired scan before the variable-length learning code so changes
  there do not shift the scan relative to the version entry.
- If XMM11 through XMM15 are also dead, a read-only tagged lookup can
  retain one more complete miss. Collect the maximum of each signed
  16-bit half of the i32 key independently. Either half exceeding its
  corresponding maximum proves absence. If the table index derives
  solely from the key and an immediate AND leaves at most one bit,
  at most two roots are possible. In this case also track the signed
  word maxima of the complemented key, which reject values below the
  observed minima. Initialize both pairs from the head and fold the
  same demanded keys into both pairs. Test all four word comparisons.
  Never infer presence, ordering or a matching position from these
  bounds. Normally a zero invariant mask marks an empty spare.
  For indexed bitmap summaries with a nonzero i32 shift, the terminal
  address is always even, including after wraparound. Initialize the
  spare with an odd address and use its low bit for validity instead.
  Neither a logical root of zero nor an address of zero means empty.
  A complete scan with no common key bits can still use its exact miss,
  bounds and bitmaps. The two initial unpaid lanes must be nonzero
  independently of the key mask.
- For this two-root policy the short observation charge applies to
  complete misses of two through eight nodes until a cold miss
  visits at least nine nodes or a warm scan demands a ninth probe.
  After the two peeled probes, copy the charge (16 or zero) into
  the dead hit cursor vector. Shift its low dword left by five after
  each mismatch with a non-null link. Six shifts discard bit four.
  A null link exits before the shift. A hit can still qualify for
  an immediate same-root repeat. Clear the charge on reaching the
  ordinary pair loop. Once cleared, the next warm scan needs only
  one probe after the peeled probes to enter that loop. Keep depth
  accounting out of the steady pair.
  This evidence only affects cost decisions. Never publish a partial
  walk as a membership proof. Once the charge clears, fill an empty
  spare slot on a root switch.
  An active root must pay for construction and displacement before
  replacing an occupied spare. Count only actual rejections. A missing
  key or a common-bit rejection earns one credit. Rejection using the
  full reduction (signed bounds or either bitmap) also earns the
  displacement credit. This remains a single saved walk.
  A completed N-node walk can skip N-1 successor loads beyond the
  head. For aligned indexed summaries, price the remaining lifetime
  conservatively at a switch. Assume no future use. Two independent
  rejections saving at least eight each cover the combined price of
  sixteen. One rejection only qualifies if it used the full reduction
  and saved at least sixteen. Other encodings retain the eight-link
  cutoff and two-credit requirement.
  A spare rejection never pays the primary's debt. Short walks retain
  their nonzero depth lane regardless of the number of rejections.
  In the primary bitmap
  probe a checked short branch and a register-only MOVAPS recover the
  five bytes used by the additional credit shuffle. The usual branch
  range and size limits still apply.
  For deferred indexed summaries, distinguish a rotating set from
  a handoff between two busy roots. At a spare rejection, first check
  whether the preceding root was the primary. If it was not and the
  charged age is at least two, record the current countdown above
  the active terminal address. Treat this as evidence of competition
  only. Dense reuse and primary handoffs neither erase nor extend the
  stamp. A new primary publication clears it. When the primary's
  initial missing key differs from its head in any invariant bit,
  use a short interval of eight requests. Otherwise leave eight
  requests per resident for fresh observation and use the remaining
  48. Bias the recorded countdown by 40 in the short case and compare
  unsigned ages against 48, including the rejection.
  During this interval a paid primary scans a contender at its own
  root instead of displacing the spare. The primary cannot renew the
  interval. The same-key exact miss trial still runs first.
  A separate AVX2 version permits a complete aligned key store with
  independent loaded roots, disjoint link bytes and disposable probe
  outputs. Require every vector alias to be unused. For a conditional
  update, patch the union with the value of the last committed store.
  For a common latch, require the stored query register unchanged
  through the latch. Insert it before the store without moving any
  guest operation. These versions retain only negative membership,
  never positions, exact misses or prefix exclusions. Admit a nonzero
  root after eight non-null advances and a complete miss. Replay only
  the demanded path. Keep eight tags and a shared dual projection.
  Overwrite adds bits even for a node shared by several roots. Never
  remove individual bits. Retire to the original loop after 127
  requests without an avoided walk. Reset all bits and tags together
  on countdown multiples of 512 on unconditional writes or 2048 on
  conditional writes. Before replay, require at least the shared
  repayment horizon in the current epoch. Compare eight tags at once.
  When both fingerprint bits are already set, an unconditional store
  of the query still runs after the ordered scan but needs no bit update.

  A conditional final link replacement can use a different partition
  of the same register bank. Demand the head key and, only on a miss,
  the head link on every query. Tag the selected nonzero suffix instead
  of the head. Keep up to sixteen suffix tags, 2048 key bits and a
  1024-bit footprint of link dependencies. Publish only after a full
  miss and include the terminal null link in the footprint. The index
  shift must preserve at least ten low bits. Check the actual scaled
  link store address against this footprint after the write. On the
  first potential overlap, clear both tag vectors and exclude that
  scaled address from any subsequent certification in the epoch.
  Zero is the initial exclusion, including indices that scale to zero.
  Repeated stores to the excluded address cannot change a certified
  link. Another potential overlap retires the trial after the guest
  latch. Never subtract individual bits from either union.

  For a link-only update under tag pressure (twelve occupied lanes),
  test the remaining suffix again after eight demanded advances.
  A negative proof there completes the already scanned prefix.
  Otherwise only that suffix needs replay after a complete miss.
  For scalar i32 results, RDX may serve as dead scratch under the
  same liveness checks as other volatile non-result registers.
  Omit mutable versioning when a local constant countdown is known
  below the entry guard. Dynamic counts retain the runtime guard.
  In serial Linux x86-64 lazy compilation, a short first i32 argument
  traced through entry copies to the countdown may defer generation.
  Capture only relocation-free instruction fragments, register numbers
  and final scan and exit offsets. Require a straight-line prologue
  with no fixups. Place the immutable recipe and gate in unused page
  padding. If they do not fit, retain the ordinary scan.
  After a short first call, batches below 127 bypass the resolver.
  For local conditional link walks with a distinct cursor, first
  observe the guest scan in unused cold page space. Run two probes
  per request, including the original shallow exits and updates. A
  non-null second successor proves demand for a third probe. With
  fewer than 127 requests left after this one, arm the later batch gate
  by locked compare-exchange from the sampler and resume at probe three.
  Otherwise count demanded probes in a dead SIMD lane. Finish this
  request including its edit and decrement. If fewer than eight links
  led to another probe, continue in the ordinary scan for this batch.
  Require two qualifying scans at most one initial bank trial (16
  requests) apart, with at least 127 requests remaining after the
  second. A distant qualifying scan starts a fresh observation. No
  clocks, per-node guest checks or shared counters enter this decision.
  Resolve under the foreground lock through one shared SysV bridge.
  Each call site supplies an immutable record relative to its return
  address. Preserve the red zone, volatile integer registers and FP
  environment. Resume at the next request
  after the prologue using a proven dead probe register. Failure retains
  the ordinary scan at the same offset. Neither path replays a request.
  A stale resolver without depth evidence returns the sampler even for
  large arguments. A stale sampler cannot downgrade a promoted entry.
  If space or eligibility checks fail, including when the displacement
  spans cache lines, retain the original count-only gate.
  In this fallback, for the first batch of 127–1023 requests advance by one
  byte past a NOP and use the scan. A second such demand or a batch of
  at least 1024 requests pays for generation. A long first call still
  compiles normally. This is a bounded demand estimate, independent
  of wall time and guest keys.
  Under the serial foreground lock, recheck the stub and emit only
  the prologue and proof region into one fresh page. Jump to the
  original scan on rejection or retirement and the original exit on
  completion. Publish after RX protection. Retain the cold mapping
  for in-flight calls. No proof contents survive the call. Background
  tiering, OSR and dWasm do not use this gate.
  Use the replacement price and capacity to limit the initial shared
  proof trial to 16 requests. Before replay, the eight-advance guard distinguishes a completed deep
  reduction from shallow hits. The first such reduction into an empty
  tag queue earns a full reuse window. Subsequent renewals require
  an actual shortcut. A conflicting link can clear the queue, but
  extension never clears its quarantine or overrides retirement.
  For promoted conditional link edits with distinct index, address
  and scratch registers, run two ordinary comparisons before starting
  the trial. After a second mismatch, initialize the empty bank with
  the second cursor and resume before its link check. Shallow writes
  precede any bank state. Allow 192 additional bytes within the same
  page for this path.
  For a local promoted template, reserve at most one byte in a lazily
  allocated 256-byte module table. Do not recycle slots on eviction.
  On unproductive retirement without credit, record the binary order
  of the remaining work. For
  subsequent eligible batches use the ordinary scan while the order
  of the new batch is at most two above the hint, decreasing a positive
  hint by one per bypass. On retry clear the hint. A successful trial
  stays active until actual bank expiry. No keys, addresses, guest
  results or proof validity bits cross the boundary. Concurrent calls
  may lose a hint or delay a retry. Each single-byte access is atomic
  on x86 and both routes preserve the full guest semantics. Keep the
  prefix alignment and allow 96 bytes for entry and retirement together.
  Absent storage, use the ordinary per-batch policy.
  When the entire loop leaves R11 untouched, every exit kills it and
  key repair does not need the pending root's high word, allow a total
  of 384 bytes for metered feedback in place of the 96-byte allowance.
  Count each completed replay in nodes, capped at 65535. Charge the
  measured depth once for a free slot and twice for replacement.
  Credit only actual avoided suffix scans at the
  minimum observed depth. Both operations count a key and a link load
  per node. An evicted minimum can understate savings. This is a load
  estimate, not a cycle measurement. Every 2048 requests preserve the
  bank only for a positive balance. Reset the balance either way.
  Never delay conflict handling or carry a proof across invocations.
  A positive final epoch sets the sign bit in the existing hint byte.
  This grants one retry without a penalty. If the twelfth tag was
  occupied, prefer the deeper suffix after eight demanded advances
  on the next three profitable low-pressure batches. Within a batch
  use the same twelfth-tag threshold for composition. A profitable drop
  from at least twelve tags to two through eleven suggests a smaller
  shared working set. Extend once for twelve batches, then retry
  direct tagging. A single tag receives no extension. Check all the
  usual candidate, fingerprint and write guards. Negative completion
  forgets pressure. Races can affect the preference only.
  Grouped arrays and open-addressed probes can use one distinct
  byte from the same bounded table in the serial resolver. Arrays
  measure the first query for up to three controls after an unpaid
  trial. A deep observation consumes two extra bits of that window.

  For grouped rings, advance the high six bits by 16 modulo 63 at
  each eligible entry, with end-around carry and 63 representing zero
  after startup. An expiry sets both low bits (unpaid). A normal
  active exit with a spare lane clears only bit zero. This changes
  unpaid to provisional and leaves an active batch active.
  Even phases 2 through 14 always admit a full trial. This independent
  schedule bounds the next opportunity to at most 15 eligible entries
  in uninterrupted serial execution. At other phases, active (00)
  admits a full trial, provisional (10) admits four requests and
  unpaid (11) takes a control. Treat 01 as unpaid. Admission clears
  both low bits. A qualifying reuse in the provisional window earns
  the same renewal as in a full trial. A control prices its first
  query locally and does not set debt. A later sample can earn reuse.
  In cold grouped scans skip the final partial sampling window
  (fewer remaining requests than lanes). It cannot provide a
  full bank of new observations.
  The unrenewed trial expires by the final request. A spare lane
  bounds insertions since entry, including suffix copies. A full
  bank leaves the existing debt bit untouched. This filter cannot
  validate a lookup or change the independent phase. Do not revisit
  the entry budget as the request count falls. Races and interrupted
  batches may change scheduling. Never carry addresses, values or validity across calls.

  In the shallow ring restart try two groups of four scalar steps
  before switching to cold probes. The second group continues at the
  first unvisited cursor. When the latch immediately overwrites the
  key without reading it, retain ordinary comparisons through the
  second key test. After two mismatches, continue at the second
  sentinel test and prefer empty exits on subsequent probes.
  On a later key match, allow a conditional move
  to combine the key and sentinel exits at the start of each group.
  A collision preserves the full key. The optional layout gets a
  second 224-byte restart budget. Retry the regular layout on overflow.
  Budget one cache line for the feedback entry block and up to 160
  additional bytes for rings (40 at exit) or 24 for arrays before
  alignment. A cold array scan may compare two four-word groups
  when both fit inside the initially proven bound. At the exact end,
  replay the final scalar step to recover the last loaded word.
  Store only the live bytes of each fragment. The serial compiler
  remembers eight local templates per module in recency order. Page
  indices and a folded 24-bit exit prefix fit with a reuse bit in
  eight bytes per entry. Reusing a page earns one eviction credit.
  On insertion, scan from the oldest slot, consuming credits until an
  unprotected slot is found. If all were protected, evict the oldest.
  After saturation, allocate 24 trial descriptors on demand. Grow to
  88 and then 192 trials on overflow, covering 32, 96 and 200 shapes
  including residents. Each five-byte trial keeps both page numbers
  exact. When both fit in 16 bits the extension byte instead holds
  a tagged seven-bit discriminator. Wide pages always require full
  verification. Keep the old ring if allocation fails. At
  capacity, overwrite pairs from the end, lower slot first within
  each pair. This avoids evicting in the same order as a sequential
  scan in either direction. Fresh misses enter history without
  disturbing residents. A verified history hit exchanges positions
  with a replacement victim, earning the same credit as a resident hit.
  Losing a descriptor never unmaps a page or alters a published stub.
  Four bytes or fewer from the exit can reject a mismatch. Regardless
  of this prefix, to reuse an entry require equal
  packed recipes and equal complete cold bodies of at most 4096 bytes.
  All fixups must be local branches, excluding even a recursive call.
  This covers the original fallback and return code targeted by the
  promoted entry. Guest data and proof stamps remain invocation-local.
  A link-tracked key test may select the two halves of its fingerprint
  word together without changing the bit projection or link footprint.

  An optional
  preceding aligned store of the query into a key field adds its bits
  before that update block. This remains conservative even when tails
  overlap. Keep the shared code cap. Partial stores and unproved
  address calculations cannot use this suffix proof.

  For an aligned indexed lookup with independent roots and immutable
  key and link fields,
  consider sharing a single negative filter when a paid primary
  encounters a challenger during spare protection. Require the key
  load result and scaled address to be disposable across the latch,
  next prefix and all exits. Allow unconditional output stores only
  in the common latch when their field ranges are disjoint from both
  observed words, including after i32 index wraparound. A full MOV32rr
  redefinition of the address before its first read kills the old
  address. A self copy does not. Execute the latch exactly once even
  after a proof skips the scan. Re-execute the next request prefix
  after the store. Retain the original private-memory,
  countdown, register and control-flow proofs. The shared tier may
  add at most 1312 bytes after the existing version fits. Otherwise
  leave the original challenger edge intact.
  Sample at countdowns congruent to zero or one modulo 64, with
  more than 64 requests left. Follow the guest order until a hit,
  null or 64 non-null advances. Only in the last case, with a nonzero
  root, reuse the dead XMM registers and replay the immutable prefix.
  Keep up to eight full nonzero root indices and the union of their
  key fingerprints in 1536 bits when R10 or R11 is unused by the
  entire region and dead on every exit. Use that register for the hot
  pair and the upper half of the age register for the trial. When
  both registers are available and the host OS and CPU support AVX2,
  use 12 YMM registers for 3072 bits. Match the same 15-bit hash
  projection on insertion and query. Select a 256-bit vector with
  bits 8 and above, its half with bit 7 and a word with bit 6.
  In the AVX2 tier set a second bit in the same word using key bits
  10 through 15, below the prefix and above common alignment bits.
  Require both bits before treating the fingerprint as a possible hit.
  Equal bit positions are valid. A positive test alone cannot return
  a position. Keep active vector operations VEX encoded and clear upper halves on
  expiry and normal exit. The shared byte cap is unchanged. When
  neither R10 nor R11 is available,
  use 1472 fingerprint bits, with the hot pair above the age and the
  trial above the final 64 fingerprint bits. In this fallback the last
  two logical slices share the same physical bits for insertion and
  testing. A collision can only force a fallback. When both R10 and
  R11 meet the same dead-register proof, use R11 as a 64-bit absent
  prefix mask indexed by key bits 16 through 21. Otherwise use the
  second dword of the age register indexed by bits 16 through 20.
  Initialize the selected mask with every bit set. Each
  observed prefix clears one bit. Only a fresh bank may set it again.
  Once zero, this mask cannot exclude any further keys in this bank.
  Use the zero flag from testing or extracting the mask to skip the remaining
  projection check. The primary fingerprint set still only grows.
  Never let saturation suppress exact reuse or admit a tag. Probe an
  unregistered chain before folding it. Only a complete miss warrants
  replay of the immutable chain. Before replay, require at least
  eight future requests both before guest exit and before shared
  expiry (one full tag rotation per required reuse). Otherwise retain
  only an exact trial miss. Only a null successor
  after replay publishes a tag. A negative shortcut requires a full
  root match and either
  a set prefix bit or a clear fingerprint bit. With the same
  dead-register proof, omit restoration of the terminal key and
  scaled address on a primary or spare rejection. Keep the existing spare protection interval.
  A possible hit, zero root or overflow of the tag set still scans
  in guest order. Group up to three demanded probes per backedge,
  checking each match before loading its link and each null link
  before reading another node. Discard local branch fixups if the
  optional tier exceeds its budget. A skipped walk renews the trial.
  Allow two observation windows including the renewal and current
  request to tolerate
  bursts of collisions or hits. At a countdown difference of 127,
  discard the shared summary after the current prefix. When the
  position history fits, initialize fresh budgets and clear all its
  active cursor lanes before checking the same request. This lets
  recurring hits use the existing bounded history without reducing
  the fingerprint capacity. Otherwise continue with plain scanning.
  After a hit, pack its first cursor and logical root in scratch.
  Carry the key across the latch. Reuse only if key and root match
  after the next prefix. A mismatch resumes after that prefix.

  A fallback walk reaching null writes a trial pair without
  renewing the bank. Check the hot pair before
  testing tags. Consult the trial only on the fallback path. A trial
  hit promotes it and demotes the previous hot pair to trial. A hot
  hit only renews the full countdown. Other misses replace the trial.
  Require both full i32 values to match. A zero root is invalid in
  either entry. A zero key is valid. Learning a new root clears the
  validity lane of the pair sharing the age register. The other
  pair remains valid under the existing immutability proof. Bank expiry discards
  both entries. No exact result publishes a root tag.
  Never consume overwritten evidence. All state is invocation local
  and has no effect on dMIR.
  If the active proof has not repaid its cost, the consecutive-request
  gate can still replace just the active proof. For deferred
  summaries give each of the two residents a chance per required
  credit first. Below a charged age of four, still save the actual
  challenger and scan its root but defer the consecutive-root test.
  For aligned summaries shift a saturating depth marker by one byte
  per failed non-head probe. At publication, pack the upper words as
  two unpaid markers followed by the deficits for sixteen and eight
  links. On a reduction, first shift one word and replicate the last.
  On either path take words [1,3,3,3] of this group, preserving the
  eight-link deficit on every subsequent use. Check word four for
  repayment. Duplicate the upper four depth
  words when projecting onto the short-walk charge so that subsequent
  history checks keep the eight, six, four and two link thresholds.
  Use register-only MOVLHPS to pack the warm position and completed
  tag, and MOVAPS to restore the tag. These recover three prefix bytes
  to preserve ordinary scan and rejection offsets. All operands are
  registers. Never treat an arbitrary invariant mask as a 16-bit marker.
  The original 64-query observation limit still applies. Check it also
  before a one-off scan. Consult a matching spare first since a gap
  between rejections does not invalidate the proof. On expiry of
  one-off observation, finish the remaining queries without retaining
  evidence. Enter at the first probe if the query prefix already ran.
- During learning in this tier, compare the head before saving the root.
  On a mismatch save the full logical root before loading its link.
  If the link is non-null, save the head key and compare the demanded
  second key. On a hit, enter the same latch as a head hit, preserving
  the cursor, address, key and comparison flags. Only a second mismatch
  initializes the bounds and depth counter. Seed the bounds with the
  head and fold the already loaded second key exactly once. Later shallow
  hits restore equality at the latch without repeating the load.
  For retained walks eligible for cross-root history, combine the
  verified final i32 decrement and zero test into one subtraction
  in each copied latch. The signed entry guard admits at least 32
  trips, and the latch is the only counter write. Subtracting one
  from a positive signed count cannot borrow or overflow, so the
  defined test flags agree. Keep the original layout on tables
  where the key alone selects the root.
  On the proof-free path put the latch before the prefix. Probe the
  current cursor separately, then probe in groups of three. A full
  group continues at the group entry, skipping the prefix and the
  separate probe. A scan of d nodes takes floor(max(d - 2, 0) / 3)
  group backedges. This removes one taken backedge at depths 4, 7,
  10 and so on compared with grouping from the head. Each mismatch
  falls through to the link. Check every hit before loading its link
  and every null link before reading the next node. Use a short backward
  branch only for an already emitted label in signed byte range.
- Separate proof admission, validity and reuse. The private walk
  matcher establishes the immutable footprint, live registers and
  exact exit recipe. Admission uses the remaining guest count alone.
  A change in miss spacing never authorizes a cached result. No clock,
  pointer identity on the host or shared profile affects this decision.
- In the indexed read-only tier observe a cold traversal after the
  second mismatch. With no spare, the spare tag is free to hold the
  countdown at entry or at the previous observed null. At a null,
  compare the unsigned difference to eight and advance that timestamp.
  A gap below eight admits a reduction. This is a local estimate of
  miss frequency, including the initial interval from entry. Sparse
  observations exit directly with null flags, terminal address and key.
  Hits stop before reading their link and need no hash. The existing
  depth counter still governs repeat and multi-root admission.
- On an admitted miss, reconstruct the saved head address and fold
  the immutable chain in the same order. Do not replay the prefix or
  latch. The reduction shares one insertion site for head and suffix,
  and measures depth past the head. Only a completed reduction may
  publish. A valid spare owns its tag, so never use that tag as
  a timestamp. Fold directly when learning with an occupied spare.
- In indexed walks that retain an exact missing key and have no output
  stores, form two negative maps per retained root. Use bits 17..23
  and 24..31 of each key times 2654435769 modulo 2^32 for the 128-
  and 256-bit maps respectively. Include the head and terminal key.
  Publish only on full exhaustion under the observation and spare
  validity rules above. A clear bit in either map excludes the key at
  this root. Two set bits may still collide. Fall back to demand order.
  Keep the exact miss, invariant and signed bounds checks.
  Pack the first successor beside the head key. Its former register
  holds the small map. On a root transfer split that map across the
  spare mask and head registers' high qwords. A cold head update must
  preserve the spare bits even if the new walk exits early.
  After checking the active root, test for the exact known miss before
  checking its head. If the query equals the saved terminal word, skip
  negative checks and scan in order after the head comparison. An earlier
  occurrence can have the same key.
- For filtered walks check the actual first key and then its link
  before displacing either proof on admission. A hit or single-node
  miss keeps both. Otherwise hand the demanded successor, head word
  and logical root to learning without replaying the prefix.
- Repayment affects replacement only. It supplies no evidence for a
  third root. If the incoming key equals the active negative, try
  a single exact miss before rebuilding. Honor the observation limit.
  Scan the new root from its own head and stop at the first match.
  Only after null may consecutive identical root/key requests reuse
  that miss. Preserve the last word across both copied blocks and
  restore the scaled address, zero cursor and null flags. Invalidate
  the borrowed position before resuming after an identity change.
  These decisions use no profile outside this loop invocation.
- A spare stores the logical root, invariant bits, signed bounds, terminal
  key, optional scaled terminal address and any complete negative proofs. On an exact root
  match it can reconstruct a proven miss, including the original flags.
  If inconclusive, scan from the actual head in demand order. A partial
  observation never replaces the spare. Never transfer hit positions or
  successors across roots. Both proofs expire on leaving the region.
- For the same read-only two-root tier, a deep hit followed by the
  same key at a different root can warrant tracking exact positions.
  Omit this history when the root is loaded from a private read-only
  table at an index computed solely from the current key. Trace the
  zero-extended index back through i32 copies, immediate masks and
  constant shifts. Reject this cost shortcut on an unknown definition
  or an intervening key change. It must never authorize a cached value.
  Keep the existing exact root checks and the plain head if it fits.
  Otherwise count deep same-key root switches independently of repeat
  renewals. Each cold switch drops one of four short charges. Admit
  when the low charge reaches zero, at latest on the fourth switch.
  Previous scans may already have cleared charges. For established
  proofs keep the 64-unit observation window. If the short charge
  still applies at warm expiry, continue at the plain probe without
  repeating the prefix. A cold hit qualifies by its own depth.
  The switch to exact history discards both
  proofs and starts with empty cursor lanes. Keep four entries per bank in
  parallel root, key and cursor vectors. Match both i32s
  exactly. Zero cursors always require scanning, even for a valid slot
  zero. Multiple matching nonzero lanes agree because memory is immutable
  throughout the region and every scan stops at the first match.
  With warm position reuse and peeled probes, use the three dead
  membership vectors XMM10 through XMM12 as a second FIFO. Zero the
  second bank of cursors on every admission. Before an accepted insertion,
  shift the oldest root, key and logical cursor into the second bank
  together. Intersect root and key equality with nonzero cursors in
  the primary bank. Reduce this bank first. Only a zero result enters
  the secondary comparison. Reduce that bank independently and return
  a hit to the same restoration path. Charge a miss only after both
  fail. Preserve the primary lane-zero match so a secondary hit cannot
  count as newest. Compact versions retain a single bank.
- For indexed immediate repeats in this tier, carry the matching key
  across the latch and prefix only when neither writes any register
  alias of that key. Compare the logical root in the address temporary
  and rebuild the address before use. Otherwise save and reload the key.
  Before entering the cold repeat loop reserve one observation unit
  for the next query. Every successful repeat renews the window.
- Keep validity separate from profitability. The walk matcher proves
  the immutable footprint and available scratch registers. Within it,
  indexed walks with retained independent roots and a preserved key
  may also keep one exact first position across warm queries. Omit
  this probe if the last prefix definition of the query is anything
  other than a direct i32 load. Counter-derived queries can change
  on every iteration. This cost hint cannot prove equality. Pack the
  logical cursor, key and scanned root in a private vector. Clear it
  when publishing a new membership epoch. After the direct probes,
  reuse only on full key and root equality with a nonzero cursor.
  Reconstruct address, loaded key and flags for the repeat latch.
  Renew the window only if the restored logical cursor differs from
  the next demanded cursor, proving at least one saved link. This
  saturating estimate needs no work on each traversed node. A budget
  cannot establish equality or extend evidence past the region.
  On a completed miss also pack the exact failed query above the
  two bounds in the low word of the maxima vector. Carry it with its
  root into the spare slot. Only after matching the full logical root
  can equality with this key prove absence. Use the same terminal
  reconstruction as a failed invariant test. There is no sentinel key.
- In exact history mode retain the original logical root and query.
  For full, read-only indexed history, check both banks on demand
  before any prefix loads from the chain. A nonzero exact tuple
  certifies the first match, including both skipped links. Restore
  the scaled address, cursor, key and flags. Keep both banks in place
  on hits. A newest hit renews 63 checks. An older hit also renews
  the last credit and the terminal scan reserve. Only a new scan hit
  can insert. If both banks miss, probe the first two nodes before
  charging, returning immediately on a match or null. Changing the
  miss interval changes only the immediate in the countdown compare.
- Other peeled walks retain the two direct probes before checking
  history. Compare the full cursor of a restored hit with the next
  demanded cursor. Equality saves one key probe and renews 63 checks.
  An older hit that skips a link earns full renewal and can refresh
  its position. Preserve the masked primary lane zero to identify a
  newest hit in either schedule. Compact history has no peeled probes.
  A suffix scan that finds a key normally inserts the position without
  earning reuse credit. When the two newest keys both match,
  protect the queue for one failed check after full renewal (63–64
  credits) and pause insertion under cyclic pressure (47–54 credits).
  Intersect the key mask with the unary credit mask, shift left one
  bit per 64-bit lane, then test the low byte of the byte sign mask
  for 0xff or 0x3f. Neither decision can authorize reuse.
  A scan ending at a null link skips insertion, preserving
  all retained positions and the terminal key, cursor, address and flags.
  Use two 64-bit masks, initially all ones, for failed checks and
  terminal scans. Keep a reserve in the high half of the scan vector,
  initially zero. An exact hit restores the check mask. Only a hit
  that saves a link and refreshes an older entry also refills both
  halves of the scan vector. A suffix ending at null shifts both halves
  right by four bits independently. With warm position reuse and two
  direct probes, save the first demanded suffix cursor. If its shifted
  address differs from the terminal address, at least one more node
  was visited. Charge two additional bits in that case. This cost
  estimate has no effect on validity. When this exhausts scan credit,
  complete the guest latch exactly once. If another query is due, start
  learning membership anew with no retained evidence.
  On a failed check shift the check mask right by one and cap it with
  the low scan mask. If the result is zero, shift the reserve into the
  low half, clearing the high half, and use it as the new check mask.
  With no credit left at a failed check, switch to grouped scanning from
  the current cursor. Otherwise continue the suffix scan there.
  No prefix or probe is replayed. After a productive reuse this bridges
  one additional cold interval. With no terminal misses or intervening
  hits, after full renewal the 64th failed check spends the reserve
  and the 128th retires
  history. Without a reserve, exhaustion retires history directly.
  If the version exceeds its byte limit, first fold the separate plain
  probe back into the three-node group. If needed, omit the two direct
  history probes and the second bank as well. This compact form
  returns to the original byte limit and checks history at the head
  and refills all masks on every exact hit. It retains the original
  hit insertion rule and skips insertion on terminal misses. If still too
  large, discard optional history and its fixups. Never change the
  original guest loop on rejection.
- For statically disjoint output latches that qualify for warm position
  reuse, bound unproductive membership checks even if both roots stay
  resident. Use guest requests since the last renewal as a cost estimate.
  A proven rejection or an exact deep reuse can renew this observation
  window. A failed probe cannot. After the direct probes and the exact
  position check, an age of at least 32 enters grouped scanning at the
  next demanded cursor. Preserve the current prefix and all guest effects.
  After a grouped scan commits its output and checks the remaining count
  for zero, a multiple of 64 starts a new membership epoch before the next
  prefix. Expired observations cannot re-enter as valid evidence. This is
  a bounded sampling interval, independent of clocks or external counters.
  Other loops stay in grouped scanning after history retirement.
- A direct indexed search may carry common key bits through a verified
  move to the front. Require a single straight-line update block and
  disjoint link and key fields. Track register values to prove the two
  ordered link edits `P.next = D.next`, `D.next = H` and root assignment
  `H = D`. Here H is the old head and D the match. Every other store
  must be disjoint from both fields. Retain evidence only for a nonzero
  head and a distinct nonzero match. At the detach store compare its
  effective index with the address actually visited immediately before D.
  A failed check continues at that store with no duplicated access and
  expires the witness. A tail move replaces the saved terminal key and
  offset with those of its predecessor. Use the old head key only as a
  representative of invariant bits. Start inconclusive scans from the
  actual root to preserve first-match order, and relearn immediately
  if the observed root no longer matches the expected root.

The direct emitter also supports the following reduction rule.

- A load-only multiply reduction with an independent i32 countdown can
  run two bodies per branch. Odd counts enter at the second body after
  rounding the count up modulo 2^32. Preserve each original address
  update, load and arithmetic operation. Restore TEST flags on exit.
  Share the existing one-expansion budget with counted-loop expansion.

### Compilation Entry Points

- **EagerJITCompiler**: WASM full compilation
- **LazyJITCompiler**: WASM on-demand compilation (multi-threaded)
- **EagerEVMJITCompiler**: EVM full compilation (Multipass only)
- **MIRTextJITCompiler**: Compile from MIR text (testing/debugging)

---

## External Contracts

### Upstream Dependencies

| Module | Usage |
|------|------|
| `runtime/` | `Module`, `Instance`, `EVMModule`, `CodeEntry`, `CodeMemPool` |
| `action/` | `vm_eval_stack`, `vm_eval_stack.h` (EVM stack) |
| `evm/`, `evmc/` | EVM semantics, instruction table, `evmc_opcode` |
| `common/` | `ErrorCode`, `WASMType`, `MemPool`, `ThreadPool` |
| `platform/` | `mprotect`, memory allocation |
| `utils/` | `Statistics`, `JitDumpWriter` (perf integration) |
| LLVM | `TargetMachine`, `MCContext`, `TargetInstrInfo`, `TargetRegisterInfo` |

### Downstream Consumers

| Module | Invocation |
|------|----------|
| `action/` | `performMultipassJITCompile` / `performEVMJITCompile` calls `EagerJITCompiler::compile()` / `EagerEVMJITCompiler::compile()` |
| `vm/` | Indirectly via the action layer |

---

## Invariants and Permissions

### Compilation Context Invariants

- When `CompileContext::Inited == true`, `MemPool`, `CodePtr`, `FuncOffsetMap`, etc. are in a valid state
- `EVMFrontendContext` must have `Bytecode`, `BytecodeSize`, `GasMeteringEnabled`, `GasChunkInfo` (if chunk metering is enabled) set before `compile()`

MIR local constant lookup in blocks with at least 32 statements indexes the
nearest completed direct assignment. Publish the entry only after rewriting its
operands, including self-updates; a dynamic assignment invalidates an earlier
constant. Reset touched entries between blocks and all entries between functions.
Read the current RHS through the assignment pointer. Short blocks retain prefix
scans, and the index must preserve their local dataflow semantics.

FastRA regmask displacement uses the original live-set scan for small sets. When
the virtual set exceeds the physical register-unit count, discover assigned
values from the bounded unit-state map, deduplicate aliases, and restore original
dense-array order before displacement. Spills must not insert or erase live-set
entries while discovered pointers are used. Use full-width sparse indices so
unit-to-live-entry lookup stays constant time for large sets; truncated sparse
indices can require a dense-set probe walk. Allocation choices, spill order,
publication and guest call-clobber behavior remain unchanged.

FastRA indexes the original instruction order of self-loop basic blocks
with more than 32 instructions. Its within-block liveness queries use
this order while allocating the block. Instructions inserted during
allocation can be compared with the original list walk.

FastRA prunes dead cross-block live-outs in one linear pass (`MayLiveAcrossBlocks`
is intersected with virtual registers read before their first full definition in
at least one basic block). For functions containing at least one loop backedge,
FastRA pins up to five hot cross-block 32/64-bit virtual registers into free,
non-clobbered callee-saved registers (preferring encodings that do not force a
`disp8=0` base byte), plus up to eight unused caller-saved GPR/XMM registers in
call-free functions while keeping at least five unpinned registers per class.
FastRA normally requires a weighted operand score of six. If there are
at most 16 potentially cross-block virtual registers and no calls or register
masks, scores of four and five are also eligible for unused caller-saved
registers. These candidates sort after the original candidates and exclude
all callee-saved aliases. This covers values defined on two paths and read by
two more paths inside a loop, without building global live intervals.
Before per-block reverse allocation, an O(N) pass folds single-block `COPY` and
`SUBREG_TO_REG` chains reading pinned registers, 3-instruction 2-address
self-updates, and non-tied single-def writes into root pinned registers.
Loop-free functions skip pinning and incur zero pinned-table overhead.

In Greedy RA, `CgBlockFrequencyInfo` passes `CgLoopInfo` into
`CgBranchProbabilityInfo`, which applies the static loop-branch heuristic
(124/128 stay vs 4/128 exit on 2-successor loop exiting blocks) when explicit
successor probabilities are absent. `CgVirtRegAuxInfo::isRematerializable`
checks `LLVMWorkaround::isTriviallyReMaterializable` instead of halving spill
weights for all non-PHI intervals.

### Wasm Loop Memory Idiom Recognition (`MIRLoopIdiom`)

`MIRLoopIdiom` runs inside `MIRPeephole::runOnMFunction` on Wasm functions that access linear memory (identified RTTI-free from the Wasm stack-check entry prologue followed by the `MemoryBase` load from `$0`, leaving EVM and text MIR untouched). For call-free, trap-free, gas-free 1-, 2-, and 3-block Wasm loops whose loop-carried modified variables are strictly linear `i32` induction variables and whose memory accesses are strictly linear-memory loads/stores (with exact `WasmCheckMemoryAccess` parity when software bounds checks are enabled), it recognizes:

- **Contiguous copy** (1/2/4/8-byte scalar or 2x/4x/8x-unrolled forward, and 1/2/4/8-byte backward): emits an entry guard checking minimum byte/iteration threshold, exact `uint64` linear-memory bounds and non-wraparound, and exact direction/overlap equivalence (`(Dst - Src - 1) <u (N - 1)` for forward; `(Src - Dst - 1) <u (N - 1)` for backward), dispatching to `std::memmove` and updating exit-reachable live-out variables on success.
- **Contiguous fill** (1/2/4/8-byte scalar or unrolled loop-invariant store): emits threshold and `uint64` bounds/non-wraparound guards, dispatching to `std::memset` (1-byte) or `Instance::memSetI{16,32,64}OnJIT` (fast-pathing uniform-byte patterns to `std::memset`).
- **Forward byte scan** (`memchr` 2/3-block bounded and `strlen`/rawmemchr unbounded): validates target byte range (`[0, 255]` for `load8_u`, `[-128, 127]` for `load8_s`), emits bounds/non-wraparound guards, and dispatches to `Instance::memScanByteOnJIT` (`std::memchr`).

Every failed guard falls back to the unmodified original scalar loop before any loop variable is mutated, preserving exact overlap-repeat semantics, partial writes before OOB traps, 32-bit wraparound behavior, dWasm gas accounting, and deterministic function-local dMIR.

### Counted Affine Bounds-Check Versioning, Store Promotion, and Scalar LICM (`MIRLoopOpt`)

`MIRLoopOpt` runs inside `MIRPeephole::runOnMFunction` after `MIRLoopIdiom` and `MIRValueOpt` (and triggers a conditional cleanup `MIRValueOpt` pass when it modifies the function):

- **Part A — Counted Affine Loop Bounds-Check Versioning & Store Promotion**: On Wasm linear-memory functions with software bounds checks (`UseSoftMemCheck`) or Guarded mode (for load-modify-store promotion), single-entry 1-block bottom-tested (`PostTest1`) and 2-block top-tested (`PreTest2`) call-free, trap-free, gas-free inner loops whose exit condition tests a linear `i32` induction variable (`Countup*` / `Countdown*`) and whose memory accesses are affine functions of linear IVs and loop invariants receive a preheader guard checking `TripCount >= 1`, 32-bit non-wraparound, and `uint64` bounds `<= Boundary`. On guard success, execution enters a cloned fast loop with covered `WasmCheckMemoryAccess` instructions removed (eliminating `startNewBlockAfterBranch()` basic-block splits inside hot inner loops) and optionally hoists non-overlapping invariant scalar linear-memory loads under an explicit `[LdStart, LdEnd)` vs `[StMin, StMax)` disjointness guard. For up to `kMaxPromotedStores = 2` unconditional 4/8-byte scalar (`i32`/`i64`/`f32`/`f64`) invariant stores with no static overlap (and no `ExitBB` PHIs): Pattern B pairs matching invariant loads+stores in both Guarded and SoftMemCheck modes (loading in `GuardBB`, replacing with `dread`/`dassign`, and writing back in `FastExitBB`), while Pattern A sinks pure invariant stores only in SoftMemCheck mode. During `CloneBlock`, `LocalVarRemap` privatizes strictly block-local dead-in/dead-out temporaries so single-def/single-use properties stay intact for `X86CgPeephole::foldScalarLoad`. On any guard failure, execution falls back to the untouched original slow loop, preserving exact OOB trap timing, partial writes, aliasing behavior, and gas accounting.
- **Part B — Deterministic Trap-Safe dMIR Scalar LICM**: On natural loops without calls, gas checks, or stack checks, pure non-trapping loop-invariant expressions and pure invariant `dassign` computations (arithmetic, shifts, `uext`/`sext`, FP arithmetic, non-branch `cmp`/`select`, excluding trapping `div`/`rem`/`fptosi`/`fptoui`/overflow, loads, stores, calls, EVM carry chains, and protected EVM gas register) are hoisted into a preheader (lazily created when needed) in deterministic RPO and source order.

  Before either native x86 or LLVM lowering, scalar LICM skips every loop
  nested in a natural loop with a `GasLimitExceeded` edge. A source block
  must also dominate every latch of the loop being optimized.

### Wasm Frontend Inlining (`WasmInliner`)

`WasmInliner` (`src/compiler/wasm_frontend/wasm_inliner.h/cpp`) performs deterministic single-pass callee inlining inside `FunctionMirBuilder::tryInlineCall` with static callee-size, caller-budget, depth (`MaxInlineDepth = 2`), local-count (`MaxCalleeLocals = 32`), and recursion-cycle bounds:

- Cold / non-loop call sites keep `MaxCalleeCodeSize = 64` B and `MaxCallerInlinedBytes = 512` B.
- Loop call sites targeting straight-line, call-free leaf callees receive a bounded loop bonus: `MaxLoopCalleeCodeSize = 96` B without constant arguments, `MaxStraightLineLoopCalleeSize = 224` B when at least one argument is a compile-time constant (`MInstruction::Kind::CONSTANT`), and `MaxLoopCallerInlinedBytes = 2048` B.
- Callees larger than `MaxCalleeCodeSize` (`64` B) cap remaining inline depth to `1` to prevent nested code-size explosion, and recursive bonus propagation is disabled on inner calls.

### Lexicographic two-limb comparisons

X86 lowering recognizes i32 boolean selects expressing lexicographic i128
comparisons from unsigned i64 low limbs and signed/unsigned i64 high limbs.
Equality/inequality of the high limbs chooses the appropriate comparison arm.
Only i64 local reads are eligible. Already-materialized comparisons fall back
to preserve cached boolean snapshots. The equality operands must provably refer
to the same high-limb values, including snapshots taken before a local rewrite.
Expression-owner walks are bounded to 32 parent links. Alias resolution stays
in the current MIR block, with at most 128 visited
statements per operand; exhausted proofs fall back to ordinary lowering.
The current statement iterator comes from the existing lowering traversal,
without repeated searches from the block start. Lower all four operands
before emitting CMP/SBB/SETcc, preserving their order and the borrow flag chain.
No memory access, call or potentially trapping expression is moved. This
requires baseline x86-64 instructions and applies to either register allocator.

### Observable Wasm NaN bits

Both MultiPass backends use `OpcodeDesc::requiresCanonicalNaN` for
floating-point results. Arithmetic, rounding, square root, min/max and
promotion/demotion produce positive canonical NaNs (`0x7fc00000` or
`0x7ff8000000000000`) before any subsequent operation, including stores
and integer reinterpretation. Constants, loads, reinterpretation and
sign-bit operations preserve payloads. This distinction is tested against
the interpreter by `nativeJitChecks` in eager and lazy modes.

**Upgrade boundary:** older x86 MultiPass builds could retain payloads or
produce a negative NaN, and older interpreter conversions could retain
payloads. A contract that reinterprets or stores those bits can return
different bytes or update different state on a mixed-version network.
Activate the change at the same execution boundary on all nodes, recompile
modules and use the original engine for historical replay. The comparison
does **not** cover SinglePass (including a SinglePass tier before OSR):
its x86 arithmetic can propagate NaN payloads even though min/max explicitly
canonicalize. Do not mix it with the tested modes for bit-sensitive workloads.

### Saturating Wasm float-to-integer conversions

The Wasm frontend represents each enabled `trunc_sat` as one signed or
unsigned conversion (`wasm_trunc_sat_s` or `wasm_trunc_sat_u`). These
opcodes are appended to keep all previous opcode values stable. The input
is evaluated at the instruction site, including when the result is dropped.
The conversion has no Wasm exception edges of its own. The ordinary
trapping conversions retain their existing checks.

The x86-64 backend builds exact power-of-two thresholds from integer bits.
Unordered input returns zero. Signed saturation shares the comparison against
the minimum with the NaN check. Unsigned i64 uses signed conversion below
2^63 and an exact subtraction of 2^63 followed by high-bit restoration in
[2^63, 2^64). Only in-range inputs reach CVTT. The strict dWasm feature
profile continues to reject these Wasm 2.0 instructions.

### Division and remainder by a literal divisor

The Wasm multipass frontend recognizes i32 and i64 signed remainder with
a literal divisor whose magnitude is a power of two greater than one.
The magnitude uses unsigned bits at the operand width, so this includes
the signed minimum divisor. With `mask = |d| - 1` and `bias = (x >>s (w-1))
& mask`, the remainder is `((x + bias) & mask) - bias`. The frontend
evaluates the dividend once before applying the identity.

Signed division by a positive power of two uses a bias before an arithmetic
shift to round toward zero. Division by one returns the dividend.

For i32 literal divisors with a non-power-of-two magnitude greater than one,
the frontend uses LLVM's signed division multiplier for the positive
magnitude. It sign-extends the dividend for the i64 product, takes the high
product bits, and adds the dividend when the multiplier is negative.
The sign correction rounds the quotient toward zero. Division negates the
quotient for negative divisors. The remainder is `x - q * |d|` for either
divisor sign. Zero, signed minus one, dynamic divisors, and signed
division by a negative power of two retain the existing checks and lowering.

For i64 signed and unsigned division and remainder by a nonzero literal
whose magnitude is not a power of two, the Wasm frontend evaluates the
dividend once and preserves the literal operand in dMIR. The unsigned
magnitude uses all 64 bits. Neither zero nor signed minus one can reach
this path. The x86-64 backend uses LLVM 15 division parameters, takes the
high half of the signed or unsigned product and corrects the quotient.
The remainder is `x - q * d` modulo 2^64. No new opcode or runtime state
is required.

### Register-count integer shifts

x86 lowering uses `SHLX`, `SARX`, and `SHRX` for register-count
32-bit and 64-bit shifts when FastRA is selected and the host supports
BMI2. The instructions take independent source and count registers and
mask the count to five or six bits. The allocator decision takes effect
before instruction selection. The existing immediate path takes
precedence, and the legacy `CL` path handles rotates, GreedyRA, and CPUs
without BMI2.

### Wide x86 call arguments

For calls with at least 16 MIR argument operands, x86 lowering materializes
direct i32 and i64 literals immediately before placing them in their ABI
register or stack slot. A Wasm call's hidden instance pointer counts toward
this threshold. Other expressions and indirect target lowering keep their
existing order and temporaries. Only pure literals move across call-frame setup.
Argument types, placement, outgoing stack area, and register masks follow the
existing ABI path. The allocator selection is independent of this lowering.

### x64 Lazy Tier-0 direct calls

Validation records a positive proof that a function preserves the linear
memory base and size. Any grow, indirect call, import, recursive call or
forward call prevents the proof, even in unreachable code. An earlier
callee must already have the proof. This single pass requires no call graph
or runtime state. Missing summaries are conservative.

Outside dWasm, a self-contained caller may reuse callee-saved R13 and R12
after a proven direct call. This never implies that guest bytes are unchanged.
Keep bounds checks, guest loads, stores, trap handling and gas accounting.

With CPU stack probes, straight-line integer wrappers up to 96 bytes can
use the existing leaf parameter locations until their first direct call.
The bytecode scan rejects local accesses after that call. Values on the
operand stack are independent copies. Release the parameter reservations
before emitting the call and preserve the ordinary context, frame, argument
and result conventions. All tiers use the same stub contract.

### LazyJIT stub publish monotonicity

In multithread LazyJIT, each function stub's `jmp` target is published monotonically:

- trampoline (`rel32 == 0`) → FastRA → GreedyRA
- `CompileStatus::Done` means `GreedyRACodePtrs[FuncIdx]` is the canonical compiled body
- After Done, foreground FastRA must not patch the stub; `compileFunctionOnRequest` returns the GreedyRA pointer
- FastRA may CAS-patch only from the trampoline; background GreedyRA may overwrite trampoline or FastRA
- Tear-free `xchg` of the 4-byte `rel32` does not by itself enforce this ordering
- `getForegroundCompileCount` / `getBackgroundCompileCount` count entered compile attempts (incremented at path entry, before `Done` or stub patch). An acquire load of either is not a completion barrier
- `getBackgroundPublishCount` counts completed background Greedy publications (incremented with release after canonical pointer, `Done`, and stub `xchg`). An acquire load that observes N happens-after those N publishes
- Modules with exactly one internal function skip the FastRA/background-Greedy split as a measured policy for fib-like workloads: no `ThreadPool`, on-request compile uses the configured allocator (Greedy unless `DisableMultipassGreedyRA`), and the stub is published trampoline → compiled body with unconditional `xchg`. There is no concurrent FastRA publisher. This is not a claim that no one-function module can benefit from FastRA-first tiering.
- Background GreedyRA is queued for the start function and exported functions
  only. Module loading validates call signatures and table entries directly.
  Unexported callees compile on demand when their stub is first hit.
  Preserve scheduling priority: start first, then the hinted
  entry (the loader appends it to the export list), then remaining exports in
  reverse order. Import indices are skipped and aliases are deduplicated by
  compile status. Unexported callees are not automatically promoted to Greedy
  after compilation. Demand compilation can initially choose Greedy for
  bounded numeric loop nests, as described below; other private helpers can
  still lose throughput.
  Eager multipass still compiles the whole module.

### Compact loop reactors

On Linux x86-64 with Tier 0 available, Lazy MT skips entry prewarming
for a bounded module with one result-producing function export,
a direct call and nested loops in that entry, and a loop in another
function. These are independent validation facts, not a reachability proof.
Cap the scan at eight functions and the sum of body sizes at 2048 bytes.
Exclude imported functions, a start function, indirect calls, memory growth,
gas and checked arithmetic. Explicit FastRA, private tiering, dWasm, a
nonzero auto-Greedy time budget or any failed auto-Greedy size or enable
check retain the prior scheduling rules. Single-level drivers still use
the background pool. A short invocation can spend more time before it
starts executing because it pays for Greedy up front.

The selected module retains its pool for loop OSR. Foreground callers
serialize access to the compiler context and recheck the stub under the
lock. They publish Greedy on first demand except for a private function
with multiple loops and OSR enabled. For such a helper the first call
runs Tier 0 and leaves the trampoline installed. A second demand publishes
Greedy. OSR may accelerate the first call but cannot schedule a competing
whole-function promotion. A per-module bitset tracks first demand.
No clock readings or profile data select this policy.

### Masked integer branches

On x86 with CMOV, Wasm functions containing loops may lower a contiguous
two-arm branch on an i32 mask to a conditional move. Each arm must have
one predecessor, one assignment to the same local and a jump to the same
immediate join without phis. Speculate only i32 constants, local reads and
up to two constant shifts or bitwise operations. Memory, calls, trapping
operations and accounting stay conditional. This happens during native
lowering and preserves dMIR and its control-flow edges.

### Initial allocator for demanded numeric loops

Lazy MT may choose Greedy for a demanded function's first invocation when its
body is at most 2048 source bytes (excluding local declarations) and frontend
construction visits f32/f64 add/sub/mul/div inside at least two simultaneously
nested WASM loops with no guest call/call_indirect in that loop subtree.
Block effects merge on structured exits, so calls outside the qualifying loop
do not exclude a function; calls later in the same loop do. Sibling loops and nested non-loop blocks do not qualify.
A second qualifying region is a third-level loop subtree (including any deeper
loops) with at least two syntactic i32/i64 memory loads and one i32/i64 store,
no other memory access widths/types, and no guest call/call_indirect. Counts
saturate at two during frontend construction. This favors multi-input integer
updates over read-only pointer scans and mixed byte-processing loops. A pure
island below a callful/mixed third-level subtree does not qualify by itself.
The same 2048-byte body bound applies to this region.

A register-only candidate has one Wasm loop, no guest calls, at most 16 MIR
blocks, and fewer than 64 Wasm parameters and locals. Its loop block has a
self-edge and one exit successor. Scan up to 128 integer expression visits
through assignments and the conditional branch. At least four distinct Wasm
parameters or locals must be read before their first assignment and written
by the end of the block. Process each assignment's input before recording the
write, including self-updates. A memory access or an unsupported expression
ends this check. The threshold estimates spill pressure from loop-carried
values.

Hints are collected only when the foreground caller may select initial Greedy
and the source body meets the size bound. This does not disable the independent
loop/call metadata or loop callbacks used by opt-in private tiering.
The nested loop hints accumulate during MIR construction. The bounded
register-loop check runs after construction when neither nested-loop rule
matches. Initial selection compiles the function once and queues no extra
background work. The existing nested-loop rules also select automatic
scalar AVX, and all Greedy compiles respect the explicit scalar AVX option.

Functions initially selected for Greedy bypass opt-in private FastRA profiling.
Eager and serial lazy allocator choices and explicit FastRA remain unchanged.
Foreground publication still CASes only from the trampoline; canonical
background publication remains monotonic. `getForegroundLoopGreedyCount`
counts finished selected compiles before stub publication and is not a
publication barrier. The size/depth rule is a static tradeoff, not a guarantee
of runtime heat. Other integer loop shapes, oversized bodies and low-trip loop nests
remain limitations; startup and throughput must be measured together.

Initial selection rules and guards live in `LazyInitialRAPolicy`. Optional
`LazyAutoGreedyMaxModuleBytes` (whole binary),
`LazyAutoGreedyMaxFunctionBytes` (default 2048), and
`LazyAutoGreedyBudgetMs` bound automatic selection; zero means unlimited.
`DisableLazyAutoGreedy` disables automatic selection independently of configured
Greedy. The soft module-lifetime elapsed budget charges stub precompilation and
foreground compile attempts through code protection, including failures, and
rechecks the current MIR prefix before choosing allocation. It excludes module
loading, guest execution and background compilation; admitted/concurrent work
can overrun. It is not a first-call deadline. Unlimited mode reads no budget
clock. Eager, serial, one-function and background configured choices are exempt.

### On-demand WASI entry

Lazy Multipass normally queues the module start function and exported
functions for background compilation. If there is no module start function
and the sole internal function export is `_start` with signature
`() -> ()`, a body of at most 512 bytes compiles on demand with the
configured allocator. Its stub publishes directly through the serial lazy
path. The thread pool remains available for opt-in private promotion.

### Per-context compiler reuse

FastRA caches target register-class orders in its compile context. A
change in target register information, callee-saved registers or the
current function's reserved register mask invalidates the orders. The
loader reads the emitted object from the context's byte buffer and resets
the buffer size after parsing, relocation extraction and code copying. It
releases backing allocations larger than 64 KiB.

On Linux without perf/JIT dump support, Lazy Multipass also reuses the
LLVM MC context and streamer after a completed object of up to 64 KiB.
The streamer releases its per-object references before the context resets
its symbols and sections. The next object starts with fresh sections.
Automatic x86 branch padding uses a fresh context and streamer.

When JIT logging and perf diagnostics are disabled, Linux Lazy Wasm
shares immutable x64 target/subtarget state across compile contexts,
creates only an `MCCodeEmitter` up front (deferring `MCStreamer` creation
to the ELF fallback path), and encodes common x64 instructions directly
into the function text buffer (cross-checked byte-for-byte against LLVM's
`MCCodeEmitter` in Debug builds), falling back to LLVM encoding for
uncommon instructions and to the ELF path for unsupported fixups,
automatic branch padding, or functions beyond the direct layout limits.
The compiler resolves block branches, self calls and jump tables within
the function, and applies stub relocations for external guest calls before
setting executable permissions. Both paths use the same dMIR, register
allocation, and code publication.

For FastRA compilation, `CompileContext` reuses `FastRA` state and cached
reserved-register bitsets across functions; `CgLowering` caches lowered
expression registers inline on `MInstruction`, `CgFunction` co-allocates
`CgInstruction` with its initial operand array, `FastRA` runs a linear
pre-scan for cross-block/self-loop liveness and copy hints before
disabling post-RA use-def list tracking (PEI checks `UsedPhysRegMask`),
and `ExpandPostRAPseudos` lowers `GR32`/`GR64` `COPY` instructions in
place. In Release builds (`NDEBUG`), Wasm compilation skips redundant
`MVerifier` passes on already-validated Wasm MIR while Debug builds keep
both verification passes active.

### Opt-in private loop tiering

`EnableLazyPrivateTiering` permits demand-compiled private WASM helpers to
upgrade under lazy MT (non-SGX, Greedy enabled). Eligibility requires no exported
or start/entry role, no guest calls or memory/global/table effects, at least one
loop, at most 32 locals and the configured source size. The x86 FastRA path
also requires two spill slots. On LLVM, the initial and profiling tiers use
CodeGenOpt::None; the optimized tier uses CodeGenOpt::Default. LLVM uses local
count as a pressure estimate for the budgeted policy, not a spill threshold.
Its entry gates forward the exact signature with musttail. Relaxed atomic
counters detect heat; slot CAS and acquire loads publish code, not counters.
A native entry gate first measures calls. `calls` queues Greedy directly;
`loops` and `budgeted` first compile a profiling FastRA body and measure at most
4096 loop-header visits (including first entries, not only backedges).
They restore the original FastRA body, infer loop work per call, and count a
further call quantum before upgrading. `budgeted` also requires projected
savings to cover estimated compile and probe costs. Estimates and elapsed time
affect scheduling only; guest results and trap behavior must remain identical.

Unique-function and source-byte admission limits are hard, module-lifetime
limits. Private profiling and Greedy tasks share one serialized soft elapsed
compile budget; one active task may overrun. A bounded number of entry gates
is allocated. Exhaustion retires profiling gates; failures retain FastRA.
Profile transitions use expected-target CAS and may never overwrite canonical
Greedy. Workers join before counters/cookies are freed. x86 loop callbacks
preserve GPR/x87/SSE state, with arithmetic flags modeled as clobbered. There is
no OSR: a live profiling frame can keep inactive CALL/RET ticks until return.

### Scalar load folding and demand-only tiering metadata

Before register allocation, scalar SSE f32/f64 add/sub/mul/div may fold their
right-hand load only when its virtual result has one definition and one operand
use, its width matches, and no subregister or NoMerge/bundle condition interferes.
The load may cross at most four virtual-register COPYs whose destinations
cannot change its address and which have no kill-marked source. A same-class
forwarding COPY is removed only if its result also has a single definition and
single use; independent copies remain. Preserve operand order, effective-address
operands, access width and arithmetic flags; never commute FP operands or cross
another load, store, call, branch or potentially trapping operation. This reduces
instructions/register demand, not memory traffic, and enables no AVX or FMA.

MFunction records conservative EVM high-multiply presence in both instruction
creation factories. False permits skipping the high-result requirement graph
walk. Individual deletion need not clear the bit; clearing all instructions
resets it. Function-owned MIR nodes must use those registration factories.

Opt-in private eligibility is checked only for demanded foreground functions;
owner/callback identity is filled when an entry gate is created. The descriptor
array remains allocated at compiler construction, preserving its stable lifetime
for concurrent callbacks. Only eligible FastRA helpers with loops and no guest
calls collect spill-slot metadata. Initial/background Greedy and profiler bodies
skip that unused collection. Thresholds, hard admission limits, soft elapsed
budget, foreground serialization and publication ordering remain unchanged.

### Wasm linear-memory addressing

Wasm32 effective address is `zext64(wrap32(base)) + memarg_offset`, then
trap if `ea + access_size` exceeds memory length. `getMemoryLocation`
may fuse a **constant** wasm address with the memarg offset into a 32-bit
displacement. It must not fold `i32.add(dynamic, imm)` into that
displacement: x86-64 `[MemBase + zext(x) + (N+C)]` is not wrap-equivalent
(extra OOB when `x+C` wraps; a wrapping i32 combine of `C+N` can miss
OOB). Load/store Scale stays 1. See
`tests/wast/multipass/address_add_imm_wrap.wast`.

In `UseSoftMemCheck` mode, `FunctionMirBuilder::getMemoryLocation` omits
`WasmCheckMemoryAccess` for constant-base accesses (`CheckBase == nullptr`)
when the module declares a single internal (non-imported) memory and
`CheckOffset + AccessSize <= InitSize * 64 KiB` (since linear memory can only
grow). For remaining checks, `X86CgLowering::lowerWasmCheckMemoryAccessStmt`
emits an unconditional trap when `BaseOffset > UINT64_MAX - Size`, compares
`Boundary` against `int32_t(Offset)` via `CMP64ri32` (`COND_B`) when
`!Base && Offset <= INT32_MAX`, and computes `Base + Offset` via `LEA64r` when
`Base && Offset <= INT32_MAX` (falling back to materializing `Offset` +
`ADD64rr` for larger offsets).

### Singlepass integer loop operands

x64 Singlepass can keep one integer local in `r12` in a hardware-bounds-check build. The loader ranks locals with a read before a write in a nested loop of depth two or greater (`MinIntLoopLocalDepth = 2`) by depth, access count and local index. Functions with a register home save and restore `r12`. `memory.size` reads the instance and `memory.grow` updates the memory base. With software bounds checks, `r12` holds the cached memory size.

Within a loop, an adjacent full-width integer load can supply the memory operand of an `add`. When `local.tee` is followed by a read of the same local and then a load, the load takes its address from the value already on the operand stack. Both fusions use the ordinary linear-memory addressing and bounds checks.

### x86 frame finalization

After register allocation, the x86 prologue and epilogue pass removes call
frame pseudos during frame sizing. It resolves ordinary frame-index operands
in layout order once the stack offsets are fixed.

### dMIR Invariants

- `MBasicBlock`s in `MFunction` are connected by control flow; `MInstruction`s belong to an `MBasicBlock` or are embedded as expressions in another `MInstruction`
- `MVerifier` must pass before entering CgIR lowering
- `DeadMBasicBlockElim` preserves the relative order of live predecessors
  when it removes unreachable edges from the CFG.
- `MIRValueOpt` must preserve saved reads inside an expression shared
  across statements. An equivalent local at the first use can change
  before a later use. The whole expression can still be replaced by a
  previously assigned result while its value number remains valid.
- `MIRValueOpt` may specialize integer comparisons with up to four
  dominating two-way branch outcomes. Only a unique predecessor with
  no earlier exits can introduce a fact. Facts use operand value numbers
  and integer widths, distinguish signed and unsigned order, and expire
  on leaving the dominated subtree. They carry no memory state.
  After folding an inner branch, a two-arm integer diamond may
  become a select. Both arms must write the same local using one
  non-trapping add, subtract, AND, OR or XOR on the compared locals.
  Require private arm entries and a common join without phis. Preserve
  all branches if either arm could trap or have other observable effects.
- `MIRPeephole` is function-local and deterministic: it rewrites nested
  integer expression trees and constant `br_if` terminators, and hoists
  non-zero FP constants used outside the entry block into an entry
  `dassign`. The hoist is entry-wide: it does not run loop/preheader or
  use-frequency analysis, skips `+0.0` (x86 `FLD0`), and skips an entry
  with predecessors so a backedge cannot re-execute the init. Growing
  the frame and live ranges is an unmeasured tradeoff (jacobi assembly
  has been seen to grow `0x28` → `0x58`). It must
  not fold integer div/rem by zero or signed division overflow (wasm traps), or `ctz`/`clz`
  compares against a non-zero constant. Unsigned `udiv`/`urem` by a
  nonzero constant power of two may become `ushr`/`and`. Const-const
  `udiv`/`urem` with any nonzero divisor may fold to a constant (this
  does not require a power of two). It may reassociate i32 `add(add(x,C1),C2)`,
  canonicalize i32 `sub(x,C)` to `add(x,-C)`, and rewrite `mul` by a power
  of two to `shl`. i64 ADD/SUB must retain their carry/borrow flags for EVM ADC/SBB chains.
  `sdiv` by a strictly-positive power-of-two constant of known i32/i64
  bitwidth may become toward-zero bias+shift. Wasm `handleIDiv` skips the
  impossible overflow diamond for this divisor class.
  i32 `udiv` by a nonzero, non-power-of-two constant may become
  `UnsignedDivisionByConstantInfo` magic multiply. i32 `urem` by the same
  constant class may reuse that exact quotient and become `x - q*d`. Reusing
  the dividend requires a pure, nontrapping MIR tree; the Wasm frontend already
  materializes source operands once. Raw call/load/trapping trees stay intact.
  Both operations share the quotient builder and one magic-parameter calculation.
  Discarding a subtree requires a
  proven-pure **and nontrapping** tree (`isPureExpr` rejects load / call /
  wasm-check but not integer div/rem, `wasm_fptosi`/`wasm_fptoui`, i128
  overflow ops, or `EVM_UDIV128_BY64`; those must stay). Wasm `handleIDiv`
  assigns integer literals to temps; `foldAlgebra` recovers a same-block
  `dassign` of a constant through `dread` for **every integer BINARY**
  (not only `udiv`/`urem`) so `rem_u`/`div_u` by a
  power of two still become `and`/`ushr`. Folding a constant `br_if` must drop the
  untaken CFG edge **and** any phi incoming on the still-live target that
  came from this block. After the pass, `DeadMBasicBlockElim` may drop
  unreachable blocks and must keep live phi incoming lists aligned with
  remaining predecessors so a second `MVerifier` still holds.
  `PhiInstruction::removeIncoming` must compact operand slots against a
  fixed old-N base; decrementing `_operand_num` slides the slot window.
  `freeMem` must use `_operand_cap` (allocation width), not the live
  `_operand_num`. Pred/succ removal is swap-pop: `vector::erase` on a
  bump-allocated `CompileVector` can memmove into the LLVM ASan red zone.

- x86 i32 add/sub-immediates use `LEA64_32r` to preserve wrap32 without
  folding dynamic addends into memory displacements. i64 keeps ADD/SUB
  because EVM ADC/SBB consume their carry/borrow flags.

- Scalar AVX in Wasm multipass is automatically selected for functions chosen
  for initial lazy Greedy allocation by the existing loop and budget policy.
  It requires host and OS AVX support. The auto policy can be disabled with
  `--disable-auto-greedy-scalar-avx`; `--enable-greedy-scalar-avx` explicitly
  enables it for other Greedy functions, subject to the same host check. FastRA
  and unsupported hosts retain the existing SSE path. Only scalar f32/f64 add,
  sub, mul and div use three-operand AVX forms; operand order and trapping
  memory operations remain unchanged. This does not enable FMA or globally
  enable AVX target features.

### CGIR register lookup

Lowering indexes variable registers by the MIR parameter and local IDs.
Create a virtual register on first use. The separate expression cache
preserves whether a particular MIR instruction was already materialized.
This distinction also covers expressions with no result register.

Allocate the register allocation hint table on the first hint write. An
unwritten entry returns an empty hint. Greedy uses the same hint types and
insertion order. FastRA can allocate registers without populating this table.

### Scalar x86 conversion dependency breaking

At final x86 MC emission, register forms `CVTSI2SSrr`, `CVTSI2SDrr`,
`CVTSI642SSrr` and `CVTSI642SDrr` are preceded by `XORPS dst,dst`.
These instructions define fresh scalar values while legacy SSE preserves upper
lanes physically. Clearing the allocated destination breaks false dependencies
on its previous value without changing the integer source, scalar rounding or
EFLAGS. The allocator does not independently allocate live upper XMM lanes for
these scalar definitions. Vector-preserving `_Int`, memory and AVX forms are
excluded. No AVX requirement, FP reassociation or FMA is introduced. Added
instructions pass through normal MC label layout and relocation; this affects
both FastRA and GreedyRA, not Singlepass.

### x86 GreedyRA loop-invariant hoisting and loop alignment

In the GreedyRA pipeline, `X86CgLoopOpt` runs deterministically right after
`CgLoopInfo` and before `CgSlotIndexes`/`CgLiveIntervals` (FastRA is untouched
so cold-start compile time and code size do not grow):

- **Gas/trap-safe CgIR LICM**: Walks natural loops bottom-up (innermost first)
  and loop blocks in dominator-tree pre-order. Skips loops containing calls or
  inline assembly, and skips any loop whose enclosing root loop contains a
  `GasLimitExceeded` check edge (`loopContainsGasCheck` via
  `MF.getGasExceedMBB()`). Only hoists from blocks that dominate every backedge
  latch inside the loop (`DomTree.dominates(BB, LatchBB)`), preventing
  speculative hoisting out of conditionally executed branches (CVE-2026-156171).
  Caps hoisted non-pseudo instructions at 6 per loop, and
  hoists only pure, non-trapping, non-memory, non-EFLAGS-modifying instructions
  (`MOV64ri`, `MOV32rr`, `SUBREG_TO_REG`, register-only `MOVSX`/`MOVZX`,
  register+immediate `LEA64r`/`LEA64_32r`, and BMI2 non-flag shifts/rotates)
  that define a single-def virtual register into a dominating loop preheader or
  unique outside predecessor (preserving preheader `cmp`/`test` + `jcc`
  macro-fusion). Operand resolution looks through bounded single-def same-class
  in-loop `COPY` chains (such as Wasm `local.get` protection copies of
  unmodified locals) and deletes copies that become dead. `CgRegisterCoalescer`
  does not rematerialize hoisted `MOV64ri` back into a deeper loop. Trapping
  ops, memory accesses, calls, physical-register ops, and dWasm gas checks are
  never hoisted.
- **16B loop header alignment & 32B backedge branch-boundary guard**: Non-entry
  top-level (depth-1) natural loop headers are aligned to 16 bytes (avoiding
  alignment NOP sleds inside enclosing loops), and Eager `.text` allocations
  in `copyObjectText` are aligned to at least 32 bytes. Loop latch backward
  branches (`JMP_1` or `JCC_1` together with an immediately preceding
  macro-fusible compare) across all loop depths are guarded against crossing or
  ending on a 32-byte boundary via `MCBoundaryAlignFragment(Align(32))` in the
  ELF streamer path (without enabling global `AllowAutoPadding` or breaking
  Lazy MC reuse) and equivalent relaxation padding in
  `X86MCLowering::tryEmitDirectText`.

### EVM JIT Invariants

- Only Multipass mode is supported; Singlepass does not provide EVM JIT
- JIT suitability analysis should be performed before compilation; if it does not pass, fall back to interpreter

---

## Error Codes

From `common/errors.h`, used by the compiler module:

| Error Code | Description |
|--------|------|
| `MIRVerifyingFailed` | dMIR verification failed |
| `ObjectFileCreationFailed` | ELF object file creation failed |
| `UnexpectedObjectFileFormat` | Not ELF format |
| `ObjectFileResolvingFailed` | Cannot resolve .text section or relocations |
| `NoMatchedInstruction` | No matching target instruction |
| `MmapFailed` | JIT code memory allocation failed |

---

## Compatibility Strategy

### EVM JIT and Multipass-only

- **Multipass-only EVM JIT**: EVM bytecode is compiled only in Multipass JIT mode; if run mode is Singlepass, report an error and reject EVM JIT
- **Lazy not supported**: EVM currently supports Eager compilation only; warn and skip when Lazy is requested

### JIT Suitability Analysis

`EVMAnalyzer::analyze()` must be run before compilation to detect the following patterns and decide whether to fall back to interpreter:

| Threshold | Description |
|------|------|
| `MAX_JIT_BYTECODE_SIZE` (0x6000) | Bytecode size exceeds limit |
| `MAX_JIT_MIR_ESTIMATE` (0x50000) | Linear MIR estimate exceeds limit |
| `MAX_CONSECUTIVE_RA_EXPENSIVE` (0x3000) | Consecutive RA-expensive opcodes exceed limit |
| `MAX_BLOCK_RA_EXPENSIVE` (0x3000) | RA-expensive count in a single basic block exceeds limit |
| `MAX_DUP_FEEDBACK_PATTERN` (0x3000) | DUPn + RA-expensive pattern exceeds limit |

**RA-expensive opcode classification**: SHL (0x1b), SHR (0x1c), SAR (0x1d), MUL (0x02), SIGNEXTEND (0x0b).

### EVM Memory Plan Framework

When `ZEN_ENABLE_EVM_MEMORY_PLAN_FRAMEWORK` is enabled, the EVM frontend builds
block-aware `MemoryFacts` from `EVMAnalyzer` block ranges. A conservative
const-only CFG pass may propagate stack-entry memory addresses and compute the
minimum memory size guaranteed at each block entry. Lowering may use that entry
guarantee only to elide redundant constant-address `MLOAD`, `MSTORE`, and
`MSTORE8` expansion checks.

The memory plan framework may also build one conservative Linear Region
precheck for a single-entry, single-successor straight-line CFG chain. The
region head emits the expansion precheck at the first covered direct memory
operation, and successor blocks may reuse that guarantee only through the
existing block-entry guaranteed-byte query. Linear Region planning must not
cross branches, merges, backedges, `MSIZE`, `GAS`, host, escape, or
unknown-effect barriers. Existing block-local memory expansion plans remain
valid and are still consumed through the existing per-block lowering path.
The planner may skip a straight-line prefix of blocks with no memory facts and
select the first direct-memory block as the region head. This selection uses
only local unique-successor and unique-predecessor checks; it does not perform
dominator analysis. The precheck remains in the selected head and is never
hoisted into the skipped prefix.

Memory intervals support exact constants and conservative bounded offsets over
the same abstract stack-value base. Alias queries distinguish `NoAlias`,
`MustAlias`, `PartialAlias`, and `MayAlias`; unknown bases and overflow always
fall back. Ordered clobber queries are currently block-local and stop at every
hard barrier or CFG boundary.

Block prechecks select one maximal safe window with at least two proven direct
memory operations. The plan records explicit operation IDs, is emitted at the
first covered operation, and may cover gaps or overlapping intervals because
expansion grouping does not transform memory values. Per-operation guaranteed
bytes include proven earlier expansion in the same block.

`MemoryProofLifetimeAnalysis` separates two questions that are distinct under
EVM semantics. A successful memory operation may establish a logical minimum
extent that remains true after an opcode such as `GAS` or `MSIZE`; this permits
a later consumer to reuse the extent proof. It does not permit the compiler to
move a later expansion, gas charge, trap, log, return, or external call across
that opcode. The placement query therefore remains fail closed across
observable-order, trapping, externalization, termination, unknown-effect, and
unsafe CFG boundaries even when the logical-size proof survives.

Proof propagation uses the analyzer's complete predecessor relation. The
invocation entry starts with a zero-byte guarantee even when it has a backedge,
and blocks with incomplete dynamic-dispatch predecessors receive no cross-block
guarantee. Revision-undefined opcodes are terminating barriers. Prepared-memory
runtime helpers declare typed proof requirements and normal-success memory
effects; a helper contract is satisfied only when every required proof
component has been established. Cached host-base and memory-content proof
domains are deliberately not propagated until a lowering consumer requires
them.

Memory proof recovery is admitted and budgeted for online compilation. The
initial bytecode scan records a conservative `MemoryOpportunitySummary` and a
direct opcode-PC index. Modules without a reusable consumer opportunity skip
planner setup, while revision-invalid opcodes still retain the effect facts
needed for fail-closed lowering. Optional extent, region, dead-store, and load-
forwarding analyses are constructed only when a matching query is issued.

Guaranteed extent is recovered by a sparse demand oracle with independent
per-query and compilation-wide limits on block, operation, and CFG-edge work.
Only a completed query publishes its touched facts; incomplete CFGs, cycles,
or exhausted budgets retain the generic expansion path without a partial
proof. Repeated uncached queries may schedule a bounded full analysis, but the
promotion result becomes visible only after the full run completes. Cache
hits neither spend query budget nor trigger eager promotion.

The framework may eliminate only the write of an exact, fully overwritten
`MSTORE` or `MSTORE8`, and may forward an exact 32-byte `MSTORE` value to a
later `MLOAD`. Both transformations are block-local, require strict
must-alias/no-clobber proofs, and preserve each original opcode's gas and
expansion behavior. Constant nonzero `MCOPY` uses the checked maximum of source
and destination ends for expansion elision while retaining the original
`memmove` lowering. Zero-length `MCOPY` never expands memory.

### EVM Frontend Context and Gas

- Enable/disable Gas metering based on runtime config (`setGasMeteringEnabled`)
- Provide bytecode, gas chunk end/cost arrays for chunk-based metering
- Use register to hold gas when `ZEN_ENABLE_EVM_GAS_REGISTER` is enabled

### EVM Stack Boundary Batching

Non-lifted EVM block boundaries use batched runtime-stack access. Entry loads
use `peekStackBatch` followed by one `dropStackBatch`; exit materialization uses
one `pushStackBatch`. Batch vectors are always bottom-to-top. Empty batches emit
no MIR and do not update runtime stack state. Full stack-SSA blocks retain the
existing entry-state and phi protocol.

The runtime stack remains the complete authoritative representation in this
stage. Every non-lifted exit still writes all logical values, and dynamic
dispatch, fallback, gas, and runtime ABI behavior are unchanged.

### EVM Stack SSA Lift Safety

- `ZEN_ENABLE_EVM_STACK_SSA_LIFT` permits compatible EVM operand-stack values
  to cross basic-block boundaries as SSA state.
- A lifted merge must have one valid incoming for every final MIR predecessor,
  and all MIR phi instructions must remain contiguous at block start.
- Dynamic-jump lowering may expand one EVM predecessor PC into multiple MIR
  predecessor blocks. Until the merge representation distinguishes those MIR
  predecessors, a dynamic-jump target requiring an entry merge is non-lifted
  and uses the deterministic runtime-stack fallback.
- An unfiltered full-table dynamic dispatch is shared at module scope in both
  stack-SSA and non-SSA builds. This is sound while every runtime
  dynamic-dispatch target is non-lifted and consumes the materialized runtime
  stack. A source with a proven smaller candidate set retains a per-source
  filtered dispatch. Re-enabling lifting for runtime dynamic targets requires
  revisiting this predecessor-accounting contract before changing either
  invariant.
- Unsupported merge shapes must fall back before MIR phi construction; they
  must never emit an incomplete phi, fail module verification, or abort.

### Machine Code and Module Binding

- Machine code is written to `EVMModule::getJITCodeMemPool()` or the corresponding `Module` pool
- Entry point is the code pointer corresponding to FuncIdx 0
- Code section is protected via `mprotect(JITCode, size, PROT_READ | PROT_EXEC)`

On Linux, local basic-block and jump-table labels use LLVM temporary symbols
when perf and JIT logging are disabled. Function symbol names are retained for
external calls. Diagnostic builds retain their named local labels.

The same Linux configuration can load the ELF64 little-endian x86-64 object
for one Lazy Wasm function through LLVM's typed ELF views. This path expects
one executable section and, when present, a RELA section linked to it. Only
in-range 32-bit call relocations to undefined internal function symbols are
collected. The caller binds them to stubs before making the code executable.
Other object layouts go through the generic loader. Discard partially collected
relocations when handing off to that loader.

### JIT Statistics and perf

- Compilation start/end times are recorded in `utils::StatisticPhase::JITCompilation`
- Eager multipass records `JIT functions compiled (eager): N` where `N`
  is the Runtime-lifetime sum of successfully compiled internal
  function bodies (accumulates across modules / extra compilations).
  Lazy records `JIT lazy stubs precompiled: N` the same way (stubs, not
  the resolver). Bodies actually compiled remain
  `JIT Lazy Compilation(Fg|Bg): M times`. `N` vs Fg is unused compilation
  volume (bodies/stubs), not unused-function cost. Compare them as a
  distinct-used-function census only for one module, single-thread lazy,
  no extra compilations (`--disable-multipass-multithread`).
- When `ZEN_ENABLE_LINUX_PERF` is enabled, perf JIT dump symbols (e.g., `EVMBB*`) are emitted for generated blocks

---

## Cross-References

| Dependency | Description |
|------|------|
| [evm](../evm/) | EVM semantics, instruction table, evmc_opcode |
| [runtime](../runtime/) | Module, EVMModule, CodeMemPool, Instance |
| [action](../action/) | performMultipassJITCompile, performEVMJITCompile, vm_eval_stack |
| [common](../common/) | ErrorCode, WASMType, MemPool, ThreadPool |
| [platform](../platform/) | mprotect, memory allocation |
| [utils](../utils/) | Statistics, JitDumpWriter |

| Depended by | Description |
|--------|------|
| action | performJITCompile, performEVMJITCompile invocations |
| vm-interface | EVMAnalyzer, JIT fallback decisions |

- [EVM JIT spec (archived)](../../_archive/2026-02/add-jit-suitability-checker/specs/evm-jit/spec.md): EVM JIT requirements (Multipass-only, suitability analysis, RA-expensive classification)

### Native LLVM loop continuations

ARM64 lazy Wasm can opt into the [SinglePass transfer protocol](../singlepass/spec.md#arm64-loop-osr).
Compile the selected loop ordinal with the OSR frontend, not the regular
Wasm signature. LLVM verifies and links a separate unit before release
publication. OSRStats.LLVMEntries counts calls inside these continuations;
compiling or queueing a site is not proof of entry.

Both loop OSR and private tiering default to off on ARM64. When both are
enabled, a successful SinglePass body with an OSR site owns promotion.
Only if no such body is available may the resolver install a private
entry gate. Repeated calls must retain the published optimized target.

### Opt-in fixed-width SIMD

With `ZEN_ENABLE_WASM_SIMD`, MultiPass represents each v128 as adjacent
low/high i64 words, including parameters. Vector returns use the instance
tuple ABI even at arity one. Complex lane operations call native helpers
using three temporary result slots; snapshot live values before reusing
the slots. Helpers must not re-enter guest code. No vector import ABI or
relaxed SIMD is enabled.
