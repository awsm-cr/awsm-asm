# awsm-asm

> [!WARNING]
> **Experimental.** The latest release does **not** pass the full WebAssembly 3.0 testsuite, and has known memory-safety bugs. **Do not run untrusted WebAssembly with it.** Progress is tracked by the [conformance suite](https://github.com/awsm-cr/awsm/tree/main/conformance).

[![CI](https://github.com/awsm-cr/awsm-asm/actions/workflows/ci.yml/badge.svg)](https://github.com/awsm-cr/awsm-asm/actions/workflows/ci.yml)

Zero-dependency, general-purpose pure-Crystal native machine code assemblers for **AArch64 (ARM64)** and **x86_64 (System V AMD64)** paired with cross-platform **W^X executable memory** management (`ExecutableBuffer`).

While created to power [`awsm-jit`](https://github.com/awsm-cr/awsm-jit), `awsm-asm` has **zero WebAssembly dependencies** — you can use it standalone to build any JIT compiler, regex engine, SQL expression compiler, or language VM in pure Crystal without LLVM or C bindings.

## Features & Capabilities

- **W^X Executable Memory (`Awsm::Runtime::JIT::ExecutableBuffer`)**:
  - **macOS (`aarch64` / `x86_64`)**: Allocates via `mmap(..., MAP_JIT)` and toggles thread-local write protection with `pthread_jit_write_protect_np` + `sys_icache_invalidate`
  - **Linux (`aarch64` / `x86_64`)**: Allocates `PROT_READ | PROT_WRITE`, copies machine code, flushes icache, and transitions to `PROT_READ | PROT_EXEC` via `mprotect` (never simultaneously writable and executable)
  - Automatically unmaps memory on finalization; supports both `Slice(UInt32)` (AArch64) and `Bytes` (x86_64)
- **AArch64 Assembler (`Awsm::Runtime::JIT::AArch64Assembler`)**:
  - Full 32-bit (`W`) and 64-bit (`X`) register set (`X0..X30`, `SP`, `XZR`, `FP`, `LR`)
  - Integer ALU (`add`, `sub`, `mul`, `sdiv`, `udiv`, `and`, `orr`, `eor`, `lsl`, `lsr`, `asr`, `clz`, `rbit`, `neg`, `cset`, `csel`)
  - Loads/stores (`ldr`, `str`, `ldp`, `stp` with pre/post-index and scaled/unscaled offsets, byte/halfword/word/doubleword widths)
  - Branching & patching (`b`, `bl`, `blr`, `ret`, `cbz`, `cbnz`, `b.cond` with forward/backward label patching)
  - Floating-point / SIMD scalar ops (`fadd`, `fsub`, `fmul`, `fdiv`, `fcmp`, `fmov`, `scvtf`, `fcvtzs`)
- **x86_64 Assembler (`Awsm::Runtime::JIT::X86_64Assembler`)**:
  - Full 64-bit & 32-bit GPR set (`RAX..R15`) with automatic REX prefix & ModR/M encoding
  - Integer ALU (`add`, `sub`, `imul`, `idiv`, `div`, `and`, `and_imm8`, `or`, `xor`, `shl`, `shr`, `sar`, `cmp`, `test`, `setcc`, `cmovcc`, `movsxd`, `movzx`)
  - Stack & memory ops (`push`, `pop`, `mov`, `mov_imm32`, `mov_imm64`, displacement & indexed loads/stores)
  - Relative & indirect control flow (`jmp_rel32`, `jcc_rel32`, `call_rel32`, `call_reg`, `ret`) with `patch_rel32`

## Installation

Add `awsm-asm` to your `shard.yml`:

```yaml
dependencies:
  awsm-asm:
    github: awsm-cr/awsm-asm
```

Run `shards install`.

## Usage

### Compiling & Executing Native Code on the Host Architecture

```crystal
require "awsm-asm"

{% if flag?(:aarch64) %}
  # Emit: fn(x : Int64, y : Int64) -> x + y  (AAPCS64: X0, X1 -> X0)
  a = Awsm::Runtime::JIT::AArch64Assembler.new
  a.add(Awsm::Runtime::JIT::AArch64Assembler::X0, Awsm::Runtime::JIT::AArch64Assembler::X0, Awsm::Runtime::JIT::AArch64Assembler::X1)
  a.ret
  buf = Awsm::Runtime::JIT::ExecutableBuffer.new(a.to_slice)
{% elsif flag?(:x86_64) %}
  # Emit: fn(x : Int64, y : Int64) -> x + y  (System V AMD64: RDI, RSI -> RAX)
  a = Awsm::Runtime::JIT::X86_64Assembler.new
  a.mov(Awsm::Runtime::JIT::X86_64Assembler::RAX, Awsm::Runtime::JIT::X86_64Assembler::RDI)
  a.add(Awsm::Runtime::JIT::X86_64Assembler::RAX, Awsm::Runtime::JIT::X86_64Assembler::RSI)
  a.ret
  buf = Awsm::Runtime::JIT::ExecutableBuffer.new(a.to_bytes)
{% end %}

add_fn = Proc(Int64, Int64, Int64).new(buf.ptr, Pointer(Void).null)
puts add_fn.call(19_i64, 23_i64) # => 42
```

### Cross-Assembling Machine Code

Both `AArch64Assembler` and `X86_64Assembler` are pure Crystal and can assemble machine code for either target architecture on any host OS/CPU (for AOT compilers, testing, or codegen inspection).

## Development & Testing

```bash
crystal spec
crystal tool format --check
```

## License

MIT — see [LICENSE](LICENSE).
