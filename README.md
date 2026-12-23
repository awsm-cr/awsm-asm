# awsm-asm

[![CI](https://github.com/awsm-cr/awsm-asm/actions/workflows/ci.yml/badge.svg)](https://github.com/awsm-cr/awsm-asm/actions/workflows/ci.yml)

General-purpose pure-Crystal native assemblers for **AArch64 (ARM64)** and **x86_64 (System V AMD64)** plus W^X executable memory allocation (`MAP_JIT` + `pthread_jit_write_protect_np` on macOS, `mmap(RW)` → `mprotect(RX)` on Linux).

Zero dependencies — usable standalone for any Crystal JIT, VM, or native code generator, not just WebAssembly.

Part of the [`awsm-cr`](https://github.com/awsm-cr) ecosystem.

## Installation

```yaml
dependencies:
  awsm-asm:
    github: awsm-cr/awsm-asm
```

## Usage

```crystal
require "awsm-asm"

{% if flag?(:aarch64) %}
  asm = Awsm::Runtime::JIT::AArch64Assembler.new
  asm.movz(Awsm::Runtime::JIT::AArch64Assembler::X0, 42_u32, 0_u32)
  asm.ret
  buf = Awsm::Runtime::JIT::ExecutableBuffer.new(asm.to_slice)
{% elsif flag?(:x86_64) %}
  asm = Awsm::Runtime::JIT::X86_64Assembler.new
  asm.mov_imm64(Awsm::Runtime::JIT::X86_64Assembler::RAX, 42_u64)
  asm.ret
  buf = Awsm::Runtime::JIT::ExecutableBuffer.new(asm.to_bytes)
{% end %}

fn = Proc(Int64).new(buf.ptr, Pointer(Void).null)
puts fn.call # => 42
```

## License

MIT — see [LICENSE](LICENSE).
