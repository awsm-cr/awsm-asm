# awsm-asm

[![CI](https://github.com/awsm-cr/awsm-asm/actions/workflows/ci.yml/badge.svg)](https://github.com/awsm-cr/awsm-asm/actions/workflows/ci.yml)

Assemblers for AArch64 and x86-64 in pure Crystal, and executable memory to run their output in. It powers [`awsm-jit`](https://github.com/awsm-cr/awsm-jit) but knows nothing about WebAssembly, so you can build any just-in-time compiler with it.

- `Awsm::Asm::AArch64` covers the base instructions, exclusive and ordered memory accesses, floating point and NEON.
- `Awsm::Asm::X86_64` covers the base instructions, `lock`ed ones and SSE up to 4.1.
- `Awsm::Asm::ExecutableRegion` and `ExecutableBuffer` hold code. Memory is never writable and executable through the same address at the same time.

Either assembler works on any host. Every instruction is tested against the output of LLVM's assembler.

## Installation

Add this to your `shard.yml` and run `shards install`:

```yaml
dependencies:
  awsm-asm:
    github: awsm-cr/awsm-asm
    version: ~> 0.1.0
```

## Usage

Registers are numbers, in hardware order. Integer instructions take a flag that selects 64-bit operands.

```crystal
require "awsm-asm"

# fn(a : Int64, b : Int64) : Int64, which adds its arguments
masm = {{ flag?(:aarch64) ? "Awsm::Asm::AArch64".id : "Awsm::Asm::X86_64".id }}.new
{% if flag?(:aarch64) %}
  masm.add(true, 0, 0, 1)
{% else %}
  masm.mov(true, 0, 7)
  masm.alu(Awsm::Asm::X86_64::Alu::Add, true, 0, 6_u32)
{% end %}
masm.ret

code = Awsm::Asm::ExecutableBuffer.new(masm.finish)
add = Proc(Int64, Int64, Int64).new(code.pointer, Pointer(Void).null)
puts add.call(19_i64, 23_i64) # => 42
```

Create a label with `label`, branch to it as often as you like, and place it with `bind`. `finish` resolves all branches and raises `EncodingError` if one is out of range.

## Development

```sh
crystal spec
LLVM_MC=/path/to/llvm-mc crystal spec # updates the expected encodings
```

## License

MIT, see [LICENSE](LICENSE).
