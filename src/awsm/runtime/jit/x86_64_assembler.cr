# Native JIT memory management and machine-code assemblers for AArch64 and x86_64.
#
# ```
# asm = Awsm::Runtime::JIT::X86_64Assembler.new
# asm.mov_imm32(Awsm::Runtime::JIT::X86_64Assembler::RAX, 42_u32)
# asm.ret
# ```
module Awsm::Runtime::JIT
  # Pure-Crystal x86_64 (AMD64) machine-code assembler for Linux and macOS x86_64 hosts.
  #
  # Emits variable-length x86_64 instructions (REX prefixes, ModR/M, SIB, `disp8`/`disp32`,
  # and `rel32` displacements) into a growable `Array(UInt8)` with forward and backward
  # `rel32` label patching. Supports general-purpose integer registers (`RAX`..`R15`)
  # and scalar SSE/SSE2 floating-point registers (`XMM0`..`XMM7`).
  #
  # ```
  # alias X64 = Awsm::Runtime::JIT::X86_64Assembler
  #
  # asm = X64.new
  # asm.mov_w(X64::RAX, X64::RDI) # eax = edi
  # asm.add_w(X64::RAX, X64::RSI) # eax += esi
  # asm.ret
  #
  # buf = Awsm::Runtime::JIT::ExecutableBuffer.new(asm.to_bytes)
  # ```
  class X86_64Assembler
    # Register encodings (0..7 = RAX..RDI, 8..15 = R8..R15)
    RAX =  0_u8
    RCX =  1_u8
    RDX =  2_u8
    RBX =  3_u8
    RSP =  4_u8
    RBP =  5_u8
    RSI =  6_u8
    RDI =  7_u8
    R8  =  8_u8
    R9  =  9_u8
    R10 = 10_u8
    R11 = 11_u8
    R12 = 12_u8
    R13 = 13_u8
    R14 = 14_u8
    R15 = 15_u8

    # x86_64 condition codes used by conditional jumps (`jcc_rel32`, `0x0F 0x80+cc`)
    # and conditional byte sets (`setcc`, `0x0F 0x90+cc`).
    #
    # ```
    # alias X64 = Awsm::Runtime::JIT::X86_64Assembler
    #
    # asm = X64.new
    # asm.cmp_w(X64::RDI, X64::RSI)
    # asm.setcc(X64::Cond::L, X64::RAX)
    # asm.movzx_r32_r8(X64::RAX, X64::RAX)
    # asm.ret
    # ```
    enum Cond : UInt8
      O  = 0x0 # overflow
      NO = 0x1 # no overflow
      B  = 0x2 # unsigned <  (CF=1)
      AE = 0x3 # unsigned >= (CF=0)
      E  = 0x4 # ==          (ZF=1)
      NE = 0x5 # !=          (ZF=0)
      BE = 0x6 # unsigned <= (CF=1 || ZF=1)
      A  = 0x7 # unsigned >  (CF=0 && ZF=0)
      S  = 0x8 # sign
      NS = 0x9 # not sign
      P  = 0xA # parity (PF=1, unordered / NaN)
      NP = 0xB # not parity (PF=0, ordered)
      L  = 0xC # signed <
      GE = 0xD # signed >=
      LE = 0xE # signed <=
      G  = 0xF # signed >
    end

    # Returns the backing byte array of emitted x86_64 machine code.
    getter code : Array(UInt8)

    # Creates a new `X86_64Assembler` with the given initial byte capacity.
    #
    # - `initial_capacity`: Number of bytes to preallocate (defaults to 512).
    #
    # ```
    # asm = Awsm::Runtime::JIT::X86_64Assembler.new(initial_capacity: 1024)
    # ```
    def initialize(initial_capacity : Int32 = 512)
      @code = Array(UInt8).new(initial_capacity)
    end

    # Returns the current emission offset in bytes (i.e. `@code.size`).
    #
    # Used as a target offset for `patch_rel32`.
    def pos : Int32
      @code.size
    end

    # Appends a single raw byte to the machine-code buffer.
    #
    # - `b`: Byte to emit.
    @[AlwaysInline]
    def emit(b : UInt8) : Nil
      @code << b
    end

    # Appends a 32-bit unsigned integer in little-endian byte order.
    #
    # - `v`: 32-bit unsigned value to emit.
    private def emit_u32(v : UInt32) : Nil
      @code << (v & 0xFF_u32).to_u8
      @code << ((v >> 8) & 0xFF_u32).to_u8
      @code << ((v >> 16) & 0xFF_u32).to_u8
      @code << ((v >> 24) & 0xFF_u32).to_u8
    end

    # Appends a 32-bit signed integer in little-endian two's-complement byte order.
    #
    # - `v`: 32-bit signed value to emit.
    private def emit_i32(v : Int32) : Nil
      emit_u32(v.unsafe_as(UInt32))
    end

    # Appends a 64-bit unsigned integer in little-endian byte order.
    #
    # - `v`: 64-bit unsigned value to emit.
    private def emit_u64(v : UInt64) : Nil
      emit_u32((v & 0xFFFF_FFFF_u64).to_u32)
      emit_u32((v >> 32).to_u32)
    end

    @[AlwaysInline]
    private def rex(w : Bool, r : UInt8 = 0_u8, x : UInt8 = 0_u8, b : UInt8 = 0_u8) : Nil
      byte = 0x40_u8
      byte |= 0x08_u8 if w
      byte |= 0x04_u8 if (r & 8_u8) != 0
      byte |= 0x02_u8 if (x & 8_u8) != 0
      byte |= 0x01_u8 if (b & 8_u8) != 0
      emit(byte) if byte != 0x40_u8
    end

    @[AlwaysInline]
    private def modrm(mod : UInt8, reg : UInt8, rm : UInt8) : Nil
      emit(((mod & 3_u8) << 6) | ((reg & 7_u8) << 3) | (rm & 7_u8))
    end

    @[AlwaysInline]
    private def sib(scale : UInt8, index : UInt8, base : UInt8) : Nil
      emit(((scale & 3_u8) << 6) | ((index & 7_u8) << 3) | (base & 7_u8))
    end

    # Emit ModR/M + optional SIB + disp for [base + disp]
    private def emit_mem(reg : UInt8, base : UInt8, disp : Int32 = 0) : Nil
      low_base = base & 7_u8
      if disp == 0 && low_base != 5_u8 # RBP/R13 require disp8 even when 0
        modrm(0_u8, reg, base)
        sib(0_u8, 4_u8, base) if low_base == 4_u8 # RSP/R12 require SIB
      elsif disp >= -128 && disp <= 127
        modrm(1_u8, reg, base)
        sib(0_u8, 4_u8, base) if low_base == 4_u8
        emit(disp.to_u8!)
      else
        modrm(2_u8, reg, base)
        sib(0_u8, 4_u8, base) if low_base == 4_u8
        emit_i32(disp)
      end
    end

    # Emit ModR/M + SIB for [base + index]
    private def emit_mem_indexed(reg : UInt8, base : UInt8, index : UInt8) : Nil
      low_base = base & 7_u8
      if low_base == 5_u8 # RBP/R13 need disp8=0
        modrm(1_u8, reg, 4_u8)
        sib(0_u8, index, base)
        emit(0_u8)
      else
        modrm(0_u8, reg, 4_u8)
        sib(0_u8, index, base)
      end
    end

    # --- Stack ---

    # Emits `PUSH r64`, decrementing `RSP` by 8 and storing `r` onto the stack.
    #
    # - `r`: 64-bit register to push.
    def push(r : UInt8) : Nil
      rex(false, b: r)
      emit(0x50_u8 | (r & 7_u8))
    end

    # Emits `POP r64`, loading the top 8 bytes of the stack into `r` and incrementing `RSP` by 8.
    #
    # - `r`: Destination 64-bit register.
    def pop(r : UInt8) : Nil
      rex(false, b: r)
      emit(0x58_u8 | (r & 7_u8))
    end

    # --- Moves & Immediates ---

    # Emits `MOV dst64, src64` (64-bit register-to-register move).
    #
    # - `dst`: Destination 64-bit register.
    # - `src`: Source 64-bit register.
    def mov(dst : UInt8, src : UInt8) : Nil
      rex(true, r: src, b: dst)
      emit(0x89_u8)
      modrm(3_u8, src, dst)
    end

    # Emits `MOV dst32, src32` (32-bit register move, implicitly zero-extending to 64 bits).
    #
    # - `dst`: Destination register.
    # - `src`: Source register.
    def mov_w(dst : UInt8, src : UInt8) : Nil
      rex(false, r: src, b: dst)
      emit(0x89_u8)
      modrm(3_u8, src, dst)
    end

    # Loads a 64-bit immediate into `dst` using `MOVABS dst64, imm64`, or the shorter
    # 32-bit `mov_imm32` encoding when `val <= UInt32::MAX`.
    #
    # - `dst`: Destination 64-bit register.
    # - `val`: 64-bit immediate value.
    def mov_imm64(dst : UInt8, val : UInt64) : Nil
      if val <= UInt32::MAX.to_u64
        mov_imm32(dst, val.to_u32)
      else
        rex(true, b: dst)
        emit(0xB8_u8 | (dst & 7_u8))
        emit_u64(val)
      end
    end

    # Loads a 32-bit immediate into `dst` (zero-extended to 64 bits).
    #
    # Uses `XOR dst32, dst32` when `val == 0` for a shorter dependency-breaking encoding.
    #
    # - `dst`: Destination register.
    # - `val`: 32-bit immediate value.
    def mov_imm32(dst : UInt8, val : UInt32) : Nil
      if val == 0
        xor_w(dst, dst)
      else
        rex(false, b: dst)
        emit(0xB8_u8 | (dst & 7_u8))
        emit_u32(val)
      end
    end

    # Emits `MOV dst64, [base + disp]` (64-bit memory load).
    #
    # - `dst`: Destination 64-bit register.
    # - `base`: Base address register.
    # - `disp`: Signed 32-bit byte displacement (defaults to `0`).
    def mov_load64(dst : UInt8, base : UInt8, disp : Int32 = 0) : Nil
      rex(true, r: dst, b: base)
      emit(0x8B_u8)
      emit_mem(dst, base, disp)
    end

    # Emits `MOV [base + disp], src64` (64-bit memory store).
    #
    # - `base`: Base address register.
    # - `disp`: Signed 32-bit byte displacement.
    # - `src`: Source 64-bit register.
    def mov_store64(base : UInt8, disp : Int32, src : UInt8) : Nil
      rex(true, r: src, b: base)
      emit(0x89_u8)
      emit_mem(src, base, disp)
    end

    # Emits `MOV dst32, [base + disp]` (32-bit memory load, zero-extended to 64 bits).
    #
    # - `dst`: Destination register.
    # - `base`: Base address register.
    # - `disp`: Signed 32-bit byte displacement (defaults to `0`).
    def mov_load32(dst : UInt8, base : UInt8, disp : Int32 = 0) : Nil
      rex(false, r: dst, b: base)
      emit(0x8B_u8)
      emit_mem(dst, base, disp)
    end

    # Emits `MOV [base + disp], src32` (32-bit memory store).
    #
    # - `base`: Base address register.
    # - `disp`: Signed 32-bit byte displacement.
    # - `src`: Source 32-bit register.
    def mov_store32(base : UInt8, disp : Int32, src : UInt8) : Nil
      rex(false, r: src, b: base)
      emit(0x89_u8)
      emit_mem(src, base, disp)
    end

    # Emits `MOV dst32, [base + index]` (indexed 32-bit load, zero-extended to 64 bits).
    #
    # - `dst`: Destination register.
    # - `base`: Base address register.
    # - `index`: Index register (must not be `RSP`).
    def mov_load32_idx(dst : UInt8, base : UInt8, index : UInt8) : Nil
      rex(false, r: dst, x: index, b: base)
      emit(0x8B_u8)
      emit_mem_indexed(dst, base, index)
    end

    # Emits `MOV [base + index], src32` (indexed 32-bit store).
    #
    # - `base`: Base address register.
    # - `index`: Index register (must not be `RSP`).
    # - `src`: Source 32-bit register.
    def mov_store32_idx(base : UInt8, index : UInt8, src : UInt8) : Nil
      rex(false, r: src, x: index, b: base)
      emit(0x89_u8)
      emit_mem_indexed(src, base, index)
    end

    # Emits `MOV dst64, [base + index]` (indexed 64-bit load).
    #
    # - `dst`: Destination 64-bit register.
    # - `base`: Base address register.
    # - `index`: Index register (must not be `RSP`).
    def mov_load64_idx(dst : UInt8, base : UInt8, index : UInt8) : Nil
      rex(true, r: dst, x: index, b: base)
      emit(0x8B_u8)
      emit_mem_indexed(dst, base, index)
    end

    # Emits `MOV [base + index], src64` (indexed 64-bit store).
    #
    # - `base`: Base address register.
    # - `index`: Index register (must not be `RSP`).
    # - `src`: Source 64-bit register.
    def mov_store64_idx(base : UInt8, index : UInt8, src : UInt8) : Nil
      rex(true, r: src, x: index, b: base)
      emit(0x89_u8)
      emit_mem_indexed(src, base, index)
    end

    # Emits `MOVZX dst32, BYTE PTR [base + index]` (indexed unsigned 8-bit load, zero-extended).
    #
    # - `dst`: Destination register.
    # - `base`: Base address register.
    # - `index`: Index register (must not be `RSP`).
    def movzx_load8_idx(dst : UInt8, base : UInt8, index : UInt8) : Nil
      rex(false, r: dst, x: index, b: base)
      emit(0x0F_u8)
      emit(0xB6_u8)
      emit_mem_indexed(dst, base, index)
    end

    # Emits `MOV BYTE PTR [base + index], src8` (indexed 8-bit store).
    #
    # Emits a REX prefix when `src >= 4` so low-byte registers `SPL`/`BPL`/`SIL`/`DIL`
    # are addressed rather than legacy high-byte registers (`AH`/`CH`/`DH`/`BH`).
    #
    # - `base`: Base address register.
    # - `index`: Index register (must not be `RSP`).
    # - `src`: Source register whose low 8 bits are stored.
    def mov_store8_idx(base : UInt8, index : UInt8, src : UInt8) : Nil
      byte = 0x40_u8
      byte |= 0x04_u8 if (src & 8_u8) != 0
      byte |= 0x02_u8 if (index & 8_u8) != 0
      byte |= 0x01_u8 if (base & 8_u8) != 0
      emit(byte) if byte != 0x40_u8 || src >= 4_u8
      emit(0x88_u8)
      emit_mem_indexed(src, base, index)
    end

    # Emits `MOVSX dst32, BYTE PTR [base + index]` (indexed signed 8-bit load to 32 bits).
    #
    # - `dst`: Destination 32-bit register.
    # - `base`: Base address register.
    # - `index`: Index register (must not be `RSP`).
    def movsx_load8_idx(dst : UInt8, base : UInt8, index : UInt8) : Nil
      rex(false, r: dst, x: index, b: base); emit(0x0F_u8); emit(0xBE_u8); emit_mem_indexed(dst, base, index)
    end

    # Emits `MOVSX dst64, BYTE PTR [base + index]` (indexed signed 8-bit load to 64 bits).
    #
    # - `dst`: Destination 64-bit register.
    # - `base`: Base address register.
    # - `index`: Index register (must not be `RSP`).
    def movsx_load8_q_idx(dst : UInt8, base : UInt8, index : UInt8) : Nil
      rex(true, r: dst, x: index, b: base); emit(0x0F_u8); emit(0xBE_u8); emit_mem_indexed(dst, base, index)
    end

    # Emits `MOVZX dst32, WORD PTR [base + index]` (indexed unsigned 16-bit load, zero-extended).
    #
    # - `dst`: Destination register.
    # - `base`: Base address register.
    # - `index`: Index register (must not be `RSP`).
    def movzx_load16_idx(dst : UInt8, base : UInt8, index : UInt8) : Nil
      rex(false, r: dst, x: index, b: base); emit(0x0F_u8); emit(0xB7_u8); emit_mem_indexed(dst, base, index)
    end

    # Emits `MOVSX dst32, WORD PTR [base + index]` (indexed signed 16-bit load to 32 bits).
    #
    # - `dst`: Destination 32-bit register.
    # - `base`: Base address register.
    # - `index`: Index register (must not be `RSP`).
    def movsx_load16_idx(dst : UInt8, base : UInt8, index : UInt8) : Nil
      rex(false, r: dst, x: index, b: base); emit(0x0F_u8); emit(0xBF_u8); emit_mem_indexed(dst, base, index)
    end

    # Emits `MOVSX dst64, WORD PTR [base + index]` (indexed signed 16-bit load to 64 bits).
    #
    # - `dst`: Destination 64-bit register.
    # - `base`: Base address register.
    # - `index`: Index register (must not be `RSP`).
    def movsx_load16_q_idx(dst : UInt8, base : UInt8, index : UInt8) : Nil
      rex(true, r: dst, x: index, b: base); emit(0x0F_u8); emit(0xBF_u8); emit_mem_indexed(dst, base, index)
    end

    # Emits `MOVSXD dst64, DWORD PTR [base + index]` (indexed signed 32-bit load to 64 bits).
    #
    # - `dst`: Destination 64-bit register.
    # - `base`: Base address register.
    # - `index`: Index register (must not be `RSP`).
    def movsxd_load32_idx(dst : UInt8, base : UInt8, index : UInt8) : Nil
      rex(true, r: dst, x: index, b: base); emit(0x63_u8); emit_mem_indexed(dst, base, index)
    end

    # Emits `MOV WORD PTR [base + index], src16` (indexed 16-bit store).
    #
    # - `base`: Base address register.
    # - `index`: Index register (must not be `RSP`).
    # - `src`: Source register whose low 16 bits are stored.
    def mov_store16_idx(base : UInt8, index : UInt8, src : UInt8) : Nil
      emit(0x66_u8); rex(false, r: src, x: index, b: base); emit(0x89_u8); emit_mem_indexed(src, base, index)
    end

    # --- SSE2 Scalar Double-Precision (XMM0..XMM7) ---

    XMM0 = 0_u8
    XMM1 = 1_u8
    XMM2 = 2_u8
    XMM3 = 3_u8
    XMM4 = 4_u8
    XMM5 = 5_u8
    XMM6 = 6_u8
    XMM7 = 7_u8

    # Emits `MOVSD dst, src` (scalar double-precision register-to-register move).
    #
    # - `dst`: Destination `XMM` register.
    # - `src`: Source `XMM` register.
    def movsd_reg(dst : UInt8, src : UInt8) : Nil
      emit(0xF2_u8); rex(false, r: dst, b: src); emit(0x0F_u8); emit(0x10_u8); modrm(3_u8, dst, src)
    end

    # Emits `MOVSD dst, [base + disp]` (64-bit scalar double load from memory).
    #
    # - `dst`: Destination `XMM` register.
    # - `base`: Base address general-purpose register.
    # - `disp`: Signed 32-bit byte displacement (defaults to `0`).
    def movsd_load(dst : UInt8, base : UInt8, disp : Int32 = 0) : Nil
      emit(0xF2_u8); rex(false, r: dst, b: base); emit(0x0F_u8); emit(0x10_u8); emit_mem(dst, base, disp)
    end

    # Emits `MOVSD [base + disp], src` (64-bit scalar double store to memory).
    #
    # - `base`: Base address general-purpose register.
    # - `disp`: Signed 32-bit byte displacement.
    # - `src`: Source `XMM` register.
    def movsd_store(base : UInt8, disp : Int32, src : UInt8) : Nil
      emit(0xF2_u8); rex(false, r: src, b: base); emit(0x0F_u8); emit(0x11_u8); emit_mem(src, base, disp)
    end

    # Emits `MOVQ xmm, r64`, bit-casting a 64-bit general-purpose register into an `XMM` register.
    #
    # - `xmm`: Destination `XMM` register.
    # - `r64`: Source 64-bit general-purpose register.
    def movq_xmm_r64(xmm : UInt8, r64 : UInt8) : Nil
      emit(0x66_u8); rex(true, r: xmm, b: r64); emit(0x0F_u8); emit(0x6E_u8); modrm(3_u8, xmm, r64)
    end

    # Emits `MOVQ r64, xmm`, bit-casting the low 64 bits of an `XMM` register into a GPR.
    #
    # - `r64`: Destination 64-bit general-purpose register.
    # - `xmm`: Source `XMM` register.
    def movq_r64_xmm(r64 : UInt8, xmm : UInt8) : Nil
      emit(0x66_u8); rex(true, r: xmm, b: r64); emit(0x0F_u8); emit(0x7E_u8); modrm(3_u8, xmm, r64)
    end

    # Emits `ADDSD dst, src` (`dst = dst + src`, scalar double-precision addition).
    #
    # - `dst`: Destination and left-hand `XMM` register.
    # - `src`: Right-hand `XMM` register.
    def addsd(dst : UInt8, src : UInt8) : Nil
      emit(0xF2_u8); rex(false, r: dst, b: src); emit(0x0F_u8); emit(0x58_u8); modrm(3_u8, dst, src)
    end

    # Emits `SUBSD dst, src` (`dst = dst - src`, scalar double-precision subtraction).
    #
    # - `dst`: Destination and minuend `XMM` register.
    # - `src`: Subtrahend `XMM` register.
    def subsd(dst : UInt8, src : UInt8) : Nil
      emit(0xF2_u8); rex(false, r: dst, b: src); emit(0x0F_u8); emit(0x5C_u8); modrm(3_u8, dst, src)
    end

    # Emits `MULSD dst, src` (`dst = dst * src`, scalar double-precision multiplication).
    #
    # - `dst`: Destination and left-hand `XMM` register.
    # - `src`: Right-hand `XMM` register.
    def mulsd(dst : UInt8, src : UInt8) : Nil
      emit(0xF2_u8); rex(false, r: dst, b: src); emit(0x0F_u8); emit(0x59_u8); modrm(3_u8, dst, src)
    end

    # Emits `DIVSD dst, src` (`dst = dst / src`, scalar double-precision division).
    #
    # - `dst`: Destination and dividend `XMM` register.
    # - `src`: Divisor `XMM` register.
    def divsd(dst : UInt8, src : UInt8) : Nil
      emit(0xF2_u8); rex(false, r: dst, b: src); emit(0x0F_u8); emit(0x5E_u8); modrm(3_u8, dst, src)
    end

    # Emits `UCOMISD lhs, rhs` (unordered scalar double comparison, setting `ZF`, `PF`, `CF`).
    #
    # Unordered (NaN) operands set `ZF=1, PF=1, CF=1`.
    #
    # - `lhs`: Left-hand `XMM` register.
    # - `rhs`: Right-hand `XMM` register.
    def ucomisd(lhs : UInt8, rhs : UInt8) : Nil
      emit(0x66_u8); rex(false, r: lhs, b: rhs); emit(0x0F_u8); emit(0x2E_u8); modrm(3_u8, lhs, rhs)
    end

    # Emits `CVTSI2SD xmm, r32` (convert signed 32-bit integer to scalar double).
    #
    # - `xmm`: Destination `XMM` register.
    # - `r32`: Source 32-bit integer register.
    def cvtsi2sd_w(xmm : UInt8, r32 : UInt8) : Nil
      emit(0xF2_u8); rex(false, r: xmm, b: r32); emit(0x0F_u8); emit(0x2A_u8); modrm(3_u8, xmm, r32)
    end

    # Emits `CVTSI2SD xmm, r64` (convert signed 64-bit integer to scalar double; also used
    # for zero-extended unsigned 32-bit to `f64` conversion).
    #
    # - `xmm`: Destination `XMM` register.
    # - `r64`: Source 64-bit integer register.
    def cvtsi2sd_q(xmm : UInt8, r64 : UInt8) : Nil
      emit(0xF2_u8); rex(true, r: xmm, b: r64); emit(0x0F_u8); emit(0x2A_u8); modrm(3_u8, xmm, r64)
    end

    # --- SSE Single-Precision (f32) ---

    # Emits `MOVD xmm, r32`, bit-casting a 32-bit general-purpose register into an `XMM` register.
    #
    # - `xmm`: Destination `XMM` register.
    # - `r32`: Source 32-bit general-purpose register.
    def movd_xmm_r32(xmm : UInt8, r32 : UInt8) : Nil
      emit(0x66_u8); rex(false, r: xmm, b: r32); emit(0x0F_u8); emit(0x6E_u8); modrm(3_u8, xmm, r32)
    end

    # Emits `MOVD r32, xmm`, bit-casting the low 32 bits of an `XMM` register into a GPR.
    #
    # - `r32`: Destination 32-bit general-purpose register.
    # - `xmm`: Source `XMM` register.
    def movd_r32_xmm(r32 : UInt8, xmm : UInt8) : Nil
      emit(0x66_u8); rex(false, r: xmm, b: r32); emit(0x0F_u8); emit(0x7E_u8); modrm(3_u8, xmm, r32)
    end

    # Emits `ADDSS dst, src` (`dst = dst + src`, scalar single-precision addition).
    #
    # - `dst`: Destination and left-hand `XMM` register.
    # - `src`: Right-hand `XMM` register.
    def addss(dst : UInt8, src : UInt8) : Nil
      emit(0xF3_u8); rex(false, r: dst, b: src); emit(0x0F_u8); emit(0x58_u8); modrm(3_u8, dst, src)
    end

    # Emits `SUBSS dst, src` (`dst = dst - src`, scalar single-precision subtraction).
    #
    # - `dst`: Destination and minuend `XMM` register.
    # - `src`: Subtrahend `XMM` register.
    def subss(dst : UInt8, src : UInt8) : Nil
      emit(0xF3_u8); rex(false, r: dst, b: src); emit(0x0F_u8); emit(0x5C_u8); modrm(3_u8, dst, src)
    end

    # Emits `MULSS dst, src` (`dst = dst * src`, scalar single-precision multiplication).
    #
    # - `dst`: Destination and left-hand `XMM` register.
    # - `src`: Right-hand `XMM` register.
    def mulss(dst : UInt8, src : UInt8) : Nil
      emit(0xF3_u8); rex(false, r: dst, b: src); emit(0x0F_u8); emit(0x59_u8); modrm(3_u8, dst, src)
    end

    # Emits `DIVSS dst, src` (`dst = dst / src`, scalar single-precision division).
    #
    # - `dst`: Destination and dividend `XMM` register.
    # - `src`: Divisor `XMM` register.
    def divss(dst : UInt8, src : UInt8) : Nil
      emit(0xF3_u8); rex(false, r: dst, b: src); emit(0x0F_u8); emit(0x5E_u8); modrm(3_u8, dst, src)
    end

    # Emits `UCOMISS lhs, rhs` (unordered scalar single-precision comparison, setting `ZF`, `PF`, `CF`).
    #
    # - `lhs`: Left-hand `XMM` register.
    # - `rhs`: Right-hand `XMM` register.
    def ucomiss(lhs : UInt8, rhs : UInt8) : Nil
      rex(false, r: lhs, b: rhs); emit(0x0F_u8); emit(0x2E_u8); modrm(3_u8, lhs, rhs)
    end

    # Emits `CVTSS2SD dst, src` (promote scalar single-precision `f32` to double-precision `f64`).
    #
    # - `dst`: Destination `XMM` register.
    # - `src`: Source `XMM` register.
    def cvtss2sd(dst : UInt8, src : UInt8) : Nil
      emit(0xF3_u8); rex(false, r: dst, b: src); emit(0x0F_u8); emit(0x5A_u8); modrm(3_u8, dst, src)
    end

    # Emits `CVTSD2SS dst, src` (demote scalar double-precision `f64` to single-precision `f32`).
    #
    # - `dst`: Destination `XMM` register.
    # - `src`: Source `XMM` register.
    def cvtsd2ss(dst : UInt8, src : UInt8) : Nil
      emit(0xF2_u8); rex(false, r: dst, b: src); emit(0x0F_u8); emit(0x5A_u8); modrm(3_u8, dst, src)
    end

    # Emits `CVTSI2SS xmm, r32` (convert signed 32-bit integer to scalar single-precision float).
    #
    # - `xmm`: Destination `XMM` register.
    # - `r32`: Source 32-bit integer register.
    def cvtsi2ss_w(xmm : UInt8, r32 : UInt8) : Nil
      emit(0xF3_u8); rex(false, r: xmm, b: r32); emit(0x0F_u8); emit(0x2A_u8); modrm(3_u8, xmm, r32)
    end

    # Emits `CVTSI2SS xmm, r64` (convert signed 64-bit integer to scalar single-precision float).
    #
    # - `xmm`: Destination `XMM` register.
    # - `r64`: Source 64-bit integer register.
    def cvtsi2ss_q(xmm : UInt8, r64 : UInt8) : Nil
      emit(0xF3_u8); rex(true, r: xmm, b: r64); emit(0x0F_u8); emit(0x2A_u8); modrm(3_u8, xmm, r64)
    end

    # Emits `MOVSXD dst64, src32` (sign-extend 32-bit register to 64 bits).
    #
    # - `dst`: Destination 64-bit register.
    # - `src`: Source 32-bit register.
    def movsxd(dst : UInt8, src : UInt8) : Nil
      rex(true, r: dst, b: src)
      emit(0x63_u8)
      modrm(3_u8, dst, src)
    end

    # --- 32-bit ALU ---

    # Emits `ADD dst32, src32` (`dst = dst + src`, 32-bit addition, zero-extended to 64 bits).
    #
    # - `dst`: Destination and left-hand operand register.
    # - `src`: Right-hand operand register.
    def add_w(dst : UInt8, src : UInt8) : Nil
      rex(false, r: src, b: dst); emit(0x01_u8); modrm(3_u8, src, dst)
    end

    # Emits `SUB dst32, src32` (`dst = dst - src`, 32-bit subtraction).
    #
    # - `dst`: Destination and minuend register.
    # - `src`: Subtrahend register.
    def sub_w(dst : UInt8, src : UInt8) : Nil
      rex(false, r: src, b: dst); emit(0x29_u8); modrm(3_u8, src, dst)
    end

    # Emits `IMUL dst32, src32` (`dst = dst * src`, 32-bit low-word multiplication).
    #
    # - `dst`: Destination and first factor register.
    # - `src`: Second factor register.
    def imul_w(dst : UInt8, src : UInt8) : Nil
      rex(false, r: dst, b: src); emit(0x0F_u8); emit(0xAF_u8); modrm(3_u8, dst, src)
    end

    # Emits `AND dst32, src32` (32-bit bitwise AND).
    #
    # - `dst`: Destination and left-hand operand register.
    # - `src`: Right-hand operand register.
    def and_w(dst : UInt8, src : UInt8) : Nil
      rex(false, r: src, b: dst); emit(0x21_u8); modrm(3_u8, src, dst)
    end

    # Emits `OR dst32, src32` (32-bit bitwise OR).
    #
    # - `dst`: Destination and left-hand operand register.
    # - `src`: Right-hand operand register.
    def or_w(dst : UInt8, src : UInt8) : Nil
      rex(false, r: src, b: dst); emit(0x09_u8); modrm(3_u8, src, dst)
    end

    # Emits `XOR dst32, src32` (32-bit bitwise XOR).
    #
    # - `dst`: Destination and left-hand operand register.
    # - `src`: Right-hand operand register.
    def xor_w(dst : UInt8, src : UInt8) : Nil
      rex(false, r: src, b: dst); emit(0x31_u8); modrm(3_u8, src, dst)
    end

    # Emits `SHL dst32, CL` (32-bit logical shift left by `CL & 31`).
    #
    # - `dst`: Register to shift in place.
    def shl_w_cl(dst : UInt8) : Nil
      rex(false, b: dst); emit(0xD3_u8); modrm(3_u8, 4_u8, dst)
    end

    # Emits `SHL dst32, imm8` (32-bit logical shift left by immediate `0..31`).
    #
    # - `dst`: Register to shift in place.
    # - `imm`: Shift amount (masked to `0..31`).
    def shl_w_imm(dst : UInt8, imm : UInt8) : Nil
      rex(false, b: dst); emit(0xC1_u8); modrm(3_u8, 4_u8, dst); emit(imm & 31_u8)
    end

    # Emits `SHR dst32, CL` (32-bit logical shift right by `CL & 31`).
    #
    # - `dst`: Register to shift in place.
    def shr_w_cl(dst : UInt8) : Nil
      rex(false, b: dst); emit(0xD3_u8); modrm(3_u8, 5_u8, dst)
    end

    # Emits `SAR dst32, CL` (32-bit arithmetic shift right by `CL & 31`).
    #
    # - `dst`: Register to shift in place.
    def sar_w_cl(dst : UInt8) : Nil
      rex(false, b: dst); emit(0xD3_u8); modrm(3_u8, 7_u8, dst)
    end

    # Emits `ROR dst32, CL` (32-bit rotate right by `CL & 31`).
    #
    # - `dst`: Register to rotate in place.
    def ror_w_cl(dst : UInt8) : Nil
      rex(false, b: dst); emit(0xD3_u8); modrm(3_u8, 1_u8, dst)
    end

    # Emits `ROL dst32, CL` (32-bit rotate left by `CL & 31`).
    #
    # - `dst`: Register to rotate in place.
    def rol_w_cl(dst : UInt8) : Nil
      rex(false, b: dst); emit(0xD3_u8); modrm(3_u8, 0_u8, dst)
    end

    # Emits `CDQ`, sign-extending `EAX` into `EDX:EAX` prior to `idiv_w`.
    def cdq : Nil
      emit(0x99_u8)
    end

    # Emits `IDIV src32` (signed division of `EDX:EAX` by `src32`; quotient in `EAX`, remainder in `EDX`).
    #
    # Traps with `#DE` (SIGFPE) if `src32 == 0` or on signed overflow (`INT32_MIN / -1`).
    #
    # - `src`: 32-bit divisor register.
    def idiv_w(src : UInt8) : Nil
      rex(false, b: src); emit(0xF7_u8); modrm(3_u8, 7_u8, src)
    end

    # Emits `DIV src32` (unsigned division of `EDX:EAX` by `src32`; quotient in `EAX`, remainder in `EDX`).
    #
    # Traps with `#DE` (SIGFPE) if `src32 == 0` or if the quotient overflows 32 bits.
    #
    # - `src`: 32-bit divisor register.
    def div_w(src : UInt8) : Nil
      rex(false, b: src); emit(0xF7_u8); modrm(3_u8, 6_u8, src)
    end

    # Emits `CMP lhs32, rhs32`, updating RFLAGS from `lhs32 - rhs32`.
    #
    # - `lhs`: Left-hand operand register.
    # - `rhs`: Right-hand operand register.
    def cmp_w(lhs : UInt8, rhs : UInt8) : Nil
      rex(false, r: rhs, b: lhs); emit(0x39_u8); modrm(3_u8, rhs, lhs)
    end

    # Emits `CMP lhs32, imm`, using `imm8` encoding when `imm` fits in `-128..127`
    # and `imm32` otherwise.
    #
    # - `lhs`: Left-hand 32-bit register.
    # - `imm`: Signed 32-bit immediate to compare against.
    def cmp_w_imm(lhs : UInt8, imm : Int32) : Nil
      rex(false, b: lhs)
      if imm >= -128 && imm <= 127
        emit(0x83_u8); modrm(3_u8, 7_u8, lhs); emit(imm.to_u8!)
      else
        emit(0x81_u8); modrm(3_u8, 7_u8, lhs); emit_i32(imm)
      end
    end

    # Emits `TEST a32, b32`, updating RFLAGS from `a32 & b32` without modifying operands.
    #
    # - `a`: First 32-bit register.
    # - `b`: Second 32-bit register.
    def test_w(a : UInt8, b : UInt8) : Nil
      rex(false, r: b, b: a); emit(0x85_u8); modrm(3_u8, b, a)
    end

    # --- 64-bit ALU ---

    # Emits `ADD dst64, src64` (`dst = dst + src`, 64-bit addition).
    #
    # - `dst`: Destination and left-hand operand register.
    # - `src`: Right-hand operand register.
    def add(dst : UInt8, src : UInt8) : Nil
      rex(true, r: src, b: dst); emit(0x01_u8); modrm(3_u8, src, dst)
    end

    # Emits `ADD dst64, imm` (sign-extended `imm8` when in `-128..127`, otherwise `imm32`).
    #
    # - `dst`: Destination 64-bit register.
    # - `imm`: Signed 32-bit immediate to add.
    def add_imm(dst : UInt8, imm : Int32) : Nil
      rex(true, b: dst)
      if imm >= -128 && imm <= 127
        emit(0x83_u8); modrm(3_u8, 0_u8, dst); emit(imm.to_u8!)
      else
        emit(0x81_u8); modrm(3_u8, 0_u8, dst); emit_i32(imm)
      end
    end

    # Emits `SUB dst64, src64` (`dst = dst - src`, 64-bit subtraction).
    #
    # - `dst`: Destination and minuend register.
    # - `src`: Subtrahend register.
    def sub(dst : UInt8, src : UInt8) : Nil
      rex(true, r: src, b: dst); emit(0x29_u8); modrm(3_u8, src, dst)
    end

    # Emits `SUB dst64, imm` (sign-extended `imm8` when in `-128..127`, otherwise `imm32`).
    #
    # - `dst`: Destination 64-bit register.
    # - `imm`: Signed 32-bit immediate to subtract.
    def sub_imm(dst : UInt8, imm : Int32) : Nil
      rex(true, b: dst)
      if imm >= -128 && imm <= 127
        emit(0x83_u8); modrm(3_u8, 5_u8, dst); emit(imm.to_u8!)
      else
        emit(0x81_u8); modrm(3_u8, 5_u8, dst); emit_i32(imm)
      end
    end

    # Emits `IMUL dst64, src64` (`dst = dst * src`, 64-bit low-word multiplication).
    #
    # - `dst`: Destination and first factor register.
    # - `src`: Second factor register.
    def imul(dst : UInt8, src : UInt8) : Nil
      rex(true, r: dst, b: src); emit(0x0F_u8); emit(0xAF_u8); modrm(3_u8, dst, src)
    end

    # Emits `AND dst64, src64` (64-bit bitwise AND).
    #
    # - `dst`: Destination and left-hand operand register.
    # - `src`: Right-hand operand register.
    def and_q(dst : UInt8, src : UInt8) : Nil
      rex(true, r: src, b: dst); emit(0x21_u8); modrm(3_u8, src, dst)
    end

    # Emits `AND dst64, imm8` (64-bit bitwise AND with sign-extended 8-bit immediate).
    #
    # - `dst`: Destination 64-bit register.
    # - `imm`: Signed 8-bit immediate mask.
    def and_imm8(dst : UInt8, imm : Int8) : Nil
      rex(true, b: dst); emit(0x83_u8); modrm(3_u8, 4_u8, dst); emit(imm.to_u8!)
    end

    # Emits `OR dst64, src64` (64-bit bitwise OR).
    #
    # - `dst`: Destination and left-hand operand register.
    # - `src`: Right-hand operand register.
    def or_q(dst : UInt8, src : UInt8) : Nil
      rex(true, r: src, b: dst); emit(0x09_u8); modrm(3_u8, src, dst)
    end

    # Emits `XOR dst64, src64` (64-bit bitwise XOR).
    #
    # - `dst`: Destination and left-hand operand register.
    # - `src`: Right-hand operand register.
    def xor_q(dst : UInt8, src : UInt8) : Nil
      rex(true, r: src, b: dst); emit(0x31_u8); modrm(3_u8, src, dst)
    end

    # Emits `SHL dst64, CL` (64-bit logical shift left by `CL & 63`).
    #
    # - `dst`: 64-bit register to shift in place.
    def shl_cl(dst : UInt8) : Nil
      rex(true, b: dst); emit(0xD3_u8); modrm(3_u8, 4_u8, dst)
    end

    # Emits `SHR dst64, CL` (64-bit logical shift right by `CL & 63`).
    #
    # - `dst`: 64-bit register to shift in place.
    def shr_cl(dst : UInt8) : Nil
      rex(true, b: dst); emit(0xD3_u8); modrm(3_u8, 5_u8, dst)
    end

    # Emits `SAR dst64, CL` (64-bit arithmetic shift right by `CL & 63`).
    #
    # - `dst`: 64-bit register to shift in place.
    def sar_cl(dst : UInt8) : Nil
      rex(true, b: dst); emit(0xD3_u8); modrm(3_u8, 7_u8, dst)
    end

    # Emits `ROL dst64, CL` (64-bit rotate left by `CL & 63`).
    #
    # - `dst`: 64-bit register to rotate in place.
    def rol_cl(dst : UInt8) : Nil
      rex(true, b: dst); emit(0xD3_u8); modrm(3_u8, 0_u8, dst)
    end

    # Emits `ROR dst64, CL` (64-bit rotate right by `CL & 63`).
    #
    # - `dst`: 64-bit register to rotate in place.
    def ror_cl(dst : UInt8) : Nil
      rex(true, b: dst); emit(0xD3_u8); modrm(3_u8, 1_u8, dst)
    end

    # Emits `SHR dst64, imm8` (64-bit logical shift right by immediate `0..63`).
    #
    # - `dst`: 64-bit register to shift in place.
    # - `imm`: Shift amount (masked to `0..63`).
    def shr_imm(dst : UInt8, imm : UInt8) : Nil
      rex(true, b: dst); emit(0xC1_u8); modrm(3_u8, 5_u8, dst); emit(imm & 63_u8)
    end

    # Emits `CQO`, sign-extending `RAX` into `RDX:RAX` prior to `idiv_q`.
    def cqo : Nil
      emit(0x48_u8); emit(0x99_u8)
    end

    # Emits `IDIV src64` (signed division of `RDX:RAX` by `src64`; quotient in `RAX`, remainder in `RDX`).
    #
    # Traps with `#DE` (SIGFPE) if `src64 == 0` or on signed overflow (`INT64_MIN / -1`).
    #
    # - `src`: 64-bit divisor register.
    def idiv_q(src : UInt8) : Nil
      rex(true, b: src); emit(0xF7_u8); modrm(3_u8, 7_u8, src)
    end

    # Emits `DIV src64` (unsigned division of `RDX:RAX` by `src64`; quotient in `RAX`, remainder in `RDX`).
    #
    # Traps with `#DE` (SIGFPE) if `src64 == 0` or if the quotient overflows 64 bits.
    #
    # - `src`: 64-bit divisor register.
    def div_q(src : UInt8) : Nil
      rex(true, b: src); emit(0xF7_u8); modrm(3_u8, 6_u8, src)
    end

    # Emits `TEST a64, b64`, updating RFLAGS from `a64 & b64` without modifying operands.
    #
    # - `a`: First 64-bit register.
    # - `b`: Second 64-bit register.
    def test_q(a : UInt8, b : UInt8) : Nil
      rex(true, r: b, b: a); emit(0x85_u8); modrm(3_u8, b, a)
    end

    # Emits `MOVSX dst32, src8` (sign-extend low 8 bits of `src` into 32-bit `dst`,
    # zero-extended to 64 bits).
    #
    # - `dst`: Destination 32-bit register.
    # - `src`: Source register whose low 8 bits are sign-extended.
    def movsx_r32_r8(dst : UInt8, src : UInt8) : Nil
      if dst >= 8_u8 || src >= 4_u8
        byte = 0x40_u8
        byte |= 0x04_u8 if dst >= 8_u8
        byte |= 0x01_u8 if src >= 8_u8
        emit(byte)
      end
      emit(0x0F_u8); emit(0xBE_u8); modrm(3_u8, dst, src)
    end

    # Emits `MOVSX dst32, src16` (sign-extend low 16 bits of `src` into 32-bit `dst`).
    #
    # - `dst`: Destination 32-bit register.
    # - `src`: Source register whose low 16 bits are sign-extended.
    def movsx_r32_r16(dst : UInt8, src : UInt8) : Nil
      rex(false, r: dst, b: src); emit(0x0F_u8); emit(0xBF_u8); modrm(3_u8, dst, src)
    end

    # Emits `MOVSX dst64, src8` (sign-extend low 8 bits of `src` into 64-bit `dst`).
    #
    # - `dst`: Destination 64-bit register.
    # - `src`: Source register whose low 8 bits are sign-extended.
    def movsx_r64_r8(dst : UInt8, src : UInt8) : Nil
      rex(true, r: dst, b: src); emit(0x0F_u8); emit(0xBE_u8); modrm(3_u8, dst, src)
    end

    # Emits `MOVSX dst64, src16` (sign-extend low 16 bits of `src` into 64-bit `dst`).
    #
    # - `dst`: Destination 64-bit register.
    # - `src`: Source register whose low 16 bits are sign-extended.
    def movsx_r64_r16(dst : UInt8, src : UInt8) : Nil
      rex(true, r: dst, b: src); emit(0x0F_u8); emit(0xBF_u8); modrm(3_u8, dst, src)
    end

    # Emits `CMP lhs64, rhs64`, updating RFLAGS from `lhs64 - rhs64`.
    #
    # - `lhs`: Left-hand 64-bit register.
    # - `rhs`: Right-hand 64-bit register.
    def cmp(lhs : UInt8, rhs : UInt8) : Nil
      rex(true, r: rhs, b: lhs); emit(0x39_u8); modrm(3_u8, rhs, lhs)
    end

    # Emits `CMP lhs64, imm`, using sign-extended `imm8` when in `-128..127` and `imm32` otherwise.
    #
    # - `lhs`: Left-hand 64-bit register.
    # - `imm`: Signed 32-bit immediate to compare against.
    def cmp_imm(lhs : UInt8, imm : Int32) : Nil
      rex(true, b: lhs)
      if imm >= -128 && imm <= 127
        emit(0x83_u8); modrm(3_u8, 7_u8, lhs); emit(imm.to_u8!)
      else
        emit(0x81_u8); modrm(3_u8, 7_u8, lhs); emit_i32(imm)
      end
    end

    # Emits `SETcc dst8`, setting the low byte of `dst` to `1` if `cc` holds and `0` otherwise.
    #
    # Forces a REX prefix when `dst >= 4` so `SPL`/`BPL`/`SIL`/`DIL` are addressed properly.
    # Follow with `movzx_r32_r8` to zero-extend the boolean result to 32/64 bits.
    #
    # - `cc`: Condition code to evaluate.
    # - `dst`: Destination register (low 8 bits modified).
    def setcc(cc : Cond, dst : UInt8) : Nil
      # Note: for RAX..RDI, force REX if dst >= 4 (SPL/BPL/SIL/DIL)
      if dst >= 4_u8
        emit(0x40_u8 | (dst >= 8_u8 ? 0x01_u8 : 0x00_u8))
      end
      emit(0x0F_u8)
      emit(0x90_u8 | cc.value)
      modrm(3_u8, 0_u8, dst)
    end

    # Emits `MOVZX dst32, src8`, zero-extending the low 8 bits of `src` to 32/64 bits in `dst`.
    #
    # - `dst`: Destination register.
    # - `src`: Source register whose low 8 bits are zero-extended.
    def movzx_r32_r8(dst : UInt8, src : UInt8) : Nil
      if dst >= 8_u8 || src >= 4_u8
        byte = 0x40_u8
        byte |= 0x04_u8 if dst >= 8_u8
        byte |= 0x01_u8 if src >= 8_u8
        emit(byte)
      end
      emit(0x0F_u8); emit(0xB6_u8); modrm(3_u8, dst, src)
    end

    # Emits `CMOVNE dst64, src64`, moving `src` into `dst` if `ZF == 0` (not equal / non-zero).
    #
    # - `dst`: Destination 64-bit register.
    # - `src`: Source 64-bit register.
    def cmovne(dst : UInt8, src : UInt8) : Nil
      rex(true, r: dst, b: src); emit(0x0F_u8); emit(0x45_u8); modrm(3_u8, dst, src)
    end

    # --- Control Flow (returns patch offset of rel32) ---

    # Emits `JMP rel32` (unconditional PC-relative near jump).
    #
    # - `rel`: Signed 32-bit displacement relative to the byte immediately following
    #   this instruction (defaults to `0` for later patching).
    #
    # Returns the byte offset of the 4-byte `rel32` field for use with `patch_rel32`.
    def jmp_rel32(rel : Int32 = 0) : Int32
      emit(0xE9_u8)
      patch_pos = pos
      emit_i32(rel)
      patch_pos
    end

    # Emits `Jcc rel32` (conditional PC-relative near jump).
    #
    # - `cc`: Condition code under which the jump is taken.
    # - `rel`: Signed 32-bit displacement relative to the next instruction (defaults to `0`).
    #
    # Returns the byte offset of the 4-byte `rel32` field for use with `patch_rel32`.
    def jcc_rel32(cc : Cond, rel : Int32 = 0) : Int32
      emit(0x0F_u8)
      emit(0x80_u8 | cc.value)
      patch_pos = pos
      emit_i32(rel)
      patch_pos
    end

    # Emits `CALL rel32` (PC-relative near call).
    #
    # - `rel`: Signed 32-bit displacement relative to the next instruction (defaults to `0`).
    #
    # Returns the byte offset of the 4-byte `rel32` field for use with `patch_rel32`.
    def call_rel32(rel : Int32 = 0) : Int32
      emit(0xE8_u8)
      patch_pos = pos
      emit_i32(rel)
      patch_pos
    end

    # Emits `CALL r64` (indirect near call to the address held in `r`).
    #
    # - `r`: 64-bit register containing the target function pointer.
    def call_reg(r : UInt8) : Nil
      rex(false, b: r); emit(0xFF_u8); modrm(3_u8, 2_u8, r)
    end

    # Emits `RET` (near return, popping the return address from the stack into `RIP`).
    def ret : Nil
      emit(0xC3_u8)
    end

    # Patches a 32-bit PC-relative displacement at `patch_pos` so control transfers to `target_pos`.
    #
    # - `patch_pos`: Byte offset returned by `jmp_rel32`, `jcc_rel32`, or `call_rel32`.
    # - `target_pos`: Target byte offset recorded via `pos`.
    #
    # ```
    # alias X64 = Awsm::Runtime::JIT::X86_64Assembler
    #
    # asm = X64.new
    # skip = asm.jmp_rel32
    # asm.mov_imm32(X64::RAX, 1_u32)
    # asm.patch_rel32(skip, asm.pos)
    # asm.ret
    # ```
    def patch_rel32(patch_pos : Int32, target_pos : Int32) : Nil
      rel = (target_pos - (patch_pos + 4)).unsafe_as(UInt32)
      @code[patch_pos] = (rel & 0xFF_u32).to_u8
      @code[patch_pos + 1] = ((rel >> 8) & 0xFF_u32).to_u8
      @code[patch_pos + 2] = ((rel >> 16) & 0xFF_u32).to_u8
      @code[patch_pos + 3] = ((rel >> 24) & 0xFF_u32).to_u8
    end

    # Returns a zero-copy `Bytes` view over the emitted machine code.
    #
    # The returned slice is valid as long as no further bytes are emitted
    # (which could reallocate the backing `@code` array).
    #
    # ```
    # asm = Awsm::Runtime::JIT::X86_64Assembler.new
    # asm.ret
    # buf = Awsm::Runtime::JIT::ExecutableBuffer.new(asm.to_bytes)
    # ```
    def to_bytes : Bytes
      @code.to_unsafe.to_slice(@code.size)
    end
  end
end
