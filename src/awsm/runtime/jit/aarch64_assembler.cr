# Native JIT memory management and machine-code assemblers for AArch64 and x86_64.
#
# ```
# asm = Awsm::Runtime::JIT::AArch64Assembler.new
# asm.add_w(Awsm::Runtime::JIT::AArch64Assembler::X0, Awsm::Runtime::JIT::AArch64Assembler::X0, Awsm::Runtime::JIT::AArch64Assembler::X1)
# asm.ret
# ```
module Awsm::Runtime::JIT
  # Pure-Crystal AArch64 (ARM64) machine-code assembler.
  #
  # Emits 32-bit fixed-width ARM64 instructions into a growable `Array(UInt32)`
  # with support for forward and backward label patching via instruction indices.
  # Register arguments use the constants `X0`..`X28`, `FP`, `LR`, `SP`, `XZR` for
  # general-purpose registers and `D0`..`D15` for floating-point registers.
  #
  # ```
  # alias A64 = Awsm::Runtime::JIT::AArch64Assembler
  #
  # asm = A64.new
  # asm.add_w(A64::X0, A64::X0, A64::X1) # w0 = w0 + w1
  # asm.ret
  #
  # buf = Awsm::Runtime::JIT::ExecutableBuffer.from_words(asm.to_slice)
  # ```
  class AArch64Assembler
    # ARM64 condition codes used by conditional branch (`b_cond`), conditional set
    # (`cset_w`), and conditional select (`csel`) instructions.
    #
    # ```
    # alias A64 = Awsm::Runtime::JIT::AArch64Assembler
    #
    # asm = A64.new
    # asm.cmp_w(A64::X0, A64::X1)
    # asm.cset_w(A64::X0, A64::Cond::LT) # w0 = (w0 < w1) ? 1 : 0
    # asm.ret
    # ```
    enum Cond : UInt32
      EQ = 0x0 # ==
      NE = 0x1 # !=
      HS = 0x2 # unsigned >= (CS)
      LO = 0x3 # unsigned <  (CC)
      MI = 0x4 # minus / negative
      PL = 0x5 # plus / non-negative
      VS = 0x6 # overflow
      VC = 0x7 # no overflow
      HI = 0x8 # unsigned >
      LS = 0x9 # unsigned <=
      GE = 0xA # signed >=
      LT = 0xB # signed <
      GT = 0xC # signed >
      LE = 0xD # signed <=
      AL = 0xE # always
    end

    # Register constants (0..30 = X0..X30, 31 = SP or XZR depending on instruction)
    X0  =  0_u32
    X1  =  1_u32
    X2  =  2_u32
    X3  =  3_u32
    X4  =  4_u32
    X5  =  5_u32
    X6  =  6_u32
    X7  =  7_u32
    X8  =  8_u32
    X9  =  9_u32
    X10 = 10_u32
    X11 = 11_u32
    X12 = 12_u32
    X13 = 13_u32
    X14 = 14_u32
    X15 = 15_u32
    X16 = 16_u32
    X17 = 17_u32
    X19 = 19_u32
    X20 = 20_u32
    X21 = 21_u32
    X22 = 22_u32
    X23 = 23_u32
    X24 = 24_u32
    X25 = 25_u32
    X26 = 26_u32
    X27 = 27_u32
    X28 = 28_u32
    FP  = 29_u32 # X29
    LR  = 30_u32 # X30
    SP  = 31_u32
    XZR = 31_u32

    # Returns the backing array of emitted 32-bit AArch64 instruction words.
    getter code : Array(UInt32)

    # Creates a new `AArch64Assembler` with the given initial instruction buffer capacity.
    #
    # - `initial_capacity`: Number of 32-bit instructions to preallocate (defaults to 256).
    #
    # ```
    # asm = Awsm::Runtime::JIT::AArch64Assembler.new(initial_capacity: 512)
    # ```
    def initialize(initial_capacity : Int32 = 256)
      @code = Array(UInt32).new(initial_capacity)
    end

    # Returns the current emission offset in 32-bit instruction words (i.e. `@code.size`).
    #
    # Used to record branch targets and patch sites for `patch_b`, `patch_b_cond`,
    # `patch_cbz_w`, and `patch_cbnz_w`.
    def pos : Int32
      @code.size
    end

    # Appends a raw 32-bit AArch64 instruction word to the code buffer.
    #
    # - `inst`: Encoded 32-bit AArch64 machine instruction.
    @[AlwaysInline]
    def emit(inst : UInt32) : Nil
      @code << inst
    end

    # --- Moves & Immediates ---

    # Emits `MOV Xd, Xm` (encoded as `ORR Xd, XZR, Xm`), copying a 64-bit register.
    #
    # - `rd`: Destination 64-bit register.
    # - `rm`: Source 64-bit register.
    def mov(rd : UInt32, rm : UInt32) : Nil
      emit(0xAA0003E0_u32 | (rm << 16) | rd)
    end

    # Emits `MOV Wd, Wm` (encoded as `ORR Wd, WZR, Wm`), copying the low 32 bits
    # and zero-extending to 64 bits.
    #
    # - `rd`: Destination 32-bit register.
    # - `rm`: Source 32-bit register.
    def mov_w(rd : UInt32, rm : UInt32) : Nil
      emit(0x2A0003E0_u32 | (rm << 16) | rd)
    end

    # Emits `MOVZ Xd, #imm16, LSL #(shift * 16)`, zeroing `rd` and setting a 16-bit lane.
    #
    # - `rd`: Destination 64-bit register.
    # - `imm16`: 16-bit unsigned immediate value (low 16 bits used).
    # - `shift`: Lane index (`0..3`, representing bit shifts `0, 16, 32, 48`).
    def movz(rd : UInt32, imm16 : UInt32, shift : UInt32 = 0_u32) : Nil
      emit(0xD2800000_u32 | ((shift & 3_u32) << 21) | ((imm16 & 0xFFFF_u32) << 5) | rd)
    end

    # Emits `MOVK Xd, #imm16, LSL #(shift * 16)`, inserting a 16-bit lane into `rd`
    # while preserving all other bits.
    #
    # - `rd`: Destination 64-bit register.
    # - `imm16`: 16-bit unsigned immediate value (low 16 bits used).
    # - `shift`: Lane index (`0..3`, representing bit shifts `0, 16, 32, 48`).
    def movk(rd : UInt32, imm16 : UInt32, shift : UInt32) : Nil
      emit(0xF2800000_u32 | ((shift & 3_u32) << 21) | ((imm16 & 0xFFFF_u32) << 5) | rd)
    end

    # Loads an arbitrary 64-bit immediate into `rd` using 1 to 4 `MOVZ`/`MOVK` instructions.
    #
    # Zero upper 16-bit lanes are skipped for compact encoding.
    #
    # - `rd`: Destination 64-bit register.
    # - `val`: 64-bit immediate value to materialize.
    def mov_imm64(rd : UInt32, val : UInt64) : Nil
      movz(rd, (val & 0xFFFF_u64).to_u32, 0_u32)
      h1 = ((val >> 16) & 0xFFFF_u64).to_u32
      h2 = ((val >> 32) & 0xFFFF_u64).to_u32
      h3 = ((val >> 48) & 0xFFFF_u64).to_u32
      movk(rd, h1, 1_u32) if h1 != 0
      movk(rd, h2, 2_u32) if h2 != 0
      movk(rd, h3, 3_u32) if h3 != 0
    end

    # Loads a 32-bit immediate into `rd` (zero-extended to 64 bits) using 1 or 2
    # `MOVZ`/`MOVK` instructions.
    #
    # - `rd`: Destination register.
    # - `val`: 32-bit immediate value to materialize.
    def mov_imm32(rd : UInt32, val : UInt32) : Nil
      movz(rd, val & 0xFFFF_u32, 0_u32)
      hi = (val >> 16) & 0xFFFF_u32
      movk(rd, hi, 1_u32) if hi != 0
    end

    # --- 32-bit ALU (Wd, Wn, Wm) ---

    # Emits `ADD Wd, Wn, Wm` (32-bit register addition, zero-extended to 64 bits).
    #
    # - `rd`: Destination register.
    # - `rn`: First operand register.
    # - `rm`: Second operand register.
    def add_w(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x0B000000_u32 | (rm << 16) | (rn << 5) | rd)
    end

    # Emits `ADD Wd, Wn, #imm12` (32-bit addition with unsigned 12-bit immediate).
    #
    # - `rd`: Destination register.
    # - `rn`: Source operand register.
    # - `imm12`: Unsigned 12-bit immediate (`0..4095`, masked to 12 bits).
    def add_w_imm(rd : UInt32, rn : UInt32, imm12 : UInt32) : Nil
      emit(0x11000000_u32 | ((imm12 & 0xFFF_u32) << 10) | (rn << 5) | rd)
    end

    # Emits `SUB Wd, Wn, Wm` (`Wd = Wn - Wm`, 32-bit subtraction).
    #
    # - `rd`: Destination register.
    # - `rn`: Minuend register.
    # - `rm`: Subtrahend register.
    def sub_w(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x4B000000_u32 | (rm << 16) | (rn << 5) | rd)
    end

    # Emits `SUB Wd, Wn, #imm12` (32-bit subtraction with unsigned 12-bit immediate).
    #
    # - `rd`: Destination register.
    # - `rn`: Minuend register.
    # - `imm12`: Unsigned 12-bit immediate (`0..4095`, masked to 12 bits).
    def sub_w_imm(rd : UInt32, rn : UInt32, imm12 : UInt32) : Nil
      emit(0x51000000_u32 | ((imm12 & 0xFFF_u32) << 10) | (rn << 5) | rd)
    end

    # Emits `MUL Wd, Wn, Wm` (32-bit low-word multiplication).
    #
    # - `rd`: Destination register.
    # - `rn`: First factor register.
    # - `rm`: Second factor register.
    def mul_w(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x1B007C00_u32 | (rm << 16) | (rn << 5) | rd)
    end

    # Emits `SDIV Wd, Wn, Wm` (32-bit signed integer division).
    #
    # Note: On AArch64, division by zero yields `0` without trapping; callers requiring
    # trap semantics (e.g. WebAssembly) must guard for zero and `INT32_MIN / -1`.
    #
    # - `rd`: Destination quotient register.
    # - `rn`: Dividend register.
    # - `rm`: Divisor register.
    def sdiv_w(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x1AC00C00_u32 | (rm << 16) | (rn << 5) | rd)
    end

    # Emits `UDIV Wd, Wn, Wm` (32-bit unsigned integer division).
    #
    # Note: On AArch64, division by zero yields `0` without trapping.
    #
    # - `rd`: Destination quotient register.
    # - `rn`: Dividend register.
    # - `rm`: Divisor register.
    def udiv_w(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x1AC00800_u32 | (rm << 16) | (rn << 5) | rd)
    end

    # Emits `MSUB Wd, Wn, Wm, Wa` (`Wd = Wa - Wn * Wm`), commonly used after
    # `sdiv_w`/`udiv_w` to compute 32-bit integer remainders.
    #
    # - `rd`: Destination register.
    # - `rn`: First multiplicand register (e.g. quotient).
    # - `rm`: Second multiplicand register (e.g. divisor).
    # - `ra`: Minuend register (e.g. original dividend).
    def msub_w(rd : UInt32, rn : UInt32, rm : UInt32, ra : UInt32) : Nil
      emit(0x1B008000_u32 | (rm << 16) | (ra << 10) | (rn << 5) | rd)
    end

    # Emits `AND Wd, Wn, Wm` (32-bit bitwise AND).
    #
    # - `rd`: Destination register.
    # - `rn`: First operand register.
    # - `rm`: Second operand register.
    def and_w(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x0A000000_u32 | (rm << 16) | (rn << 5) | rd)
    end

    # Emits `ORR Wd, Wn, Wm` (32-bit bitwise OR).
    #
    # - `rd`: Destination register.
    # - `rn`: First operand register.
    # - `rm`: Second operand register.
    def orr_w(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x2A000000_u32 | (rm << 16) | (rn << 5) | rd)
    end

    # Emits `EOR Wd, Wn, Wm` (32-bit bitwise XOR).
    #
    # - `rd`: Destination register.
    # - `rn`: First operand register.
    # - `rm`: Second operand register.
    def eor_w(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x4A000000_u32 | (rm << 16) | (rn << 5) | rd)
    end

    # Emits `LSLV Wd, Wn, Wm` (32-bit logical shift left by register amount modulo 32).
    #
    # - `rd`: Destination register.
    # - `rn`: Value register to shift.
    # - `rm`: Shift count register (low 5 bits used).
    def lslv_w(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x1AC02000_u32 | (rm << 16) | (rn << 5) | rd)
    end

    # Emits `LSL Wd, Wn, #shift` (32-bit logical shift left by immediate `0..31`).
    #
    # Encoded as `MOV Wd, Wn` when `shift & 31 == 0`, otherwise via
    # `UBFM Wd, Wn, #(32 - shift), #(31 - shift)`.
    #
    # - `rd`: Destination register.
    # - `rn`: Value register to shift.
    # - `shift`: Shift amount (masked to `0..31`).
    def lsl_w_imm(rd : UInt32, rn : UInt32, shift : UInt32) : Nil
      s = shift & 31_u32
      if s == 0
        mov_w(rd, rn)
      else
        immr = (32_u32 - s) & 31_u32
        imms = 31_u32 - s
        emit(0x53000000_u32 | (immr << 16) | (imms << 10) | (rn << 5) | rd)
      end
    end

    # Emits `LSRV Wd, Wn, Wm` (32-bit logical shift right by register amount modulo 32).
    #
    # - `rd`: Destination register.
    # - `rn`: Value register to shift.
    # - `rm`: Shift count register (low 5 bits used).
    def lsrv_w(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x1AC02400_u32 | (rm << 16) | (rn << 5) | rd)
    end

    # Emits `ASRV Wd, Wn, Wm` (32-bit arithmetic shift right by register amount modulo 32).
    #
    # - `rd`: Destination register.
    # - `rn`: Value register to shift.
    # - `rm`: Shift count register (low 5 bits used).
    def asrv_w(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x1AC02800_u32 | (rm << 16) | (rn << 5) | rd)
    end

    # Emits `RORV Wd, Wn, Wm` (32-bit rotate right by register amount modulo 32).
    #
    # - `rd`: Destination register.
    # - `rn`: Value register to rotate.
    # - `rm`: Rotate count register (low 5 bits used).
    def rorv_w(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x1AC02C00_u32 | (rm << 16) | (rn << 5) | rd)
    end

    # Emits `CLZ Wd, Wn` (count leading zero bits in a 32-bit register).
    #
    # - `rd`: Destination register receiving count (`0..32`).
    # - `rn`: Source 32-bit register.
    def clz_w(rd : UInt32, rn : UInt32) : Nil
      emit(0x5AC01000_u32 | (rn << 5) | rd)
    end

    # Emits `RBIT Wd, Wn` (reverse bit order of a 32-bit register).
    #
    # - `rd`: Destination register.
    # - `rn`: Source 32-bit register.
    def rbit_w(rd : UInt32, rn : UInt32) : Nil
      emit(0x5AC00000_u32 | (rn << 5) | rd)
    end

    # Emits `NEG Wd, Wm` (`SUB Wd, WZR, Wm`, 32-bit two's-complement negation).
    #
    # - `rd`: Destination register.
    # - `rm`: Source 32-bit register.
    def neg_w(rd : UInt32, rm : UInt32) : Nil
      emit(0x4B0003E0_u32 | (rm << 16) | rd)
    end

    # Emits `SXTB Wd, Wn` (sign-extend low 8 bits of `Wn` to 32 bits).
    #
    # - `rd`: Destination register.
    # - `rn`: Source register.
    def sxtb_w(rd : UInt32, rn : UInt32) : Nil
      emit(0x13001C00_u32 | (rn << 5) | rd)
    end

    # Emits `SXTH Wd, Wn` (sign-extend low 16 bits of `Wn` to 32 bits).
    #
    # - `rd`: Destination register.
    # - `rn`: Source register.
    def sxth_w(rd : UInt32, rn : UInt32) : Nil
      emit(0x13003C00_u32 | (rn << 5) | rd)
    end

    # Emits `CMP Wn, Wm` (`SUBS WZR, Wn, Wm`), setting NZCV condition flags from `Wn - Wm`.
    #
    # - `rn`: Left-hand operand register.
    # - `rm`: Right-hand operand register.
    def cmp_w(rn : UInt32, rm : UInt32) : Nil
      emit(0x6B00001F_u32 | (rm << 16) | (rn << 5))
    end

    # Emits `CMP Wn, #imm12` (`SUBS WZR, Wn, #imm12`), setting NZCV flags from `Wn - imm12`.
    #
    # - `rn`: Left-hand operand register.
    # - `imm12`: Unsigned 12-bit immediate (`0..4095`, masked to 12 bits).
    def cmp_w_imm(rn : UInt32, imm12 : UInt32) : Nil
      emit(0x7100001F_u32 | ((imm12 & 0xFFF_u32) << 10) | (rn << 5))
    end

    # --- 64-bit ALU (Xd, Xn, Xm) ---

    # Emits `ADD Xd, Xn, Xm` (64-bit register addition).
    #
    # - `rd`: Destination register.
    # - `rn`: First operand register.
    # - `rm`: Second operand register.
    def add(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x8B000000_u32 | (rm << 16) | (rn << 5) | rd)
    end

    # Emits `ADD Xd, Xn, #imm12` (64-bit addition with unsigned 12-bit immediate; supports `SP`).
    #
    # - `rd`: Destination register.
    # - `rn`: Source register.
    # - `imm12`: Unsigned 12-bit immediate (`0..4095`, masked to 12 bits).
    def add_imm(rd : UInt32, rn : UInt32, imm12 : UInt32) : Nil
      emit(0x91000000_u32 | ((imm12 & 0xFFF_u32) << 10) | (rn << 5) | rd)
    end

    # Emits `SUB Xd, Xn, Xm` (`Xd = Xn - Xm`, 64-bit subtraction).
    #
    # - `rd`: Destination register.
    # - `rn`: Minuend register.
    # - `rm`: Subtrahend register.
    def sub(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0xCB000000_u32 | (rm << 16) | (rn << 5) | rd)
    end

    # Emits `SUB Xd, Xn, #imm12` (64-bit subtraction with unsigned 12-bit immediate; supports `SP`).
    #
    # - `rd`: Destination register.
    # - `rn`: Minuend register.
    # - `imm12`: Unsigned 12-bit immediate (`0..4095`, masked to 12 bits).
    def sub_imm(rd : UInt32, rn : UInt32, imm12 : UInt32) : Nil
      emit(0xD1000000_u32 | ((imm12 & 0xFFF_u32) << 10) | (rn << 5) | rd)
    end

    # Emits `SUBS Xd, Xn, #imm12` (64-bit immediate subtraction that also updates NZCV flags).
    #
    # - `rd`: Destination register (`XZR` discards the result).
    # - `rn`: Minuend register.
    # - `imm12`: Unsigned 12-bit immediate (`0..4095`, masked to 12 bits).
    def subs_imm(rd : UInt32, rn : UInt32, imm12 : UInt32) : Nil
      emit(0xF1000000_u32 | ((imm12 & 0xFFF_u32) << 10) | (rn << 5) | rd)
    end

    # Emits `MUL Xd, Xn, Xm` (64-bit low-word multiplication).
    #
    # - `rd`: Destination register.
    # - `rn`: First factor register.
    # - `rm`: Second factor register.
    def mul(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x9B007C00_u32 | (rm << 16) | (rn << 5) | rd)
    end

    # Emits `SDIV Xd, Xn, Xm` (64-bit signed integer division).
    #
    # Note: On AArch64, division by zero yields `0` without trapping; callers requiring
    # trap semantics must guard for zero and `INT64_MIN / -1`.
    #
    # - `rd`: Destination quotient register.
    # - `rn`: Dividend register.
    # - `rm`: Divisor register.
    def sdiv(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x9AC00C00_u32 | (rm << 16) | (rn << 5) | rd)
    end

    # Emits `UDIV Xd, Xn, Xm` (64-bit unsigned integer division).
    #
    # Note: On AArch64, division by zero yields `0` without trapping.
    #
    # - `rd`: Destination quotient register.
    # - `rn`: Dividend register.
    # - `rm`: Divisor register.
    def udiv(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x9AC00800_u32 | (rm << 16) | (rn << 5) | rd)
    end

    # Emits `MSUB Xd, Xn, Xm, Xa` (`Xd = Xa - Xn * Xm`), used to compute 64-bit remainders.
    #
    # - `rd`: Destination register.
    # - `rn`: First multiplicand register.
    # - `rm`: Second multiplicand register.
    # - `ra`: Minuend register.
    def msub(rd : UInt32, rn : UInt32, rm : UInt32, ra : UInt32) : Nil
      emit(0x9B008000_u32 | (rm << 16) | (ra << 10) | (rn << 5) | rd)
    end

    # Emits `AND Xd, Xn, Xm` (64-bit bitwise AND).
    #
    # - `rd`: Destination register.
    # - `rn`: First operand register.
    # - `rm`: Second operand register.
    def and_x(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x8A000000_u32 | (rm << 16) | (rn << 5) | rd)
    end

    # Emits `ORR Xd, Xn, Xm` (64-bit bitwise OR).
    #
    # - `rd`: Destination register.
    # - `rn`: First operand register.
    # - `rm`: Second operand register.
    def orr_x(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0xAA000000_u32 | (rm << 16) | (rn << 5) | rd)
    end

    # Emits `EOR Xd, Xn, Xm` (64-bit bitwise XOR).
    #
    # - `rd`: Destination register.
    # - `rn`: First operand register.
    # - `rm`: Second operand register.
    def eor_x(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0xCA000000_u32 | (rm << 16) | (rn << 5) | rd)
    end

    # Emits `LSLV Xd, Xn, Xm` (64-bit logical shift left by register amount modulo 64).
    #
    # - `rd`: Destination register.
    # - `rn`: Value register to shift.
    # - `rm`: Shift count register (low 6 bits used).
    def lslv(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x9AC02000_u32 | (rm << 16) | (rn << 5) | rd)
    end

    # Emits `LSRV Xd, Xn, Xm` (64-bit logical shift right by register amount modulo 64).
    #
    # - `rd`: Destination register.
    # - `rn`: Value register to shift.
    # - `rm`: Shift count register (low 6 bits used).
    def lsrv(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x9AC02400_u32 | (rm << 16) | (rn << 5) | rd)
    end

    # Emits `ASRV Xd, Xn, Xm` (64-bit arithmetic shift right by register amount modulo 64).
    #
    # - `rd`: Destination register.
    # - `rn`: Value register to shift.
    # - `rm`: Shift count register (low 6 bits used).
    def asrv(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x9AC02800_u32 | (rm << 16) | (rn << 5) | rd)
    end

    # Emits `RORV Xd, Xn, Xm` (64-bit rotate right by register amount modulo 64).
    #
    # - `rd`: Destination register.
    # - `rn`: Value register to rotate.
    # - `rm`: Rotate count register (low 6 bits used).
    def rorv(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x9AC02C00_u32 | (rm << 16) | (rn << 5) | rd)
    end

    # Emits `CMP Xn, Xm` (`SUBS XZR, Xn, Xm`), setting NZCV condition flags from `Xn - Xm`.
    #
    # - `rn`: Left-hand operand register.
    # - `rm`: Right-hand operand register.
    def cmp(rn : UInt32, rm : UInt32) : Nil
      emit(0xEB00001F_u32 | (rm << 16) | (rn << 5))
    end

    # Emits `CMP Xn, #imm12` (`SUBS XZR, Xn, #imm12`), setting NZCV flags from `Xn - imm12`.
    #
    # - `rn`: Left-hand operand register.
    # - `imm12`: Unsigned 12-bit immediate (`0..4095`, masked to 12 bits).
    def cmp_imm(rn : UInt32, imm12 : UInt32) : Nil
      emit(0xF100001F_u32 | ((imm12 & 0xFFF_u32) << 10) | (rn << 5))
    end

    # Emits `CSET Wd, cond` (encoded as `CSINC Wd, WZR, WZR, invert(cond)`), setting
    # `Wd` to `1` if `cond` holds in NZCV and `0` otherwise.
    #
    # - `rd`: Destination 32-bit register.
    # - `cond`: Condition code to evaluate.
    def cset_w(rd : UInt32, cond : Cond) : Nil
      inv = cond.value ^ 1_u32
      emit(0x1A9F07E0_u32 | (inv << 12) | rd)
    end

    # Emits `CSEL Xd, Xn, Xm, cond`, selecting `Xn` if `cond` holds and `Xm` otherwise.
    #
    # - `rd`: Destination 64-bit register.
    # - `rn`: Register selected when `cond` is true.
    # - `rm`: Register selected when `cond` is false.
    # - `cond`: Condition code to evaluate.
    def csel(rd : UInt32, rn : UInt32, rm : UInt32, cond : Cond) : Nil
      emit(0x9A800000_u32 | (rm << 16) | (cond.value << 12) | (rn << 5) | rd)
    end

    # Emits `SXTW Xd, Wn` (`SBFM Xd, Xn, #0, #31`), sign-extending a 32-bit value to 64 bits.
    #
    # - `rd`: Destination 64-bit register.
    # - `rn`: Source register (low 32 bits sign-extended).
    def sxtw(rd : UInt32, rn : UInt32) : Nil
      emit(0x93407C00_u32 | (rn << 5) | rd)
    end

    # Emits `SXTB Xd, Wn` (sign-extend low 8 bits of `Wn` to 64 bits).
    #
    # - `rd`: Destination 64-bit register.
    # - `rn`: Source register.
    def sxtb_x(rd : UInt32, rn : UInt32) : Nil
      emit(0x93401C00_u32 | (rn << 5) | rd)
    end

    # Emits `SXTH Xd, Wn` (sign-extend low 16 bits of `Wn` to 64 bits).
    #
    # - `rd`: Destination 64-bit register.
    # - `rn`: Source register.
    def sxth_x(rd : UInt32, rn : UInt32) : Nil
      emit(0x93403C00_u32 | (rn << 5) | rd)
    end

    # Emits `CLZ Xd, Xn` (count leading zero bits in a 64-bit register).
    #
    # - `rd`: Destination register receiving count (`0..64`).
    # - `rn`: Source 64-bit register.
    def clz_x(rd : UInt32, rn : UInt32) : Nil
      emit(0xDAC01000_u32 | (rn << 5) | rd)
    end

    # Emits `RBIT Xd, Xn` (reverse bit order of a 64-bit register).
    #
    # - `rd`: Destination 64-bit register.
    # - `rn`: Source 64-bit register.
    def rbit_x(rd : UInt32, rn : UInt32) : Nil
      emit(0xDAC00000_u32 | (rn << 5) | rd)
    end

    # Emits `NEG Xd, Xm` (`SUB Xd, XZR, Xm`, 64-bit two's-complement negation).
    #
    # - `rd`: Destination 64-bit register.
    # - `rm`: Source 64-bit register.
    def neg_x(rd : UInt32, rm : UInt32) : Nil
      emit(0xCB0003E0_u32 | (rm << 16) | rd)
    end

    # Emits `LSR Xd, Xn, #shift` via `UBFM Xd, Xn, #shift, #63` (64-bit logical shift right).
    #
    # - `rd`: Destination 64-bit register.
    # - `rn`: Source 64-bit register.
    # - `shift`: Shift amount (`1..63`, masked to 6 bits).
    def lsr_imm(rd : UInt32, rn : UInt32, shift : UInt32) : Nil
      emit(0xD340FC00_u32 | ((shift & 63_u32) << 16) | (rn << 5) | rd)
    end

    # --- Loads & Stores (unsigned scaled offset) ---

    # Emits `LDR Xt, [Xn, #byte_offset]` (64-bit load with unsigned scaled offset).
    #
    # - `rt`: Destination 64-bit register.
    # - `rn`: Base address register.
    # - `byte_offset`: Non-negative multiple of 8 in `0..32760`.
    def ldr(rt : UInt32, rn : UInt32, byte_offset : Int32 = 0) : Nil
      imm12 = (byte_offset // 8).to_u32
      emit(0xF9400000_u32 | ((imm12 & 0xFFF_u32) << 10) | (rn << 5) | rt)
    end

    # Emits `STR Xt, [Xn, #byte_offset]` (64-bit store with unsigned scaled offset).
    #
    # - `rt`: Source 64-bit register.
    # - `rn`: Base address register.
    # - `byte_offset`: Non-negative multiple of 8 in `0..32760`.
    def str(rt : UInt32, rn : UInt32, byte_offset : Int32 = 0) : Nil
      imm12 = (byte_offset // 8).to_u32
      emit(0xF9000000_u32 | ((imm12 & 0xFFF_u32) << 10) | (rn << 5) | rt)
    end

    # Emits `LDR Wt, [Xn, #byte_offset]` (32-bit zero-extending load with unsigned scaled offset).
    #
    # - `rt`: Destination 32-bit register.
    # - `rn`: Base address register.
    # - `byte_offset`: Non-negative multiple of 4 in `0..16380`.
    def ldr_w(rt : UInt32, rn : UInt32, byte_offset : Int32 = 0) : Nil
      imm12 = (byte_offset // 4).to_u32
      emit(0xB9400000_u32 | ((imm12 & 0xFFF_u32) << 10) | (rn << 5) | rt)
    end

    # Emits `STR Wt, [Xn, #byte_offset]` (32-bit store with unsigned scaled offset).
    #
    # - `rt`: Source 32-bit register.
    # - `rn`: Base address register.
    # - `byte_offset`: Non-negative multiple of 4 in `0..16380`.
    def str_w(rt : UInt32, rn : UInt32, byte_offset : Int32 = 0) : Nil
      imm12 = (byte_offset // 4).to_u32
      emit(0xB9000000_u32 | ((imm12 & 0xFFF_u32) << 10) | (rn << 5) | rt)
    end

    # Emits `LDR Wt, [Xn, Xm]` (32-bit zero-extending load with unscaled 64-bit register offset).
    #
    # - `rt`: Destination 32-bit register.
    # - `rn`: Base address register.
    # - `rm`: Byte offset register.
    def ldr_w_reg(rt : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0xB8606800_u32 | (rm << 16) | (rn << 5) | rt)
    end

    # Emits `STR Wt, [Xn, Xm]` (32-bit store with unscaled 64-bit register offset).
    #
    # - `rt`: Source 32-bit register.
    # - `rn`: Base address register.
    # - `rm`: Byte offset register.
    def str_w_reg(rt : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0xB8206800_u32 | (rm << 16) | (rn << 5) | rt)
    end

    # Emits `LDR Xt, [Xn, Xm]` (64-bit load with unscaled 64-bit register offset).
    #
    # - `rt`: Destination 64-bit register.
    # - `rn`: Base address register.
    # - `rm`: Byte offset register.
    def ldr_reg(rt : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0xF8606800_u32 | (rm << 16) | (rn << 5) | rt)
    end

    # Emits `STR Xt, [Xn, Xm]` (64-bit store with unscaled 64-bit register offset).
    #
    # - `rt`: Source 64-bit register.
    # - `rn`: Base address register.
    # - `rm`: Byte offset register.
    def str_reg(rt : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0xF8206800_u32 | (rm << 16) | (rn << 5) | rt)
    end

    # Emits `LDRB Wt, [Xn, Xm]` (unsigned 8-bit load zero-extended to 32/64 bits).
    #
    # - `rt`: Destination register.
    # - `rn`: Base address register.
    # - `rm`: Byte offset register.
    def ldrb_reg(rt : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x38606800_u32 | (rm << 16) | (rn << 5) | rt)
    end

    # Emits `STRB Wt, [Xn, Xm]` (store low 8 bits with unscaled register offset).
    #
    # - `rt`: Source register.
    # - `rn`: Base address register.
    # - `rm`: Byte offset register.
    def strb_reg(rt : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x38206800_u32 | (rm << 16) | (rn << 5) | rt)
    end

    # Emits `LDRSB Wt, [Xn, Xm]` (signed 8-bit load sign-extended to 32 bits).
    #
    # - `rt`: Destination 32-bit register.
    # - `rn`: Base address register.
    # - `rm`: Byte offset register.
    def ldrsb_w_reg(rt : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x38E06800_u32 | (rm << 16) | (rn << 5) | rt)
    end

    # Emits `LDRSB Xt, [Xn, Xm]` (signed 8-bit load sign-extended to 64 bits).
    #
    # - `rt`: Destination 64-bit register.
    # - `rn`: Base address register.
    # - `rm`: Byte offset register.
    def ldrsb_reg(rt : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x38A06800_u32 | (rm << 16) | (rn << 5) | rt)
    end

    # Emits `LDRH Wt, [Xn, Xm]` (unsigned 16-bit load zero-extended to 32/64 bits).
    #
    # - `rt`: Destination register.
    # - `rn`: Base address register.
    # - `rm`: Byte offset register.
    def ldrh_reg(rt : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x78606800_u32 | (rm << 16) | (rn << 5) | rt)
    end

    # Emits `LDRSH Wt, [Xn, Xm]` (signed 16-bit load sign-extended to 32 bits).
    #
    # - `rt`: Destination 32-bit register.
    # - `rn`: Base address register.
    # - `rm`: Byte offset register.
    def ldrsh_w_reg(rt : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x78E06800_u32 | (rm << 16) | (rn << 5) | rt)
    end

    # Emits `LDRSH Xt, [Xn, Xm]` (signed 16-bit load sign-extended to 64 bits).
    #
    # - `rt`: Destination 64-bit register.
    # - `rn`: Base address register.
    # - `rm`: Byte offset register.
    def ldrsh_reg(rt : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x78A06800_u32 | (rm << 16) | (rn << 5) | rt)
    end

    # Emits `LDRSW Xt, [Xn, Xm]` (signed 32-bit load sign-extended to 64 bits).
    #
    # - `rt`: Destination 64-bit register.
    # - `rn`: Base address register.
    # - `rm`: Byte offset register.
    def ldrsw_reg(rt : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0xB8A06800_u32 | (rm << 16) | (rn << 5) | rt)
    end

    # Emits `STRH Wt, [Xn, Xm]` (store low 16 bits with unscaled register offset).
    #
    # - `rt`: Source register.
    # - `rn`: Base address register.
    # - `rm`: Byte offset register.
    def strh_reg(rt : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x78206800_u32 | (rm << 16) | (rn << 5) | rt)
    end

    # --- Scalar Floating-Point (Double-Precision D0..D31) ---

    D0  =  0_u32
    D1  =  1_u32
    D2  =  2_u32
    D3  =  3_u32
    D8  =  8_u32
    D9  =  9_u32
    D10 = 10_u32
    D11 = 11_u32
    D12 = 12_u32
    D13 = 13_u32
    D14 = 14_u32
    D15 = 15_u32

    # Emits `FMOV Dd, Dn` (double-precision floating-point register-to-register move).
    #
    # - `dd`: Destination `D` register.
    # - `dn`: Source `D` register.
    def fmov_d(dd : UInt32, dn : UInt32) : Nil
      emit(0x1E604000_u32 | (dn << 5) | dd)
    end

    # Emits `LDR Dt, [Xn, #byte_offset]` (64-bit FP load with unsigned scaled offset).
    #
    # - `dt`: Destination `D` register.
    # - `rn`: Base address register.
    # - `byte_offset`: Non-negative multiple of 8 in `0..32760`.
    def ldr_d(dt : UInt32, rn : UInt32, byte_offset : Int32 = 0) : Nil
      imm12 = (byte_offset // 8).to_u32
      emit(0xFD400000_u32 | ((imm12 & 0xFFF_u32) << 10) | (rn << 5) | dt)
    end

    # Emits `STR Dt, [Xn, #byte_offset]` (64-bit FP store with unsigned scaled offset).
    #
    # - `dt`: Source `D` register.
    # - `rn`: Base address register.
    # - `byte_offset`: Non-negative multiple of 8 in `0..32760`.
    def str_d(dt : UInt32, rn : UInt32, byte_offset : Int32 = 0) : Nil
      imm12 = (byte_offset // 8).to_u32
      emit(0xFD000000_u32 | ((imm12 & 0xFFF_u32) << 10) | (rn << 5) | dt)
    end

    # Emits `LDR Dt, [Xn, #simm9]!` (pre-indexed 64-bit FP load, e.g. stack pop).
    #
    # Updates `rn` by `simm9` before loading into `dt`.
    #
    # - `dt`: Destination `D` register.
    # - `rn`: Base address register (updated in place).
    # - `simm9`: Signed 9-bit byte offset (`-256..255`).
    def ldr_d_pre(dt : UInt32, rn : UInt32, simm9 : Int32) : Nil
      emit(0xFC400C00_u32 | ((simm9.to_u32! & 0x1FF_u32) << 12) | (rn << 5) | dt)
    end

    # Emits `STR Dt, [Xn], #simm9` (post-indexed 64-bit FP store, e.g. stack push).
    #
    # Stores `dt` at `[rn]` and then increments `rn` by `simm9`.
    #
    # - `dt`: Source `D` register.
    # - `rn`: Base address register (updated in place).
    # - `simm9`: Signed 9-bit byte offset (`-256..255`).
    def str_d_post(dt : UInt32, rn : UInt32, simm9 : Int32) : Nil
      emit(0xFC000400_u32 | ((simm9.to_u32! & 0x1FF_u32) << 12) | (rn << 5) | dt)
    end

    # Emits `STP Dt1, Dt2, [Xn, #byte_offset]!` (pre-indexed pair store of two `D` registers).
    #
    # - `dt1`: First source `D` register.
    # - `dt2`: Second source `D` register.
    # - `rn`: Base address register (updated in place).
    # - `byte_offset`: Signed multiple of 8 in `-512..504`.
    def stp_d_pre(dt1 : UInt32, dt2 : UInt32, rn : UInt32, byte_offset : Int32) : Nil
      imm7 = ((byte_offset // 8).to_u32! & 0x7F_u32)
      emit(0x6D800000_u32 | (imm7 << 15) | (dt2 << 10) | (rn << 5) | dt1)
    end

    # Emits `LDP Dt1, Dt2, [Xn], #byte_offset` (post-indexed pair load of two `D` registers).
    #
    # - `dt1`: First destination `D` register.
    # - `dt2`: Second destination `D` register.
    # - `rn`: Base address register (updated in place).
    # - `byte_offset`: Signed multiple of 8 in `-512..504`.
    def ldp_d_post(dt1 : UInt32, dt2 : UInt32, rn : UInt32, byte_offset : Int32) : Nil
      imm7 = ((byte_offset // 8).to_u32! & 0x7F_u32)
      emit(0x6CC00000_u32 | (imm7 << 15) | (dt2 << 10) | (rn << 5) | dt1)
    end

    # Emits `STP Dt1, Dt2, [Xn, #byte_offset]` (signed-offset pair store of two `D` registers).
    #
    # - `dt1`: First source `D` register.
    # - `dt2`: Second source `D` register.
    # - `rn`: Base address register.
    # - `byte_offset`: Signed multiple of 8 in `-512..504`.
    def stp_d(dt1 : UInt32, dt2 : UInt32, rn : UInt32, byte_offset : Int32) : Nil
      imm7 = ((byte_offset // 8).to_u32! & 0x7F_u32)
      emit(0x6D000000_u32 | (imm7 << 15) | (dt2 << 10) | (rn << 5) | dt1)
    end

    # Emits `LDP Dt1, Dt2, [Xn, #byte_offset]` (signed-offset pair load of two `D` registers).
    #
    # - `dt1`: First destination `D` register.
    # - `dt2`: Second destination `D` register.
    # - `rn`: Base address register.
    # - `byte_offset`: Signed multiple of 8 in `-512..504`.
    def ldp_d(dt1 : UInt32, dt2 : UInt32, rn : UInt32, byte_offset : Int32) : Nil
      imm7 = ((byte_offset // 8).to_u32! & 0x7F_u32)
      emit(0x6D400000_u32 | (imm7 << 15) | (dt2 << 10) | (rn << 5) | dt1)
    end

    # Emits `FMOV Dd, Xn`, bit-casting a 64-bit general-purpose register into a `D` register.
    #
    # - `dd`: Destination `D` register.
    # - `xn`: Source 64-bit general-purpose register.
    def fmov_d_from_x(dd : UInt32, xn : UInt32) : Nil
      emit(0x9E670000_u32 | (xn << 5) | dd)
    end

    # Emits `FMOV Xd, Dn`, bit-casting a `D` register into a 64-bit general-purpose register.
    #
    # - `xd`: Destination 64-bit general-purpose register.
    # - `dn`: Source `D` register.
    def fmov_x_from_d(xd : UInt32, dn : UInt32) : Nil
      emit(0x9E660000_u32 | (dn << 5) | xd)
    end

    # Emits `FADD Dd, Dn, Dm` (IEEE-754 double-precision addition).
    #
    # - `dd`: Destination `D` register.
    # - `dn`: First operand `D` register.
    # - `dm`: Second operand `D` register.
    def fadd_d(dd : UInt32, dn : UInt32, dm : UInt32) : Nil
      emit(0x1E602800_u32 | (dm << 16) | (dn << 5) | dd)
    end

    # Emits `FSUB Dd, Dn, Dm` (IEEE-754 double-precision subtraction, `Dd = Dn - Dm`).
    #
    # - `dd`: Destination `D` register.
    # - `dn`: Minuend `D` register.
    # - `dm`: Subtrahend `D` register.
    def fsub_d(dd : UInt32, dn : UInt32, dm : UInt32) : Nil
      emit(0x1E603800_u32 | (dm << 16) | (dn << 5) | dd)
    end

    # Emits `FMUL Dd, Dn, Dm` (IEEE-754 double-precision multiplication).
    #
    # - `dd`: Destination `D` register.
    # - `dn`: First factor `D` register.
    # - `dm`: Second factor `D` register.
    def fmul_d(dd : UInt32, dn : UInt32, dm : UInt32) : Nil
      emit(0x1E600800_u32 | (dm << 16) | (dn << 5) | dd)
    end

    # Emits `FDIV Dd, Dn, Dm` (IEEE-754 double-precision division, `Dd = Dn / Dm`).
    #
    # - `dd`: Destination `D` register.
    # - `dn`: Dividend `D` register.
    # - `dm`: Divisor `D` register.
    def fdiv_d(dd : UInt32, dn : UInt32, dm : UInt32) : Nil
      emit(0x1E601800_u32 | (dm << 16) | (dn << 5) | dd)
    end

    # Emits `FCMP Dn, Dm`, comparing two double-precision values and setting NZCV flags.
    #
    # Unordered (NaN) comparisons set `N=0, Z=0, C=1, V=1`.
    #
    # - `dn`: Left-hand `D` register.
    # - `dm`: Right-hand `D` register.
    def fcmp_d(dn : UInt32, dm : UInt32) : Nil
      emit(0x1E602000_u32 | (dm << 16) | (dn << 5))
    end

    # Emits `SCVTF Dd, Wn` (convert signed 32-bit integer to double-precision float).
    #
    # - `dd`: Destination `D` register.
    # - `wn`: Source 32-bit integer register.
    def scvtf_d_w(dd : UInt32, wn : UInt32) : Nil
      emit(0x1E620000_u32 | (wn << 5) | dd)
    end

    # Emits `UCVTF Dd, Wn` (convert unsigned 32-bit integer to double-precision float).
    #
    # - `dd`: Destination `D` register.
    # - `wn`: Source 32-bit integer register.
    def ucvtf_d_w(dd : UInt32, wn : UInt32) : Nil
      emit(0x1E630000_u32 | (wn << 5) | dd)
    end

    # Emits `SCVTF Dd, Xn` (convert signed 64-bit integer to double-precision float).
    #
    # - `dd`: Destination `D` register.
    # - `xn`: Source 64-bit integer register.
    def scvtf_d_x(dd : UInt32, xn : UInt32) : Nil
      emit(0x9E620000_u32 | (xn << 5) | dd)
    end

    # Emits `UCVTF Dd, Xn` (convert unsigned 64-bit integer to double-precision float).
    #
    # - `dd`: Destination `D` register.
    # - `xn`: Source 64-bit integer register.
    def ucvtf_d_x(dd : UInt32, xn : UInt32) : Nil
      emit(0x9E630000_u32 | (xn << 5) | dd)
    end

    # --- Scalar Single-Precision FP (S0..S31) ---

    # Emits `FMOV Sd, Wn`, bit-casting a 32-bit general-purpose register into an `S` register.
    #
    # - `sd`: Destination `S` register.
    # - `wn`: Source 32-bit general-purpose register.
    def fmov_s_from_w(sd : UInt32, wn : UInt32) : Nil
      emit(0x1E270000_u32 | (wn << 5) | sd)
    end

    # Emits `FMOV Wd, Sn`, bit-casting an `S` register into a 32-bit general-purpose register.
    #
    # - `wd`: Destination 32-bit general-purpose register.
    # - `sn`: Source `S` register.
    def fmov_w_from_s(wd : UInt32, sn : UInt32) : Nil
      emit(0x1E260000_u32 | (sn << 5) | wd)
    end

    # Emits `FADD Sd, Sn, Sm` (IEEE-754 single-precision addition).
    #
    # - `sd`: Destination `S` register.
    # - `sn`: First operand `S` register.
    # - `sm`: Second operand `S` register.
    def fadd_s(sd : UInt32, sn : UInt32, sm : UInt32) : Nil
      emit(0x1E202800_u32 | (sm << 16) | (sn << 5) | sd)
    end

    # Emits `FSUB Sd, Sn, Sm` (IEEE-754 single-precision subtraction, `Sd = Sn - Sm`).
    #
    # - `sd`: Destination `S` register.
    # - `sn`: Minuend `S` register.
    # - `sm`: Subtrahend `S` register.
    def fsub_s(sd : UInt32, sn : UInt32, sm : UInt32) : Nil
      emit(0x1E203800_u32 | (sm << 16) | (sn << 5) | sd)
    end

    # Emits `FMUL Sd, Sn, Sm` (IEEE-754 single-precision multiplication).
    #
    # - `sd`: Destination `S` register.
    # - `sn`: First factor `S` register.
    # - `sm`: Second factor `S` register.
    def fmul_s(sd : UInt32, sn : UInt32, sm : UInt32) : Nil
      emit(0x1E200800_u32 | (sm << 16) | (sn << 5) | sd)
    end

    # Emits `FDIV Sd, Sn, Sm` (IEEE-754 single-precision division, `Sd = Sn / Sm`).
    #
    # - `sd`: Destination `S` register.
    # - `sn`: Dividend `S` register.
    # - `sm`: Divisor `S` register.
    def fdiv_s(sd : UInt32, sn : UInt32, sm : UInt32) : Nil
      emit(0x1E201800_u32 | (sm << 16) | (sn << 5) | sd)
    end

    # Emits `FCMP Sn, Sm`, comparing two single-precision values and setting NZCV flags.
    #
    # - `sn`: Left-hand `S` register.
    # - `sm`: Right-hand `S` register.
    def fcmp_s(sn : UInt32, sm : UInt32) : Nil
      emit(0x1E202000_u32 | (sm << 16) | (sn << 5))
    end

    # Emits `FCVT Dd, Sn` (promote single-precision `f32` to double-precision `f64`).
    #
    # - `dd`: Destination `D` register.
    # - `sn`: Source `S` register.
    def fcvt_d_s(dd : UInt32, sn : UInt32) : Nil
      emit(0x1E22C000_u32 | (sn << 5) | dd)
    end

    # Emits `FCVT Sd, Dn` (demote double-precision `f64` to single-precision `f32`).
    #
    # - `sd`: Destination `S` register.
    # - `dn`: Source `D` register.
    def fcvt_s_d(sd : UInt32, dn : UInt32) : Nil
      emit(0x1E624000_u32 | (dn << 5) | sd)
    end

    # Emits `SCVTF Sd, Wn` (convert signed 32-bit integer to single-precision float).
    #
    # - `sd`: Destination `S` register.
    # - `wn`: Source 32-bit integer register.
    def scvtf_s_w(sd : UInt32, wn : UInt32) : Nil
      emit(0x1E220000_u32 | (wn << 5) | sd)
    end

    # Emits `UCVTF Sd, Wn` (convert unsigned 32-bit integer to single-precision float).
    #
    # - `sd`: Destination `S` register.
    # - `wn`: Source 32-bit integer register.
    def ucvtf_s_w(sd : UInt32, wn : UInt32) : Nil
      emit(0x1E230000_u32 | (wn << 5) | sd)
    end

    # Emits `LDR Xt, [Xn], #simm9` (post-indexed 64-bit load).
    #
    # Loads `rt` from `[rn]` and then adds `simm9` to `rn`.
    #
    # - `rt`: Destination 64-bit register.
    # - `rn`: Base address register (updated in place).
    # - `simm9`: Signed 9-bit byte offset (`-256..255`).
    def ldr_post(rt : UInt32, rn : UInt32, simm9 : Int32) : Nil
      emit(0xF8400400_u32 | ((simm9.to_u32! & 0x1FF_u32) << 12) | (rn << 5) | rt)
    end

    # Emits `LDR Xt, [Xn, #simm9]!` (pre-indexed 64-bit load, e.g. value-stack pop).
    #
    # Adds `simm9` to `rn` and then loads `rt` from `[rn]`.
    #
    # - `rt`: Destination 64-bit register.
    # - `rn`: Base address register (updated in place).
    # - `simm9`: Signed 9-bit byte offset (`-256..255`).
    def ldr_pre(rt : UInt32, rn : UInt32, simm9 : Int32) : Nil
      emit(0xF8400C00_u32 | ((simm9.to_u32! & 0x1FF_u32) << 12) | (rn << 5) | rt)
    end

    # Emits `STR Xt, [Xn, #simm9]!` (pre-indexed 64-bit store).
    #
    # Adds `simm9` to `rn` and then stores `rt` at `[rn]`.
    #
    # - `rt`: Source 64-bit register.
    # - `rn`: Base address register (updated in place).
    # - `simm9`: Signed 9-bit byte offset (`-256..255`).
    def str_pre(rt : UInt32, rn : UInt32, simm9 : Int32) : Nil
      emit(0xF8000C00_u32 | ((simm9.to_u32! & 0x1FF_u32) << 12) | (rn << 5) | rt)
    end

    # Emits `STR Xt, [Xn], #simm9` (post-indexed 64-bit store, e.g. value-stack push).
    #
    # Stores `rt` at `[rn]` and then adds `simm9` to `rn`.
    #
    # - `rt`: Source 64-bit register.
    # - `rn`: Base address register (updated in place).
    # - `simm9`: Signed 9-bit byte offset (`-256..255`).
    def str_post(rt : UInt32, rn : UInt32, simm9 : Int32) : Nil
      emit(0xF8000400_u32 | ((simm9.to_u32! & 0x1FF_u32) << 12) | (rn << 5) | rt)
    end

    # Emits `STP Xt1, Xt2, [Xn, #byte_offset]!` (pre-indexed pair store, e.g. prologue save).
    #
    # - `rt1`: First source 64-bit register.
    # - `rt2`: Second source 64-bit register.
    # - `rn`: Base address register (typically `SP`, updated in place).
    # - `byte_offset`: Signed multiple of 8 in `-512..504`.
    def stp_pre(rt1 : UInt32, rt2 : UInt32, rn : UInt32, byte_offset : Int32) : Nil
      imm7 = ((byte_offset // 8).to_u32! & 0x7F_u32)
      emit(0xA9800000_u32 | (imm7 << 15) | (rt2 << 10) | (rn << 5) | rt1)
    end

    # Emits `LDP Xt1, Xt2, [Xn], #byte_offset` (post-indexed pair load, e.g. epilogue restore).
    #
    # - `rt1`: First destination 64-bit register.
    # - `rt2`: Second destination 64-bit register.
    # - `rn`: Base address register (typically `SP`, updated in place).
    # - `byte_offset`: Signed multiple of 8 in `-512..504`.
    def ldp_post(rt1 : UInt32, rt2 : UInt32, rn : UInt32, byte_offset : Int32) : Nil
      imm7 = ((byte_offset // 8).to_u32! & 0x7F_u32)
      emit(0xA8C00000_u32 | (imm7 << 15) | (rt2 << 10) | (rn << 5) | rt1)
    end

    # Emits `STP Xt1, Xt2, [Xn, #byte_offset]` (signed-offset pair store of two 64-bit registers).
    #
    # - `rt1`: First source 64-bit register.
    # - `rt2`: Second source 64-bit register.
    # - `rn`: Base address register.
    # - `byte_offset`: Signed multiple of 8 in `-512..504`.
    def stp(rt1 : UInt32, rt2 : UInt32, rn : UInt32, byte_offset : Int32) : Nil
      imm7 = ((byte_offset // 8).to_u32! & 0x7F_u32)
      emit(0xA9000000_u32 | (imm7 << 15) | (rt2 << 10) | (rn << 5) | rt1)
    end

    # Emits `LDP Xt1, Xt2, [Xn, #byte_offset]` (signed-offset pair load of two 64-bit registers).
    #
    # - `rt1`: First destination 64-bit register.
    # - `rt2`: Second destination 64-bit register.
    # - `rn`: Base address register.
    # - `byte_offset`: Signed multiple of 8 in `-512..504`.
    def ldp(rt1 : UInt32, rt2 : UInt32, rn : UInt32, byte_offset : Int32) : Nil
      imm7 = ((byte_offset // 8).to_u32! & 0x7F_u32)
      emit(0xA9400000_u32 | (imm7 << 15) | (rt2 << 10) | (rn << 5) | rt1)
    end

    # --- Branches & Calls ---

    # Emits `B #rel_insts` (unconditional PC-relative branch).
    #
    # - `rel_insts`: Signed 26-bit offset in 32-bit instructions (`±128 MiB` range).
    def b(rel_insts : Int32) : Nil
      emit(0x14000000_u32 | (rel_insts.to_u32! & 0x03FF_FFFF_u32))
    end

    # Emits `BL #rel_insts` (PC-relative branch with link, storing return address in `LR`).
    #
    # - `rel_insts`: Signed 26-bit offset in 32-bit instructions (`±128 MiB` range).
    def bl(rel_insts : Int32) : Nil
      emit(0x94000000_u32 | (rel_insts.to_u32! & 0x03FF_FFFF_u32))
    end

    # Emits `B.cond #rel_insts` (conditional PC-relative branch based on NZCV flags).
    #
    # - `cond`: Condition code under which the branch is taken.
    # - `rel_insts`: Signed 19-bit offset in 32-bit instructions (`±1 MiB` range).
    def b_cond(cond : Cond, rel_insts : Int32) : Nil
      emit(0x54000000_u32 | ((rel_insts.to_u32! & 0x7FFFF_u32) << 5) | cond.value)
    end

    # Emits `CBZ Wt, #rel_insts` (branch if 32-bit register `rt` is zero).
    #
    # - `rt`: 32-bit register to test against zero.
    # - `rel_insts`: Signed 19-bit offset in 32-bit instructions.
    def cbz_w(rt : UInt32, rel_insts : Int32) : Nil
      emit(0x34000000_u32 | ((rel_insts.to_u32! & 0x7FFFF_u32) << 5) | rt)
    end

    # Emits `CBNZ Wt, #rel_insts` (branch if 32-bit register `rt` is non-zero).
    #
    # - `rt`: 32-bit register to test against zero.
    # - `rel_insts`: Signed 19-bit offset in 32-bit instructions.
    def cbnz_w(rt : UInt32, rel_insts : Int32) : Nil
      emit(0x35000000_u32 | ((rel_insts.to_u32! & 0x7FFFF_u32) << 5) | rt)
    end

    # Emits `CBZ Xt, #rel_insts` (branch if 64-bit register `rt` is zero).
    #
    # - `rt`: 64-bit register to test against zero.
    # - `rel_insts`: Signed 19-bit offset in 32-bit instructions.
    def cbz(rt : UInt32, rel_insts : Int32) : Nil
      emit(0xB4000000_u32 | ((rel_insts.to_u32! & 0x7FFFF_u32) << 5) | rt)
    end

    # Emits `BLR Xn` (indirect branch with link to address in `rn`).
    #
    # - `rn`: 64-bit register containing the target function address.
    def blr(rn : UInt32) : Nil
      emit(0xD63F0000_u32 | (rn << 5))
    end

    # Emits `RET` (return to address in `LR` / `X30`).
    def ret : Nil
      emit(0xD65F03C0_u32)
    end

    # --- Patching helpers ---

    # Patches a previously emitted unconditional branch at `at_idx` to jump to `target_idx`.
    #
    # - `at_idx`: Instruction index of the placeholder `B` instruction (recorded via `pos`).
    # - `target_idx`: Destination instruction index.
    #
    # ```
    # asm = Awsm::Runtime::JIT::AArch64Assembler.new
    # jump_site = asm.pos
    # asm.b(0)
    # asm.mov_imm32(Awsm::Runtime::JIT::AArch64Assembler::X0, 1_u32)
    # asm.patch_b(jump_site, asm.pos)
    # asm.ret
    # ```
    def patch_b(at_idx : Int32, target_idx : Int32) : Nil
      rel = target_idx - at_idx
      @code[at_idx] = 0x14000000_u32 | (rel.to_u32! & 0x03FF_FFFF_u32)
    end

    # Patches a conditional branch at `at_idx` with condition `cond` to jump to `target_idx`.
    #
    # - `at_idx`: Instruction index of the placeholder `B.cond` instruction.
    # - `cond`: Condition code for the branch.
    # - `target_idx`: Destination instruction index.
    def patch_b_cond(at_idx : Int32, cond : Cond, target_idx : Int32) : Nil
      rel = target_idx - at_idx
      @code[at_idx] = 0x54000000_u32 | ((rel.to_u32! & 0x7FFFF_u32) << 5) | cond.value
    end

    # Patches a `CBZ Wt` instruction at `at_idx` to jump to `target_idx`.
    #
    # - `at_idx`: Instruction index of the placeholder `CBZ` instruction.
    # - `rt`: 32-bit register tested by the `CBZ`.
    # - `target_idx`: Destination instruction index.
    def patch_cbz_w(at_idx : Int32, rt : UInt32, target_idx : Int32) : Nil
      rel = target_idx - at_idx
      @code[at_idx] = 0x34000000_u32 | ((rel.to_u32! & 0x7FFFF_u32) << 5) | rt
    end

    # Patches a `CBNZ Wt` instruction at `at_idx` to jump to `target_idx`.
    #
    # - `at_idx`: Instruction index of the placeholder `CBNZ` instruction.
    # - `rt`: 32-bit register tested by the `CBNZ`.
    # - `target_idx`: Destination instruction index.
    def patch_cbnz_w(at_idx : Int32, rt : UInt32, target_idx : Int32) : Nil
      rel = target_idx - at_idx
      @code[at_idx] = 0x35000000_u32 | ((rel.to_u32! & 0x7FFFF_u32) << 5) | rt
    end

    # Returns a zero-copy `Slice(UInt32)` view over the emitted instruction words.
    #
    # The returned slice is valid as long as no further instructions are emitted
    # (which could reallocate the backing `@code` array).
    #
    # ```
    # asm = Awsm::Runtime::JIT::AArch64Assembler.new
    # asm.ret
    # buf = Awsm::Runtime::JIT::ExecutableBuffer.from_words(asm.to_slice)
    # ```
    def to_slice : Slice(UInt32)
      @code.to_unsafe.to_slice(@code.size)
    end
  end
end
