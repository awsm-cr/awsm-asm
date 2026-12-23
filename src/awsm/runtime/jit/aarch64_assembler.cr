module Awsm::Runtime::JIT
  # Pure-Crystal AArch64 (ARM64) machine-code assembler.
  # Emits 32-bit fixed-width ARM64 instructions into a growable Array(UInt32)
  # with support for forward/backward label patching.
  class AArch64Assembler
    # ARM64 condition codes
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

    getter code : Array(UInt32)

    def initialize(initial_capacity : Int32 = 256)
      @code = Array(UInt32).new(initial_capacity)
    end

    def pos : Int32
      @code.size
    end

    @[AlwaysInline]
    def emit(inst : UInt32) : Nil
      @code << inst
    end

    # --- Moves & Immediates ---

    # MOV Xd, Xm  (ORR Xd, XZR, Xm)
    def mov(rd : UInt32, rm : UInt32) : Nil
      emit(0xAA0003E0_u32 | (rm << 16) | rd)
    end

    # MOV Wd, Wm  (ORR Wd, WZR, Wm) - zero-extends to 64 bits
    def mov_w(rd : UInt32, rm : UInt32) : Nil
      emit(0x2A0003E0_u32 | (rm << 16) | rd)
    end

    # MOVZ Xd, #imm16, LSL #(shift*16)
    def movz(rd : UInt32, imm16 : UInt32, shift : UInt32 = 0_u32) : Nil
      emit(0xD2800000_u32 | ((shift & 3_u32) << 21) | ((imm16 & 0xFFFF_u32) << 5) | rd)
    end

    # MOVK Xd, #imm16, LSL #(shift*16)
    def movk(rd : UInt32, imm16 : UInt32, shift : UInt32) : Nil
      emit(0xF2800000_u32 | ((shift & 3_u32) << 21) | ((imm16 & 0xFFFF_u32) << 5) | rd)
    end

    # Load any 64-bit immediate into Xd (1..4 instructions)
    def mov_imm64(rd : UInt32, val : UInt64) : Nil
      movz(rd, (val & 0xFFFF_u64).to_u32, 0_u32)
      h1 = ((val >> 16) & 0xFFFF_u64).to_u32
      h2 = ((val >> 32) & 0xFFFF_u64).to_u32
      h3 = ((val >> 48) & 0xFFFF_u64).to_u32
      movk(rd, h1, 1_u32) if h1 != 0
      movk(rd, h2, 2_u32) if h2 != 0
      movk(rd, h3, 3_u32) if h3 != 0
    end

    # Load a 32-bit immediate (zero-extended into Xd)
    def mov_imm32(rd : UInt32, val : UInt32) : Nil
      movz(rd, val & 0xFFFF_u32, 0_u32)
      hi = (val >> 16) & 0xFFFF_u32
      movk(rd, hi, 1_u32) if hi != 0
    end

    # --- 32-bit ALU (Wd, Wn, Wm) ---

    def add_w(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x0B000000_u32 | (rm << 16) | (rn << 5) | rd)
    end

    def add_w_imm(rd : UInt32, rn : UInt32, imm12 : UInt32) : Nil
      emit(0x11000000_u32 | ((imm12 & 0xFFF_u32) << 10) | (rn << 5) | rd)
    end

    def sub_w(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x4B000000_u32 | (rm << 16) | (rn << 5) | rd)
    end

    def sub_w_imm(rd : UInt32, rn : UInt32, imm12 : UInt32) : Nil
      emit(0x51000000_u32 | ((imm12 & 0xFFF_u32) << 10) | (rn << 5) | rd)
    end

    def mul_w(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x1B007C00_u32 | (rm << 16) | (rn << 5) | rd)
    end

    def sdiv_w(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x1AC00C00_u32 | (rm << 16) | (rn << 5) | rd)
    end

    def udiv_w(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x1AC00800_u32 | (rm << 16) | (rn << 5) | rd)
    end

    # MSUB Wd, Wn, Wm, Wa  => Wd = Wa - Wn * Wm (used for remainder!)
    def msub_w(rd : UInt32, rn : UInt32, rm : UInt32, ra : UInt32) : Nil
      emit(0x1B008000_u32 | (rm << 16) | (ra << 10) | (rn << 5) | rd)
    end

    def and_w(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x0A000000_u32 | (rm << 16) | (rn << 5) | rd)
    end

    def orr_w(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x2A000000_u32 | (rm << 16) | (rn << 5) | rd)
    end

    def eor_w(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x4A000000_u32 | (rm << 16) | (rn << 5) | rd)
    end

    def lslv_w(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x1AC02000_u32 | (rm << 16) | (rn << 5) | rd)
    end

    # LSL Wd, Wn, #shift (1..31) via UBFM Wd, Wn, #(32-shift), #(31-shift)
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

    def lsrv_w(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x1AC02400_u32 | (rm << 16) | (rn << 5) | rd)
    end

    def asrv_w(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x1AC02800_u32 | (rm << 16) | (rn << 5) | rd)
    end

    def rorv_w(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x1AC02C00_u32 | (rm << 16) | (rn << 5) | rd)
    end

    def clz_w(rd : UInt32, rn : UInt32) : Nil
      emit(0x5AC01000_u32 | (rn << 5) | rd)
    end

    def rbit_w(rd : UInt32, rn : UInt32) : Nil
      emit(0x5AC00000_u32 | (rn << 5) | rd)
    end

    def neg_w(rd : UInt32, rm : UInt32) : Nil
      emit(0x4B0003E0_u32 | (rm << 16) | rd)
    end

    def sxtb_w(rd : UInt32, rn : UInt32) : Nil
      emit(0x13001C00_u32 | (rn << 5) | rd)
    end

    def sxth_w(rd : UInt32, rn : UInt32) : Nil
      emit(0x13003C00_u32 | (rn << 5) | rd)
    end

    def cmp_w(rn : UInt32, rm : UInt32) : Nil
      emit(0x6B00001F_u32 | (rm << 16) | (rn << 5))
    end

    def cmp_w_imm(rn : UInt32, imm12 : UInt32) : Nil
      emit(0x7100001F_u32 | ((imm12 & 0xFFF_u32) << 10) | (rn << 5))
    end

    # --- 64-bit ALU (Xd, Xn, Xm) ---

    def add(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x8B000000_u32 | (rm << 16) | (rn << 5) | rd)
    end

    def add_imm(rd : UInt32, rn : UInt32, imm12 : UInt32) : Nil
      emit(0x91000000_u32 | ((imm12 & 0xFFF_u32) << 10) | (rn << 5) | rd)
    end

    def sub(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0xCB000000_u32 | (rm << 16) | (rn << 5) | rd)
    end

    def sub_imm(rd : UInt32, rn : UInt32, imm12 : UInt32) : Nil
      emit(0xD1000000_u32 | ((imm12 & 0xFFF_u32) << 10) | (rn << 5) | rd)
    end

    def subs_imm(rd : UInt32, rn : UInt32, imm12 : UInt32) : Nil
      emit(0xF1000000_u32 | ((imm12 & 0xFFF_u32) << 10) | (rn << 5) | rd)
    end

    def mul(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x9B007C00_u32 | (rm << 16) | (rn << 5) | rd)
    end

    def sdiv(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x9AC00C00_u32 | (rm << 16) | (rn << 5) | rd)
    end

    def udiv(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x9AC00800_u32 | (rm << 16) | (rn << 5) | rd)
    end

    def msub(rd : UInt32, rn : UInt32, rm : UInt32, ra : UInt32) : Nil
      emit(0x9B008000_u32 | (rm << 16) | (ra << 10) | (rn << 5) | rd)
    end

    def and_x(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x8A000000_u32 | (rm << 16) | (rn << 5) | rd)
    end

    def orr_x(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0xAA000000_u32 | (rm << 16) | (rn << 5) | rd)
    end

    def eor_x(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0xCA000000_u32 | (rm << 16) | (rn << 5) | rd)
    end

    def lslv(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x9AC02000_u32 | (rm << 16) | (rn << 5) | rd)
    end

    def lsrv(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x9AC02400_u32 | (rm << 16) | (rn << 5) | rd)
    end

    def asrv(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x9AC02800_u32 | (rm << 16) | (rn << 5) | rd)
    end

    def rorv(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x9AC02C00_u32 | (rm << 16) | (rn << 5) | rd)
    end

    def cmp(rn : UInt32, rm : UInt32) : Nil
      emit(0xEB00001F_u32 | (rm << 16) | (rn << 5))
    end

    def cmp_imm(rn : UInt32, imm12 : UInt32) : Nil
      emit(0xF100001F_u32 | ((imm12 & 0xFFF_u32) << 10) | (rn << 5))
    end

    # CSET Wd, cond  (CSINC Wd, WZR, WZR, invert(cond))
    def cset_w(rd : UInt32, cond : Cond) : Nil
      inv = cond.value ^ 1_u32
      emit(0x1A9F07E0_u32 | (inv << 12) | rd)
    end

    # CSEL Xd, Xn, Xm, cond
    def csel(rd : UInt32, rn : UInt32, rm : UInt32, cond : Cond) : Nil
      emit(0x9A800000_u32 | (rm << 16) | (cond.value << 12) | (rn << 5) | rd)
    end

    # SXTW Xd, Wn  (SBFM Xd, Xn, #0, #31)
    def sxtw(rd : UInt32, rn : UInt32) : Nil
      emit(0x93407C00_u32 | (rn << 5) | rd)
    end

    def sxtb_x(rd : UInt32, rn : UInt32) : Nil
      emit(0x93401C00_u32 | (rn << 5) | rd)
    end

    def sxth_x(rd : UInt32, rn : UInt32) : Nil
      emit(0x93403C00_u32 | (rn << 5) | rd)
    end

    def clz_x(rd : UInt32, rn : UInt32) : Nil
      emit(0xDAC01000_u32 | (rn << 5) | rd)
    end

    def rbit_x(rd : UInt32, rn : UInt32) : Nil
      emit(0xDAC00000_u32 | (rn << 5) | rd)
    end

    def neg_x(rd : UInt32, rm : UInt32) : Nil
      emit(0xCB0003E0_u32 | (rm << 16) | rd)
    end

    # LSR Xd, Xn, #shift (1..63) via UBFM Xd, Xn, #shift, #63
    def lsr_imm(rd : UInt32, rn : UInt32, shift : UInt32) : Nil
      emit(0xD340FC00_u32 | ((shift & 63_u32) << 16) | (rn << 5) | rd)
    end

    # --- Loads & Stores (unsigned scaled offset) ---

    # LDR Xt, [Xn, #byte_offset]  (byte_offset must be multiple of 8, 0..32760)
    def ldr(rt : UInt32, rn : UInt32, byte_offset : Int32 = 0) : Nil
      imm12 = (byte_offset // 8).to_u32
      emit(0xF9400000_u32 | ((imm12 & 0xFFF_u32) << 10) | (rn << 5) | rt)
    end

    # STR Xt, [Xn, #byte_offset]
    def str(rt : UInt32, rn : UInt32, byte_offset : Int32 = 0) : Nil
      imm12 = (byte_offset // 8).to_u32
      emit(0xF9000000_u32 | ((imm12 & 0xFFF_u32) << 10) | (rn << 5) | rt)
    end

    # LDR Wt, [Xn, #byte_offset]  (byte_offset must be multiple of 4)
    def ldr_w(rt : UInt32, rn : UInt32, byte_offset : Int32 = 0) : Nil
      imm12 = (byte_offset // 4).to_u32
      emit(0xB9400000_u32 | ((imm12 & 0xFFF_u32) << 10) | (rn << 5) | rt)
    end

    # STR Wt, [Xn, #byte_offset]
    def str_w(rt : UInt32, rn : UInt32, byte_offset : Int32 = 0) : Nil
      imm12 = (byte_offset // 4).to_u32
      emit(0xB9000000_u32 | ((imm12 & 0xFFF_u32) << 10) | (rn << 5) | rt)
    end

    # LDR Wt, [Xn, Xm] (register offset, unscaled)
    def ldr_w_reg(rt : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0xB8606800_u32 | (rm << 16) | (rn << 5) | rt)
    end

    # STR Wt, [Xn, Xm] (register offset, unscaled)
    def str_w_reg(rt : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0xB8206800_u32 | (rm << 16) | (rn << 5) | rt)
    end

    # LDR Xt, [Xn, Xm] (register offset, unscaled)
    def ldr_reg(rt : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0xF8606800_u32 | (rm << 16) | (rn << 5) | rt)
    end

    # STR Xt, [Xn, Xm] (register offset, unscaled)
    def str_reg(rt : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0xF8206800_u32 | (rm << 16) | (rn << 5) | rt)
    end

    # LDRB Wt, [Xn, Xm] (register offset, unscaled, zero-extended)
    def ldrb_reg(rt : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x38606800_u32 | (rm << 16) | (rn << 5) | rt)
    end

    # STRB Wt, [Xn, Xm] (register offset, unscaled)
    def strb_reg(rt : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x38206800_u32 | (rm << 16) | (rn << 5) | rt)
    end

    # LDRSB Wt, [Xn, Xm] (signed 8-bit -> 32-bit)
    def ldrsb_w_reg(rt : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x38E06800_u32 | (rm << 16) | (rn << 5) | rt)
    end

    # LDRSB Xt, [Xn, Xm] (signed 8-bit -> 64-bit)
    def ldrsb_reg(rt : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x38A06800_u32 | (rm << 16) | (rn << 5) | rt)
    end

    # LDRH Wt, [Xn, Xm] (unsigned 16-bit -> 32-bit)
    def ldrh_reg(rt : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x78606800_u32 | (rm << 16) | (rn << 5) | rt)
    end

    # LDRSH Wt, [Xn, Xm] (signed 16-bit -> 32-bit)
    def ldrsh_w_reg(rt : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x78E06800_u32 | (rm << 16) | (rn << 5) | rt)
    end

    # LDRSH Xt, [Xn, Xm] (signed 16-bit -> 64-bit)
    def ldrsh_reg(rt : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0x78A06800_u32 | (rm << 16) | (rn << 5) | rt)
    end

    # LDRSW Xt, [Xn, Xm] (signed 32-bit -> 64-bit)
    def ldrsw_reg(rt : UInt32, rn : UInt32, rm : UInt32) : Nil
      emit(0xB8A06800_u32 | (rm << 16) | (rn << 5) | rt)
    end

    # STRH Wt, [Xn, Xm] (store 16-bit)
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

    # FMOV Dd, Dn (register-to-register double move)
    def fmov_d(dd : UInt32, dn : UInt32) : Nil
      emit(0x1E604000_u32 | (dn << 5) | dd)
    end

    # LDR Dt, [Xn, #byte_offset] (unsigned scaled offset, multiple of 8)
    def ldr_d(dt : UInt32, rn : UInt32, byte_offset : Int32 = 0) : Nil
      imm12 = (byte_offset // 8).to_u32
      emit(0xFD400000_u32 | ((imm12 & 0xFFF_u32) << 10) | (rn << 5) | dt)
    end

    # STR Dt, [Xn, #byte_offset] (unsigned scaled offset, multiple of 8)
    def str_d(dt : UInt32, rn : UInt32, byte_offset : Int32 = 0) : Nil
      imm12 = (byte_offset // 8).to_u32
      emit(0xFD000000_u32 | ((imm12 & 0xFFF_u32) << 10) | (rn << 5) | dt)
    end

    # LDR Dt, [Xn, #simm9]! (pre-index pop: ldr d0, [x20, #-8]!)
    def ldr_d_pre(dt : UInt32, rn : UInt32, simm9 : Int32) : Nil
      emit(0xFC400C00_u32 | ((simm9.to_u32! & 0x1FF_u32) << 12) | (rn << 5) | dt)
    end

    # STR Dt, [Xn], #simm9 (post-index push: str d0, [x20], #8)
    def str_d_post(dt : UInt32, rn : UInt32, simm9 : Int32) : Nil
      emit(0xFC000400_u32 | ((simm9.to_u32! & 0x1FF_u32) << 12) | (rn << 5) | dt)
    end

    # STP Dt1, Dt2, [Xn, #simm7*8]! (pre-index)
    def stp_d_pre(dt1 : UInt32, dt2 : UInt32, rn : UInt32, byte_offset : Int32) : Nil
      imm7 = ((byte_offset // 8).to_u32! & 0x7F_u32)
      emit(0x6D800000_u32 | (imm7 << 15) | (dt2 << 10) | (rn << 5) | dt1)
    end

    # LDP Dt1, Dt2, [Xn], #simm7*8 (post-index)
    def ldp_d_post(dt1 : UInt32, dt2 : UInt32, rn : UInt32, byte_offset : Int32) : Nil
      imm7 = ((byte_offset // 8).to_u32! & 0x7F_u32)
      emit(0x6CC00000_u32 | (imm7 << 15) | (dt2 << 10) | (rn << 5) | dt1)
    end

    # STP Dt1, Dt2, [Xn, #simm7*8] (signed offset)
    def stp_d(dt1 : UInt32, dt2 : UInt32, rn : UInt32, byte_offset : Int32) : Nil
      imm7 = ((byte_offset // 8).to_u32! & 0x7F_u32)
      emit(0x6D000000_u32 | (imm7 << 15) | (dt2 << 10) | (rn << 5) | dt1)
    end

    # LDP Dt1, Dt2, [Xn, #simm7*8] (signed offset)
    def ldp_d(dt1 : UInt32, dt2 : UInt32, rn : UInt32, byte_offset : Int32) : Nil
      imm7 = ((byte_offset // 8).to_u32! & 0x7F_u32)
      emit(0x6D400000_u32 | (imm7 << 15) | (dt2 << 10) | (rn << 5) | dt1)
    end

    # FMOV Dd, Xn (bit-cast 64-bit GPR -> double FP register)
    def fmov_d_from_x(dd : UInt32, xn : UInt32) : Nil
      emit(0x9E670000_u32 | (xn << 5) | dd)
    end

    # FMOV Xd, Dn (bit-cast double FP register -> 64-bit GPR)
    def fmov_x_from_d(xd : UInt32, dn : UInt32) : Nil
      emit(0x9E660000_u32 | (dn << 5) | xd)
    end

    # FADD Dd, Dn, Dm
    def fadd_d(dd : UInt32, dn : UInt32, dm : UInt32) : Nil
      emit(0x1E602800_u32 | (dm << 16) | (dn << 5) | dd)
    end

    # FSUB Dd, Dn, Dm
    def fsub_d(dd : UInt32, dn : UInt32, dm : UInt32) : Nil
      emit(0x1E603800_u32 | (dm << 16) | (dn << 5) | dd)
    end

    # FMUL Dd, Dn, Dm
    def fmul_d(dd : UInt32, dn : UInt32, dm : UInt32) : Nil
      emit(0x1E600800_u32 | (dm << 16) | (dn << 5) | dd)
    end

    # FDIV Dd, Dn, Dm
    def fdiv_d(dd : UInt32, dn : UInt32, dm : UInt32) : Nil
      emit(0x1E601800_u32 | (dm << 16) | (dn << 5) | dd)
    end

    # FCMP Dn, Dm (sets NZCV; NaN -> N=0,Z=0,C=1,V=1)
    def fcmp_d(dn : UInt32, dm : UInt32) : Nil
      emit(0x1E602000_u32 | (dm << 16) | (dn << 5))
    end

    # SCVTF Dd, Wn (signed 32-bit int -> f64)
    def scvtf_d_w(dd : UInt32, wn : UInt32) : Nil
      emit(0x1E620000_u32 | (wn << 5) | dd)
    end

    # UCVTF Dd, Wn (unsigned 32-bit int -> f64)
    def ucvtf_d_w(dd : UInt32, wn : UInt32) : Nil
      emit(0x1E630000_u32 | (wn << 5) | dd)
    end

    # SCVTF Dd, Xn (signed 64-bit int -> f64)
    def scvtf_d_x(dd : UInt32, xn : UInt32) : Nil
      emit(0x9E620000_u32 | (xn << 5) | dd)
    end

    # UCVTF Dd, Xn (unsigned 64-bit int -> f64)
    def ucvtf_d_x(dd : UInt32, xn : UInt32) : Nil
      emit(0x9E630000_u32 | (xn << 5) | dd)
    end

    # --- Scalar Single-Precision FP (S0..S31) ---

    def fmov_s_from_w(sd : UInt32, wn : UInt32) : Nil
      emit(0x1E270000_u32 | (wn << 5) | sd)
    end

    def fmov_w_from_s(wd : UInt32, sn : UInt32) : Nil
      emit(0x1E260000_u32 | (sn << 5) | wd)
    end

    def fadd_s(sd : UInt32, sn : UInt32, sm : UInt32) : Nil
      emit(0x1E202800_u32 | (sm << 16) | (sn << 5) | sd)
    end

    def fsub_s(sd : UInt32, sn : UInt32, sm : UInt32) : Nil
      emit(0x1E203800_u32 | (sm << 16) | (sn << 5) | sd)
    end

    def fmul_s(sd : UInt32, sn : UInt32, sm : UInt32) : Nil
      emit(0x1E200800_u32 | (sm << 16) | (sn << 5) | sd)
    end

    def fdiv_s(sd : UInt32, sn : UInt32, sm : UInt32) : Nil
      emit(0x1E201800_u32 | (sm << 16) | (sn << 5) | sd)
    end

    def fcmp_s(sn : UInt32, sm : UInt32) : Nil
      emit(0x1E202000_u32 | (sm << 16) | (sn << 5))
    end

    # FCVT Dd, Sn (f32 -> f64)
    def fcvt_d_s(dd : UInt32, sn : UInt32) : Nil
      emit(0x1E22C000_u32 | (sn << 5) | dd)
    end

    # FCVT Sd, Dn (f64 -> f32)
    def fcvt_s_d(sd : UInt32, dn : UInt32) : Nil
      emit(0x1E624000_u32 | (dn << 5) | sd)
    end

    def scvtf_s_w(sd : UInt32, wn : UInt32) : Nil
      emit(0x1E220000_u32 | (wn << 5) | sd)
    end

    def ucvtf_s_w(sd : UInt32, wn : UInt32) : Nil
      emit(0x1E230000_u32 | (wn << 5) | sd)
    end

    # LDR Xt, [Xn], #simm9  (post-index)
    def ldr_post(rt : UInt32, rn : UInt32, simm9 : Int32) : Nil
      emit(0xF8400400_u32 | ((simm9.to_u32! & 0x1FF_u32) << 12) | (rn << 5) | rt)
    end

    # LDR Xt, [Xn, #simm9]! (pre-index pop: ldr x0, [x20, #-8]!)
    def ldr_pre(rt : UInt32, rn : UInt32, simm9 : Int32) : Nil
      emit(0xF8400C00_u32 | ((simm9.to_u32! & 0x1FF_u32) << 12) | (rn << 5) | rt)
    end

    # STR Xt, [Xn, #simm9]! (pre-index)
    def str_pre(rt : UInt32, rn : UInt32, simm9 : Int32) : Nil
      emit(0xF8000C00_u32 | ((simm9.to_u32! & 0x1FF_u32) << 12) | (rn << 5) | rt)
    end

    # STR Xt, [Xn], #simm9  (post-index push: str x0, [x20], #8)
    def str_post(rt : UInt32, rn : UInt32, simm9 : Int32) : Nil
      emit(0xF8000400_u32 | ((simm9.to_u32! & 0x1FF_u32) << 12) | (rn << 5) | rt)
    end

    # STP Xt1, Xt2, [SP, #simm7*8]!  (pre-index prologue save)
    def stp_pre(rt1 : UInt32, rt2 : UInt32, rn : UInt32, byte_offset : Int32) : Nil
      imm7 = ((byte_offset // 8).to_u32! & 0x7F_u32)
      emit(0xA9800000_u32 | (imm7 << 15) | (rt2 << 10) | (rn << 5) | rt1)
    end

    # LDP Xt1, Xt2, [SP], #simm7*8   (post-index epilogue restore)
    def ldp_post(rt1 : UInt32, rt2 : UInt32, rn : UInt32, byte_offset : Int32) : Nil
      imm7 = ((byte_offset // 8).to_u32! & 0x7F_u32)
      emit(0xA8C00000_u32 | (imm7 << 15) | (rt2 << 10) | (rn << 5) | rt1)
    end

    # STP Xt1, Xt2, [SP, #simm7*8]   (signed offset)
    def stp(rt1 : UInt32, rt2 : UInt32, rn : UInt32, byte_offset : Int32) : Nil
      imm7 = ((byte_offset // 8).to_u32! & 0x7F_u32)
      emit(0xA9000000_u32 | (imm7 << 15) | (rt2 << 10) | (rn << 5) | rt1)
    end

    # LDP Xt1, Xt2, [SP, #simm7*8]   (signed offset)
    def ldp(rt1 : UInt32, rt2 : UInt32, rn : UInt32, byte_offset : Int32) : Nil
      imm7 = ((byte_offset // 8).to_u32! & 0x7F_u32)
      emit(0xA9400000_u32 | (imm7 << 15) | (rt2 << 10) | (rn << 5) | rt1)
    end

    # --- Branches & Calls ---

    # B #imm26 (relative in instructions)
    def b(rel_insts : Int32) : Nil
      emit(0x14000000_u32 | (rel_insts.to_u32! & 0x03FF_FFFF_u32))
    end

    # BL #imm26 (relative call in instructions)
    def bl(rel_insts : Int32) : Nil
      emit(0x94000000_u32 | (rel_insts.to_u32! & 0x03FF_FFFF_u32))
    end

    # B.cond #imm19 (relative in instructions)
    def b_cond(cond : Cond, rel_insts : Int32) : Nil
      emit(0x54000000_u32 | ((rel_insts.to_u32! & 0x7FFFF_u32) << 5) | cond.value)
    end

    # CBZ Wt, #imm19
    def cbz_w(rt : UInt32, rel_insts : Int32) : Nil
      emit(0x34000000_u32 | ((rel_insts.to_u32! & 0x7FFFF_u32) << 5) | rt)
    end

    # CBNZ Wt, #imm19
    def cbnz_w(rt : UInt32, rel_insts : Int32) : Nil
      emit(0x35000000_u32 | ((rel_insts.to_u32! & 0x7FFFF_u32) << 5) | rt)
    end

    # CBZ Xt, #imm19
    def cbz(rt : UInt32, rel_insts : Int32) : Nil
      emit(0xB4000000_u32 | ((rel_insts.to_u32! & 0x7FFFF_u32) << 5) | rt)
    end

    # BLR Xn
    def blr(rn : UInt32) : Nil
      emit(0xD63F0000_u32 | (rn << 5))
    end

    # RET (X30)
    def ret : Nil
      emit(0xD65F03C0_u32)
    end

    # --- Patching helpers ---

    def patch_b(at_idx : Int32, target_idx : Int32) : Nil
      rel = target_idx - at_idx
      @code[at_idx] = 0x14000000_u32 | (rel.to_u32! & 0x03FF_FFFF_u32)
    end

    def patch_b_cond(at_idx : Int32, cond : Cond, target_idx : Int32) : Nil
      rel = target_idx - at_idx
      @code[at_idx] = 0x54000000_u32 | ((rel.to_u32! & 0x7FFFF_u32) << 5) | cond.value
    end

    def patch_cbz_w(at_idx : Int32, rt : UInt32, target_idx : Int32) : Nil
      rel = target_idx - at_idx
      @code[at_idx] = 0x34000000_u32 | ((rel.to_u32! & 0x7FFFF_u32) << 5) | rt
    end

    def patch_cbnz_w(at_idx : Int32, rt : UInt32, target_idx : Int32) : Nil
      rel = target_idx - at_idx
      @code[at_idx] = 0x35000000_u32 | ((rel.to_u32! & 0x7FFFF_u32) << 5) | rt
    end

    def to_slice : Slice(UInt32)
      @code.to_unsafe.to_slice(@code.size)
    end
  end
end
