module Awsm::Runtime::JIT
  # Pure-Crystal x86_64 (AMD64) machine-code assembler for Linux & macOS x86_64 servers.
  # Emits variable-length x86_64 instructions (REX prefixes, ModR/M, SIB, disp32, rel32)
  # with forward/backward rel32 label patching.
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

    # x86_64 condition codes (for Jcc 0x0F 0x80+cc and SETcc 0x0F 0x90+cc)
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

    getter code : Array(UInt8)

    def initialize(initial_capacity : Int32 = 512)
      @code = Array(UInt8).new(initial_capacity)
    end

    def pos : Int32
      @code.size
    end

    @[AlwaysInline]
    def emit(b : UInt8) : Nil
      @code << b
    end

    def emit_u32(v : UInt32) : Nil
      @code << (v & 0xFF_u32).to_u8
      @code << ((v >> 8) & 0xFF_u32).to_u8
      @code << ((v >> 16) & 0xFF_u32).to_u8
      @code << ((v >> 24) & 0xFF_u32).to_u8
    end

    def emit_i32(v : Int32) : Nil
      emit_u32(v.unsafe_as(UInt32))
    end

    def emit_u64(v : UInt64) : Nil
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

    def push(r : UInt8) : Nil
      rex(false, b: r)
      emit(0x50_u8 | (r & 7_u8))
    end

    def pop(r : UInt8) : Nil
      rex(false, b: r)
      emit(0x58_u8 | (r & 7_u8))
    end

    # --- Moves & Immediates ---

    # MOV dst64, src64
    def mov(dst : UInt8, src : UInt8) : Nil
      rex(true, r: src, b: dst)
      emit(0x89_u8)
      modrm(3_u8, src, dst)
    end

    # MOV dst32, src32 (zero-extends to 64 bits!)
    def mov_w(dst : UInt8, src : UInt8) : Nil
      rex(false, r: src, b: dst)
      emit(0x89_u8)
      modrm(3_u8, src, dst)
    end

    # MOVABS dst64, imm64
    def mov_imm64(dst : UInt8, val : UInt64) : Nil
      if val <= UInt32::MAX.to_u64
        mov_imm32(dst, val.to_u32)
      else
        rex(true, b: dst)
        emit(0xB8_u8 | (dst & 7_u8))
        emit_u64(val)
      end
    end

    # MOV dst32, imm32 (zero-extends to 64 bits)
    def mov_imm32(dst : UInt8, val : UInt32) : Nil
      if val == 0
        xor_w(dst, dst)
      else
        rex(false, b: dst)
        emit(0xB8_u8 | (dst & 7_u8))
        emit_u32(val)
      end
    end

    # MOV dst64, [base + disp]
    def mov_load64(dst : UInt8, base : UInt8, disp : Int32 = 0) : Nil
      rex(true, r: dst, b: base)
      emit(0x8B_u8)
      emit_mem(dst, base, disp)
    end

    # MOV [base + disp], src64
    def mov_store64(base : UInt8, disp : Int32, src : UInt8) : Nil
      rex(true, r: src, b: base)
      emit(0x89_u8)
      emit_mem(src, base, disp)
    end

    # MOV dst32, [base + disp] (zero-extended)
    def mov_load32(dst : UInt8, base : UInt8, disp : Int32 = 0) : Nil
      rex(false, r: dst, b: base)
      emit(0x8B_u8)
      emit_mem(dst, base, disp)
    end

    # MOV [base + disp], src32
    def mov_store32(base : UInt8, disp : Int32, src : UInt8) : Nil
      rex(false, r: src, b: base)
      emit(0x89_u8)
      emit_mem(src, base, disp)
    end

    # MOV dst32, [base + index]
    def mov_load32_idx(dst : UInt8, base : UInt8, index : UInt8) : Nil
      rex(false, r: dst, x: index, b: base)
      emit(0x8B_u8)
      emit_mem_indexed(dst, base, index)
    end

    # MOV [base + index], src32
    def mov_store32_idx(base : UInt8, index : UInt8, src : UInt8) : Nil
      rex(false, r: src, x: index, b: base)
      emit(0x89_u8)
      emit_mem_indexed(src, base, index)
    end

    # MOV dst64, [base + index]
    def mov_load64_idx(dst : UInt8, base : UInt8, index : UInt8) : Nil
      rex(true, r: dst, x: index, b: base)
      emit(0x8B_u8)
      emit_mem_indexed(dst, base, index)
    end

    # MOV [base + index], src64
    def mov_store64_idx(base : UInt8, index : UInt8, src : UInt8) : Nil
      rex(true, r: src, x: index, b: base)
      emit(0x89_u8)
      emit_mem_indexed(src, base, index)
    end

    # MOVZX dst32, BYTE PTR [base + index] (zero-extended 8-bit load)
    def movzx_load8_idx(dst : UInt8, base : UInt8, index : UInt8) : Nil
      rex(false, r: dst, x: index, b: base)
      emit(0x0F_u8)
      emit(0xB6_u8)
      emit_mem_indexed(dst, base, index)
    end

    # MOV BYTE PTR [base + index], src8
    def mov_store8_idx(base : UInt8, index : UInt8, src : UInt8) : Nil
      byte = 0x40_u8
      byte |= 0x04_u8 if (src & 8_u8) != 0
      byte |= 0x02_u8 if (index & 8_u8) != 0
      byte |= 0x01_u8 if (base & 8_u8) != 0
      emit(byte) if byte != 0x40_u8 || src >= 4_u8
      emit(0x88_u8)
      emit_mem_indexed(src, base, index)
    end

    def movsx_load8_idx(dst : UInt8, base : UInt8, index : UInt8) : Nil
      rex(false, r: dst, x: index, b: base); emit(0x0F_u8); emit(0xBE_u8); emit_mem_indexed(dst, base, index)
    end

    def movsx_load8_q_idx(dst : UInt8, base : UInt8, index : UInt8) : Nil
      rex(true, r: dst, x: index, b: base); emit(0x0F_u8); emit(0xBE_u8); emit_mem_indexed(dst, base, index)
    end

    def movzx_load16_idx(dst : UInt8, base : UInt8, index : UInt8) : Nil
      rex(false, r: dst, x: index, b: base); emit(0x0F_u8); emit(0xB7_u8); emit_mem_indexed(dst, base, index)
    end

    def movsx_load16_idx(dst : UInt8, base : UInt8, index : UInt8) : Nil
      rex(false, r: dst, x: index, b: base); emit(0x0F_u8); emit(0xBF_u8); emit_mem_indexed(dst, base, index)
    end

    def movsx_load16_q_idx(dst : UInt8, base : UInt8, index : UInt8) : Nil
      rex(true, r: dst, x: index, b: base); emit(0x0F_u8); emit(0xBF_u8); emit_mem_indexed(dst, base, index)
    end

    def movsxd_load32_idx(dst : UInt8, base : UInt8, index : UInt8) : Nil
      rex(true, r: dst, x: index, b: base); emit(0x63_u8); emit_mem_indexed(dst, base, index)
    end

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

    # MOVSD dst, src (register-to-register)
    def movsd_reg(dst : UInt8, src : UInt8) : Nil
      emit(0xF2_u8); rex(false, r: dst, b: src); emit(0x0F_u8); emit(0x10_u8); modrm(3_u8, dst, src)
    end

    # MOVSD dst, [base + disp]
    def movsd_load(dst : UInt8, base : UInt8, disp : Int32 = 0) : Nil
      emit(0xF2_u8); rex(false, r: dst, b: base); emit(0x0F_u8); emit(0x10_u8); emit_mem(dst, base, disp)
    end

    # MOVSD [base + disp], src
    def movsd_store(base : UInt8, disp : Int32, src : UInt8) : Nil
      emit(0xF2_u8); rex(false, r: src, b: base); emit(0x0F_u8); emit(0x11_u8); emit_mem(src, base, disp)
    end

    # MOVQ xmm, r64
    def movq_xmm_r64(xmm : UInt8, r64 : UInt8) : Nil
      emit(0x66_u8); rex(true, r: xmm, b: r64); emit(0x0F_u8); emit(0x6E_u8); modrm(3_u8, xmm, r64)
    end

    # MOVQ r64, xmm
    def movq_r64_xmm(r64 : UInt8, xmm : UInt8) : Nil
      emit(0x66_u8); rex(true, r: xmm, b: r64); emit(0x0F_u8); emit(0x7E_u8); modrm(3_u8, xmm, r64)
    end

    # ADDSD dst, src
    def addsd(dst : UInt8, src : UInt8) : Nil
      emit(0xF2_u8); rex(false, r: dst, b: src); emit(0x0F_u8); emit(0x58_u8); modrm(3_u8, dst, src)
    end

    # SUBSD dst, src
    def subsd(dst : UInt8, src : UInt8) : Nil
      emit(0xF2_u8); rex(false, r: dst, b: src); emit(0x0F_u8); emit(0x5C_u8); modrm(3_u8, dst, src)
    end

    # MULSD dst, src
    def mulsd(dst : UInt8, src : UInt8) : Nil
      emit(0xF2_u8); rex(false, r: dst, b: src); emit(0x0F_u8); emit(0x59_u8); modrm(3_u8, dst, src)
    end

    # DIVSD dst, src
    def divsd(dst : UInt8, src : UInt8) : Nil
      emit(0xF2_u8); rex(false, r: dst, b: src); emit(0x0F_u8); emit(0x5E_u8); modrm(3_u8, dst, src)
    end

    # UCOMISD lhs, rhs
    def ucomisd(lhs : UInt8, rhs : UInt8) : Nil
      emit(0x66_u8); rex(false, r: lhs, b: rhs); emit(0x0F_u8); emit(0x2E_u8); modrm(3_u8, lhs, rhs)
    end

    # CVTSI2SD xmm, r32 (signed 32-bit int -> f64)
    def cvtsi2sd_w(xmm : UInt8, r32 : UInt8) : Nil
      emit(0xF2_u8); rex(false, r: xmm, b: r32); emit(0x0F_u8); emit(0x2A_u8); modrm(3_u8, xmm, r32)
    end

    # CVTSI2SD xmm, r64 (signed 64-bit int -> f64; used for zero-extended u32 -> f64)
    def cvtsi2sd_q(xmm : UInt8, r64 : UInt8) : Nil
      emit(0xF2_u8); rex(true, r: xmm, b: r64); emit(0x0F_u8); emit(0x2A_u8); modrm(3_u8, xmm, r64)
    end

    # --- SSE Single-Precision (f32) ---

    def movd_xmm_r32(xmm : UInt8, r32 : UInt8) : Nil
      emit(0x66_u8); rex(false, r: xmm, b: r32); emit(0x0F_u8); emit(0x6E_u8); modrm(3_u8, xmm, r32)
    end

    def movd_r32_xmm(r32 : UInt8, xmm : UInt8) : Nil
      emit(0x66_u8); rex(false, r: xmm, b: r32); emit(0x0F_u8); emit(0x7E_u8); modrm(3_u8, xmm, r32)
    end

    def addss(dst : UInt8, src : UInt8) : Nil
      emit(0xF3_u8); rex(false, r: dst, b: src); emit(0x0F_u8); emit(0x58_u8); modrm(3_u8, dst, src)
    end

    def subss(dst : UInt8, src : UInt8) : Nil
      emit(0xF3_u8); rex(false, r: dst, b: src); emit(0x0F_u8); emit(0x5C_u8); modrm(3_u8, dst, src)
    end

    def mulss(dst : UInt8, src : UInt8) : Nil
      emit(0xF3_u8); rex(false, r: dst, b: src); emit(0x0F_u8); emit(0x59_u8); modrm(3_u8, dst, src)
    end

    def divss(dst : UInt8, src : UInt8) : Nil
      emit(0xF3_u8); rex(false, r: dst, b: src); emit(0x0F_u8); emit(0x5E_u8); modrm(3_u8, dst, src)
    end

    def ucomiss(lhs : UInt8, rhs : UInt8) : Nil
      rex(false, r: lhs, b: rhs); emit(0x0F_u8); emit(0x2E_u8); modrm(3_u8, lhs, rhs)
    end

    def cvtss2sd(dst : UInt8, src : UInt8) : Nil
      emit(0xF3_u8); rex(false, r: dst, b: src); emit(0x0F_u8); emit(0x5A_u8); modrm(3_u8, dst, src)
    end

    def cvtsd2ss(dst : UInt8, src : UInt8) : Nil
      emit(0xF2_u8); rex(false, r: dst, b: src); emit(0x0F_u8); emit(0x5A_u8); modrm(3_u8, dst, src)
    end

    def cvtsi2ss_w(xmm : UInt8, r32 : UInt8) : Nil
      emit(0xF3_u8); rex(false, r: xmm, b: r32); emit(0x0F_u8); emit(0x2A_u8); modrm(3_u8, xmm, r32)
    end

    def cvtsi2ss_q(xmm : UInt8, r64 : UInt8) : Nil
      emit(0xF3_u8); rex(true, r: xmm, b: r64); emit(0x0F_u8); emit(0x2A_u8); modrm(3_u8, xmm, r64)
    end

    # MOVSXD dst64, src32
    def movsxd(dst : UInt8, src : UInt8) : Nil
      rex(true, r: dst, b: src)
      emit(0x63_u8)
      modrm(3_u8, dst, src)
    end

    # --- 32-bit ALU ---

    def add_w(dst : UInt8, src : UInt8) : Nil
      rex(false, r: src, b: dst); emit(0x01_u8); modrm(3_u8, src, dst)
    end

    def sub_w(dst : UInt8, src : UInt8) : Nil
      rex(false, r: src, b: dst); emit(0x29_u8); modrm(3_u8, src, dst)
    end

    def imul_w(dst : UInt8, src : UInt8) : Nil
      rex(false, r: dst, b: src); emit(0x0F_u8); emit(0xAF_u8); modrm(3_u8, dst, src)
    end

    def and_w(dst : UInt8, src : UInt8) : Nil
      rex(false, r: src, b: dst); emit(0x21_u8); modrm(3_u8, src, dst)
    end

    def or_w(dst : UInt8, src : UInt8) : Nil
      rex(false, r: src, b: dst); emit(0x09_u8); modrm(3_u8, src, dst)
    end

    def xor_w(dst : UInt8, src : UInt8) : Nil
      rex(false, r: src, b: dst); emit(0x31_u8); modrm(3_u8, src, dst)
    end

    def shl_w_cl(dst : UInt8) : Nil
      rex(false, b: dst); emit(0xD3_u8); modrm(3_u8, 4_u8, dst)
    end

    def shl_w_imm(dst : UInt8, imm : UInt8) : Nil
      rex(false, b: dst); emit(0xC1_u8); modrm(3_u8, 4_u8, dst); emit(imm & 31_u8)
    end

    def shr_w_cl(dst : UInt8) : Nil
      rex(false, b: dst); emit(0xD3_u8); modrm(3_u8, 5_u8, dst)
    end

    def sar_w_cl(dst : UInt8) : Nil
      rex(false, b: dst); emit(0xD3_u8); modrm(3_u8, 7_u8, dst)
    end

    def ror_w_cl(dst : UInt8) : Nil
      rex(false, b: dst); emit(0xD3_u8); modrm(3_u8, 1_u8, dst)
    end

    def rol_w_cl(dst : UInt8) : Nil
      rex(false, b: dst); emit(0xD3_u8); modrm(3_u8, 0_u8, dst)
    end

    def cdq : Nil
      emit(0x99_u8)
    end

    def idiv_w(src : UInt8) : Nil
      rex(false, b: src); emit(0xF7_u8); modrm(3_u8, 7_u8, src)
    end

    def div_w(src : UInt8) : Nil
      rex(false, b: src); emit(0xF7_u8); modrm(3_u8, 6_u8, src)
    end

    def cmp_w(lhs : UInt8, rhs : UInt8) : Nil
      rex(false, r: rhs, b: lhs); emit(0x39_u8); modrm(3_u8, rhs, lhs)
    end

    def cmp_w_imm(lhs : UInt8, imm : Int32) : Nil
      rex(false, b: lhs)
      if imm >= -128 && imm <= 127
        emit(0x83_u8); modrm(3_u8, 7_u8, lhs); emit(imm.to_u8!)
      else
        emit(0x81_u8); modrm(3_u8, 7_u8, lhs); emit_i32(imm)
      end
    end

    def test_w(a : UInt8, b : UInt8) : Nil
      rex(false, r: b, b: a); emit(0x85_u8); modrm(3_u8, b, a)
    end

    # --- 64-bit ALU ---

    def add(dst : UInt8, src : UInt8) : Nil
      rex(true, r: src, b: dst); emit(0x01_u8); modrm(3_u8, src, dst)
    end

    def add_imm(dst : UInt8, imm : Int32) : Nil
      rex(true, b: dst)
      if imm >= -128 && imm <= 127
        emit(0x83_u8); modrm(3_u8, 0_u8, dst); emit(imm.to_u8!)
      else
        emit(0x81_u8); modrm(3_u8, 0_u8, dst); emit_i32(imm)
      end
    end

    def sub(dst : UInt8, src : UInt8) : Nil
      rex(true, r: src, b: dst); emit(0x29_u8); modrm(3_u8, src, dst)
    end

    def sub_imm(dst : UInt8, imm : Int32) : Nil
      rex(true, b: dst)
      if imm >= -128 && imm <= 127
        emit(0x83_u8); modrm(3_u8, 5_u8, dst); emit(imm.to_u8!)
      else
        emit(0x81_u8); modrm(3_u8, 5_u8, dst); emit_i32(imm)
      end
    end

    def imul(dst : UInt8, src : UInt8) : Nil
      rex(true, r: dst, b: src); emit(0x0F_u8); emit(0xAF_u8); modrm(3_u8, dst, src)
    end

    def and_q(dst : UInt8, src : UInt8) : Nil
      rex(true, r: src, b: dst); emit(0x21_u8); modrm(3_u8, src, dst)
    end

    def and_imm8(dst : UInt8, imm : Int8) : Nil
      rex(true, b: dst); emit(0x83_u8); modrm(3_u8, 4_u8, dst); emit(imm.to_u8!)
    end

    def or_q(dst : UInt8, src : UInt8) : Nil
      rex(true, r: src, b: dst); emit(0x09_u8); modrm(3_u8, src, dst)
    end

    def xor_q(dst : UInt8, src : UInt8) : Nil
      rex(true, r: src, b: dst); emit(0x31_u8); modrm(3_u8, src, dst)
    end

    def shl_cl(dst : UInt8) : Nil
      rex(true, b: dst); emit(0xD3_u8); modrm(3_u8, 4_u8, dst)
    end

    def shr_cl(dst : UInt8) : Nil
      rex(true, b: dst); emit(0xD3_u8); modrm(3_u8, 5_u8, dst)
    end

    def sar_cl(dst : UInt8) : Nil
      rex(true, b: dst); emit(0xD3_u8); modrm(3_u8, 7_u8, dst)
    end

    def rol_cl(dst : UInt8) : Nil
      rex(true, b: dst); emit(0xD3_u8); modrm(3_u8, 0_u8, dst)
    end

    def ror_cl(dst : UInt8) : Nil
      rex(true, b: dst); emit(0xD3_u8); modrm(3_u8, 1_u8, dst)
    end

    def shr_imm(dst : UInt8, imm : UInt8) : Nil
      rex(true, b: dst); emit(0xC1_u8); modrm(3_u8, 5_u8, dst); emit(imm & 63_u8)
    end

    def cqo : Nil
      emit(0x48_u8); emit(0x99_u8)
    end

    def idiv_q(src : UInt8) : Nil
      rex(true, b: src); emit(0xF7_u8); modrm(3_u8, 7_u8, src)
    end

    def div_q(src : UInt8) : Nil
      rex(true, b: src); emit(0xF7_u8); modrm(3_u8, 6_u8, src)
    end

    def test_q(a : UInt8, b : UInt8) : Nil
      rex(true, r: b, b: a); emit(0x85_u8); modrm(3_u8, b, a)
    end

    def movsx_r32_r8(dst : UInt8, src : UInt8) : Nil
      if dst >= 8_u8 || src >= 4_u8
        byte = 0x40_u8
        byte |= 0x04_u8 if dst >= 8_u8
        byte |= 0x01_u8 if src >= 8_u8
        emit(byte)
      end
      emit(0x0F_u8); emit(0xBE_u8); modrm(3_u8, dst, src)
    end

    def movsx_r32_r16(dst : UInt8, src : UInt8) : Nil
      rex(false, r: dst, b: src); emit(0x0F_u8); emit(0xBF_u8); modrm(3_u8, dst, src)
    end

    def movsx_r64_r8(dst : UInt8, src : UInt8) : Nil
      rex(true, r: dst, b: src); emit(0x0F_u8); emit(0xBE_u8); modrm(3_u8, dst, src)
    end

    def movsx_r64_r16(dst : UInt8, src : UInt8) : Nil
      rex(true, r: dst, b: src); emit(0x0F_u8); emit(0xBF_u8); modrm(3_u8, dst, src)
    end

    def cmp(lhs : UInt8, rhs : UInt8) : Nil
      rex(true, r: rhs, b: lhs); emit(0x39_u8); modrm(3_u8, rhs, lhs)
    end

    def cmp_imm(lhs : UInt8, imm : Int32) : Nil
      rex(true, b: lhs)
      if imm >= -128 && imm <= 127
        emit(0x83_u8); modrm(3_u8, 7_u8, lhs); emit(imm.to_u8!)
      else
        emit(0x81_u8); modrm(3_u8, 7_u8, lhs); emit_i32(imm)
      end
    end

    def setcc(cc : Cond, dst : UInt8) : Nil
      # Note: for RAX..RDI, force REX if dst >= 4 (SPL/BPL/SIL/DIL)
      if dst >= 4_u8
        emit(0x40_u8 | (dst >= 8_u8 ? 0x01_u8 : 0x00_u8))
      end
      emit(0x0F_u8)
      emit(0x90_u8 | cc.value)
      modrm(3_u8, 0_u8, dst)
    end

    def movzx_r32_r8(dst : UInt8, src : UInt8) : Nil
      if dst >= 8_u8 || src >= 4_u8
        byte = 0x40_u8
        byte |= 0x04_u8 if dst >= 8_u8
        byte |= 0x01_u8 if src >= 8_u8
        emit(byte)
      end
      emit(0x0F_u8); emit(0xB6_u8); modrm(3_u8, dst, src)
    end

    def cmovne(dst : UInt8, src : UInt8) : Nil
      rex(true, r: dst, b: src); emit(0x0F_u8); emit(0x45_u8); modrm(3_u8, dst, src)
    end

    # --- Control Flow (returns patch offset of rel32) ---

    def jmp_rel32(rel : Int32 = 0) : Int32
      emit(0xE9_u8)
      patch_pos = pos
      emit_i32(rel)
      patch_pos
    end

    def jcc_rel32(cc : Cond, rel : Int32 = 0) : Int32
      emit(0x0F_u8)
      emit(0x80_u8 | cc.value)
      patch_pos = pos
      emit_i32(rel)
      patch_pos
    end

    def call_rel32(rel : Int32 = 0) : Int32
      emit(0xE8_u8)
      patch_pos = pos
      emit_i32(rel)
      patch_pos
    end

    def call_reg(r : UInt8) : Nil
      rex(false, b: r); emit(0xFF_u8); modrm(3_u8, 2_u8, r)
    end

    def ret : Nil
      emit(0xC3_u8)
    end

    # Patch a 32-bit PC-relative displacement at `patch_pos` to jump to `target_pos`
    def patch_rel32(patch_pos : Int32, target_pos : Int32) : Nil
      rel = (target_pos - (patch_pos + 4)).unsafe_as(UInt32)
      @code[patch_pos] = (rel & 0xFF_u32).to_u8
      @code[patch_pos + 1] = ((rel >> 8) & 0xFF_u32).to_u8
      @code[patch_pos + 2] = ((rel >> 16) & 0xFF_u32).to_u8
      @code[patch_pos + 3] = ((rel >> 24) & 0xFF_u32).to_u8
    end

    def to_bytes : Bytes
      @code.to_unsafe.to_slice(@code.size)
    end
  end
end
