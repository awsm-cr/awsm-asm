require "./label"

# Assemblers for AArch64 and x86-64, and memory to run their code in.
module Awsm::Asm
  # Assembler for AArch64.
  #
  # Registers are plain numbers from 0 to 31. Integer instructions take `sf`:
  # true for 64-bit `x` registers, false for 32-bit `w` registers. Scalar
  # floating point instructions take `double`.
  #
  # ```
  # masm = Awsm::Asm::AArch64.new
  # masm.mov_imm(0, 42_u64)
  # masm.ret
  # code = Awsm::Asm::ExecutableBuffer.new(masm.finish)
  # Proc(Int64).new(code.pointer, Pointer(Void).null).call # => 42
  # ```
  class AArch64
    # Stack pointer or zero register, depending on the instruction.
    SP = 31_u32
    # Zero register.
    ZR = 31_u32
    # Frame pointer.
    FP = 29_u32
    # Link register.
    LR = 30_u32

    # Condition codes.
    enum Cond : UInt32
      EQ =  0
      NE =  1
      HS =  2
      LO =  3
      MI =  4
      PL =  5
      VS =  6
      VC =  7
      HI =  8
      LS =  9
      GE = 10
      LT = 11
      GT = 12
      LE = 13
      AL = 14

      # The opposite condition.
      def invert : Cond
        Cond.new(value ^ 1)
      end
    end

    private enum Fix : UInt8
      Branch26
      Branch19
      Adr21
      Table32
    end

    @code : Array(UInt32)
    @labels = [] of Int32
    @fixups = [] of {Int32, Int32, Fix, Int32}

    def initialize(capacity : Int32 = 256)
      @code = Array(UInt32).new(capacity)
    end

    # Current offset in bytes.
    def offset : Int32
      @code.size * 4
    end

    # Creates a label that is not placed yet.
    def label : Label
      @labels << -1
      Label.new(@labels.size - 1)
    end

    # Places *label* at the current offset.
    def bind(label : Label) : Nil
      @labels[label.id] = @code.size
    end

    # Byte offset of a bound label.
    def offset_of(label : Label) : Int32
      index = @labels[label.id]
      raise EncodingError.new("Label was never bound") if index < 0
      index * 4
    end

    # Appends one instruction word or data word.
    def word(word : UInt32) : Nil
      @code << word
    end

    # Resolves branches and returns the machine code.
    def finish : Bytes
      @fixups.each do |at, label, kind, base|
        delta = offset_of(Label.new(label)) // 4 - (kind.table32? ? base : at)
        case kind
        in .branch26?
          check_range(delta, 26)
          @code[at] |= bits(delta, 26)
        in .branch19?
          check_range(delta, 19)
          @code[at] |= bits(delta, 19) << 5
        in .adr21?
          check_range(delta, 19)
          @code[at] |= bits(delta, 19) << 5
        in .table32?
          @code[at] = (delta * 4).to_u32!
        end
      end
      @fixups.clear
      Bytes.new(@code.size * 4).tap { |bytes| @code.to_unsafe.as(UInt8*).copy_to(bytes.to_unsafe, bytes.size) }
    end

    private def check_range(delta : Int32, width : Int32) : Nil
      limit = 1 << (width - 1)
      raise EncodingError.new("Branch out of range") unless -limit <= delta < limit
    end

    private def bits(value : Int32, width : Int32) : UInt32
      value.to_u32! & ((1_u32 << width) - 1)
    end

    private def sf(wide : Bool) : UInt32
      wide ? 0x8000_0000_u32 : 0_u32
    end

    # :section: Integer arithmetic

    {% for name, op in {add: 0x0B00_0000, adds: 0x2B00_0000, sub: 0x4B00_0000, subs: 0x6B00_0000,
                        and: 0x0A00_0000, bic: 0x0A20_0000, orr: 0x2A00_0000, orn: 0x2A20_0000,
                        eor: 0x4A00_0000, ands: 0x6A00_0000,
                        udiv: 0x1AC0_0800, sdiv: 0x1AC0_0C00, lslv: 0x1AC0_2000, lsrv: 0x1AC0_2400,
                        asrv: 0x1AC0_2800, rorv: 0x1AC0_2C00} %}
      # `{{name}} rd, rn, rm`
      def {{name}}(sf : Bool, rd : UInt32, rn : UInt32, rm : UInt32) : Nil
        word({{op}}_u32 | sf(sf) | rm << 16 | rn << 5 | rd)
      end
    {% end %}

    {% for name, op in {add: 0x0B00_0000, sub: 0x4B00_0000, orr: 0x2A00_0000, subs: 0x6B00_0000} %}
      # `{{name}} rd, rn, rm, lsl #shift`
      def {{name}}_lsl(sf : Bool, rd : UInt32, rn : UInt32, rm : UInt32, shift : Int32) : Nil
        word({{op}}_u32 | sf(sf) | rm << 16 | shift.to_u32 << 10 | rn << 5 | rd)
      end
    {% end %}

    # `add rd, rn, wm, uxtw`: adds the lower half of *rm*.
    def add_narrow(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      word(0x8B20_4000_u32 | rm << 16 | rn << 5 | rd)
    end

    {% for name, op in {add: 0x1100_0000, adds: 0x3100_0000, sub: 0x5100_0000, subs: 0x7100_0000} %}
      # `{{name}} rd, rn, #imm`. *imm* must satisfy `AArch64.arith_imm?`.
      def {{name}}_imm(sf : Bool, rd : UInt32, rn : UInt32, imm : UInt64) : Nil
        raise EncodingError.new("Immediate #{imm} out of range") unless AArch64.arith_imm?(imm)
        field = imm < 4096 ? imm.to_u32 << 10 : (1_u32 << 22) | (imm >> 12).to_u32 << 10
        word({{op}}_u32 | sf(sf) | field | rn << 5 | rd)
      end
    {% end %}

    # Whether *imm* fits an add or subtract instruction.
    def self.arith_imm?(imm : UInt64) : Bool
      imm < 4096 || (imm & 0xFFF == 0 && imm < (4096_u64 << 12))
    end

    {% for name, op in {and: 0x1200_0000, orr: 0x3200_0000, eor: 0x5200_0000, ands: 0x7200_0000} %}
      # `{{name}} rd, rn, #imm`. Returns false, emitting nothing, if *imm*
      # has no encoding.
      def {{name}}_imm(sf : Bool, rd : UInt32, rn : UInt32, imm : UInt64) : Bool
        return false unless field = AArch64.logical_imm(imm, sf)
        word({{op}}_u32 | sf(sf) | field << 10 | rn << 5 | rd)
        true
      end
    {% end %}

    # Encodes *imm* as the `N:immr:imms` field of a logical instruction.
    def self.logical_imm(imm : UInt64, sf : Bool) : UInt32?
      unless sf
        imm &= 0xFFFF_FFFF_u64
        imm |= imm << 32
      end
      return if imm == 0 || imm == UInt64::MAX
      size = 64
      while size > 2
        half = size // 2
        mask = (1_u64 << half) - 1
        break if (imm & mask) != ((imm >> half) & mask)
        size = half
      end
      mask = UInt64::MAX >> (64 - size)
      pattern = imm & mask
      ones = pattern.popcount.to_i32
      run = (1_u64 << ones) - 1
      size.times do |rotation|
        rotated = rotation == 0 ? run : ((run >> rotation) | (run << (size - rotation))) & mask
        next unless rotated == pattern
        imms = ((~(size * 2 - 1)) & 0x3F) | (ones - 1)
        return (size == 64 ? 1_u32 << 12 : 0_u32) | rotation.to_u32 << 6 | imms.to_u32
      end
      nil
    end

    # `madd rd, rn, rm, ra`
    def madd(sf : Bool, rd : UInt32, rn : UInt32, rm : UInt32, ra : UInt32) : Nil
      word(0x1B00_0000_u32 | sf(sf) | rm << 16 | ra << 10 | rn << 5 | rd)
    end

    # `msub rd, rn, rm, ra`
    def msub(sf : Bool, rd : UInt32, rn : UInt32, rm : UInt32, ra : UInt32) : Nil
      word(0x1B00_8000_u32 | sf(sf) | rm << 16 | ra << 10 | rn << 5 | rd)
    end

    # `umulh xd, xn, xm`: the high half of an unsigned product.
    def umulh(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      word(0x9BC0_7C00_u32 | rm << 16 | rn << 5 | rd)
    end

    # `smulh xd, xn, xm`: the high half of a signed product.
    def smulh(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      word(0x9B40_7C00_u32 | rm << 16 | rn << 5 | rd)
    end

    # `mul rd, rn, rm`
    def mul(sf : Bool, rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      madd(sf, rd, rn, rm, ZR)
    end

    # `cmp rn, rm`
    def cmp(sf : Bool, rn : UInt32, rm : UInt32) : Nil
      subs(sf, ZR, rn, rm)
    end

    # Compares *rn* with *rm* if *cond* holds, and otherwise clears all flags,
    # which means "not equal".
    def ccmp(sf : Bool, rn : UInt32, rm : UInt32, cond : Cond) : Nil
      word(sf(sf) | 0x7A40_0000_u32 | rm << 16 | cond.value.to_u32 << 12 | rn << 5)
    end

    # Compares the low `8 << size` bits of *rm*, zero extended, with *rn*, for a
    # *size* of 0 or 1.
    def cmp_ext(rn : UInt32, rm : UInt32, size : Int32) : Nil
      word(0x6B20_0000_u32 | rm << 16 | size.to_u32 << 13 | rn << 5 | ZR)
    end

    # `cmp rn, #imm`
    def cmp_imm(sf : Bool, rn : UInt32, imm : UInt64) : Nil
      subs_imm(sf, ZR, rn, imm)
    end

    # `rbit rd, rn`
    def rbit(sf : Bool, rd : UInt32, rn : UInt32) : Nil
      word(0x5AC0_0000_u32 | sf(sf) | rn << 5 | rd)
    end

    # `clz rd, rn`
    def clz(sf : Bool, rd : UInt32, rn : UInt32) : Nil
      word(0x5AC0_1000_u32 | sf(sf) | rn << 5 | rd)
    end

    {% for name, op in {ubfm: 0x5300_0000, sbfm: 0x1300_0000} %}
      # `{{name}} rd, rn, #immr, #imms`
      def {{name}}(sf : Bool, rd : UInt32, rn : UInt32, immr : Int32, imms : Int32) : Nil
        word({{op}}_u32 | sf(sf) | (sf ? 1_u32 << 22 : 0_u32) | immr.to_u32 << 16 | imms.to_u32 << 10 | rn << 5 | rd)
      end
    {% end %}

    # `lsl rd, rn, #shift`
    def lsl_imm(sf : Bool, rd : UInt32, rn : UInt32, shift : Int32) : Nil
      width = sf ? 64 : 32
      ubfm(sf, rd, rn, (width - shift) % width, width - 1 - shift)
    end

    # `lsr rd, rn, #shift`
    def lsr_imm(sf : Bool, rd : UInt32, rn : UInt32, shift : Int32) : Nil
      ubfm(sf, rd, rn, shift, sf ? 63 : 31)
    end

    # `asr rd, rn, #shift`
    def asr_imm(sf : Bool, rd : UInt32, rn : UInt32, shift : Int32) : Nil
      sbfm(sf, rd, rn, shift, sf ? 63 : 31)
    end

    # `ror rd, rn, #shift`
    def ror_imm(sf : Bool, rd : UInt32, rn : UInt32, shift : Int32) : Nil
      word(0x1380_0000_u32 | sf(sf) | (sf ? 1_u32 << 22 : 0_u32) | rn << 16 | shift.to_u32 << 10 | rn << 5 | rd)
    end

    # Sign extends the low *width* bits (8, 16 or 32) of *rn*.
    def sxt(sf : Bool, rd : UInt32, rn : UInt32, width : Int32) : Nil
      sbfm(sf, rd, rn, 0, width - 1)
    end

    {% for name, op in {csel: 0x1A80_0000, csinc: 0x1A80_0400, csinv: 0x5A80_0000, csneg: 0x5A80_0400} %}
      # `{{name}} rd, rn, rm, cond`
      def {{name}}(sf : Bool, rd : UInt32, rn : UInt32, rm : UInt32, cond : Cond) : Nil
        word({{op}}_u32 | sf(sf) | rm << 16 | cond.value << 12 | rn << 5 | rd)
      end
    {% end %}

    # `cset wd, cond`
    def cset(rd : UInt32, cond : Cond) : Nil
      csinc(false, rd, ZR, ZR, cond.invert)
    end

    # `csetm xd, cond`: all bits of *rd* are ones if *cond* holds.
    def csetm(rd : UInt32, cond : Cond) : Nil
      csinv(true, rd, ZR, ZR, cond.invert)
    end

    # :section: Moves

    # `mov rd, rm`
    def mov(sf : Bool, rd : UInt32, rm : UInt32) : Nil
      orr(sf, rd, ZR, rm)
    end

    # Copies to or from the stack pointer.
    def mov_sp(rd : UInt32, rn : UInt32) : Nil
      add_imm(true, rd, rn, 0_u64)
    end

    {% for name, op in {movn: 0x1280_0000, movz: 0x5280_0000, movk: 0x7280_0000} %}
      # `{{name}} rd, #imm, lsl #(16 * half)`
      def {{name}}(sf : Bool, rd : UInt32, imm : UInt32, half : Int32 = 0) : Nil
        word({{op}}_u32 | sf(sf) | half.to_u32 << 21 | (imm & 0xFFFF) << 5 | rd)
      end
    {% end %}

    # Loads any constant in as few instructions as possible.
    def mov_imm(rd : UInt32, value : UInt64) : Nil
      halves = StaticArray(UInt32, 4).new { |i| ((value >> (16 * i)) & 0xFFFF).to_u32 }
      if value != 0 && halves.count(&.!=(0)) > 1 && halves.count(&.!=(0xFFFF)) > 1
        return if orr_imm(true, rd, ZR, value)
      end
      inverted = halves.count(0xFFFF_u32) > halves.count(0_u32)
      skip = inverted ? 0xFFFF_u32 : 0_u32
      first = true
      halves.each_with_index do |half, i|
        next if half == skip
        if !first
          movk(true, rd, half, i)
        elsif inverted
          movn(true, rd, ~half, i)
        else
          movz(true, rd, half, i)
        end
        first = false
      end
      return unless first
      inverted ? movn(true, rd, 0_u32) : movz(true, rd, 0_u32)
    end

    # :section: Memory

    # Loads or stores with a byte offset. *size* is log2 of the access size and
    # *opc* selects the operation: 0 store, 1 load, 2 load sign extended to 64
    # bits, 3 load sign extended to 32 bits. Returns false, emitting nothing,
    # if *offset* has no encoding.
    def ldst(size : Int32, opc : UInt32, rt : UInt32, rn : UInt32, offset : Int64, fp : Bool = false) : Bool
      raw_ldst(size, size.to_u32 << 30 | (fp ? 1_u32 << 26 : 0_u32) | opc << 22, rt, rn, offset)
    end

    # Loads or stores a 128-bit register with a byte offset, like `ldst`.
    def ldst_q(load : Bool, rt : UInt32, rn : UInt32, offset : Int64) : Bool
      raw_ldst(4, 1_u32 << 26 | (load ? 3_u32 : 2_u32) << 22, rt, rn, offset)
    end

    private def raw_ldst(scale : Int32, op : UInt32, rt : UInt32, rn : UInt32, offset : Int64) : Bool
      if offset >= 0 && offset & ((1 << scale) - 1) == 0 && offset >> scale < 4096
        word(0x3900_0000_u32 | op | (offset >> scale).to_u32 << 10 | rn << 5 | rt)
      elsif -256 <= offset < 256
        word(0x3800_0000_u32 | op | (offset & 0x1FF).to_u32 << 12 | rn << 5 | rt)
      else
        return false
      end
      true
    end

    # `ldr`/`str` with a register offset, `[rn, rm]` or `[rn, rm, lsl #size]`. With
    # *narrow*, only the lower half of *rm* counts: `[rn, wm, uxtw]`.
    def ldst_reg(size : Int32, opc : UInt32, rt : UInt32, rn : UInt32, rm : UInt32, fp : Bool = false, scaled : Bool = false,
                 narrow : Bool = false) : Nil
      word((narrow ? 0x3820_4800_u32 : 0x3820_6800_u32) | size.to_u32 << 30 | (fp ? 1_u32 << 26 : 0_u32) | opc << 22 | rm << 16 |
           (scaled ? 1_u32 << 12 : 0_u32) | rn << 5 | rt)
    end

    # `ldr`/`str` of a 128-bit register with a register offset, like `#ldst_reg`.
    def ldst_q_reg(load : Bool, rt : UInt32, rn : UInt32, rm : UInt32, narrow : Bool = false) : Nil
      word((narrow ? 0x3CA0_4800_u32 : 0x3CA0_6800_u32) | (load ? 1_u32 << 22 : 0_u32) | rm << 16 | rn << 5 | rt)
    end

    # Loads a 64-bit register.
    def ldr(rt : UInt32, rn : UInt32, offset : Int64 = 0_i64) : Nil
      ldst(3, 1_u32, rt, rn, offset) || raise EncodingError.new("Offset #{offset} out of range")
    end

    # Stores a 64-bit register.
    def str(rt : UInt32, rn : UInt32, offset : Int64 = 0_i64) : Nil
      ldst(3, 0_u32, rt, rn, offset) || raise EncodingError.new("Offset #{offset} out of range")
    end

    {% for name, op in {stp: 0x2900_0000, ldp: 0x2940_0000, stp_pre: 0x2980_0000, ldp_post: 0x28C0_0000} %}
      # Loads or stores two 64-bit registers; `pre` and `post` update *rn*.
      def {{name}}(rt : UInt32, rt2 : UInt32, rn : UInt32, offset : Int32 = 0) : Nil
        word({{op}}_u32 | 0x8000_0000_u32 | bits(offset // 8, 7) << 15 | rt2 << 10 | rn << 5 | rt)
      end
    {% end %}

    {% for name, op in {stp_d: 0x6D00_0000, ldp_d: 0x6D40_0000} %}
      # Loads or stores two 64-bit floating point registers.
      def {{name}}(rt : UInt32, rt2 : UInt32, rn : UInt32, offset : Int32 = 0) : Nil
        word({{op}}_u32 | bits(offset // 8, 7) << 15 | rt2 << 10 | rn << 5 | rt)
      end
    {% end %}

    # :section: Atomic memory accesses

    {% for name, op in {ldar: 0x08DF_FC00, ldaxr: 0x085F_FC00} %}
      # `{{name}} rt, [rn]` of `8 << size` bits, zero extended.
      def {{name}}(size : Int32, rt : UInt32, rn : UInt32) : Nil
        word({{op}}_u32 | size.to_u32 << 30 | rn << 5 | rt)
      end
    {% end %}

    # `stlr rt, [rn]` of `8 << size` bits.
    def stlr(size : Int32, rt : UInt32, rn : UInt32) : Nil
      word(0x089F_FC00_u32 | size.to_u32 << 30 | rn << 5 | rt)
    end

    # `stlxr rs, rt, [rn]` of `8 << size` bits. *rs* becomes zero if it stored,
    # and must differ from the other registers.
    def stlxr(size : Int32, rs : UInt32, rt : UInt32, rn : UInt32) : Nil
      word(0x0800_FC00_u32 | size.to_u32 << 30 | rs << 16 | rn << 5 | rt)
    end

    # `dmb ish`
    def dmb_ish : Nil
      word(0xD503_3BBF_u32)
    end

    # `dmb ishst`, which keeps stores in order.
    def dmb_ishst : Nil
      word(0xD503_3ABF_u32)
    end

    # `yield`, a hint that the thread waits in a loop.
    def yield_hint : Nil
      word(0xD503_203F_u32)
    end

    # :section: Control flow

    # `b label`
    def b(target : Label) : Nil
      @fixups << {@code.size, target.id, Fix::Branch26, 0}
      word(0x1400_0000_u32)
    end

    # `bl label`
    def bl(target : Label) : Nil
      @fixups << {@code.size, target.id, Fix::Branch26, 0}
      word(0x9400_0000_u32)
    end

    # `b.cond label`
    def b_cond(cond : Cond, target : Label) : Nil
      @fixups << {@code.size, target.id, Fix::Branch19, 0}
      word(0x5400_0000_u32 | cond.value)
    end

    # `cbz rt, label`
    def cbz(sf : Bool, rt : UInt32, target : Label) : Nil
      @fixups << {@code.size, target.id, Fix::Branch19, 0}
      word(0x3400_0000_u32 | sf(sf) | rt)
    end

    # `cbnz rt, label`
    def cbnz(sf : Bool, rt : UInt32, target : Label) : Nil
      @fixups << {@code.size, target.id, Fix::Branch19, 0}
      word(0x3500_0000_u32 | sf(sf) | rt)
    end

    # Loads the address of *target*, which must be within 1 MiB.
    def adr(rd : UInt32, target : Label) : Nil
      @fixups << {@code.size, target.id, Fix::Adr21, 0}
      word(0x1000_0000_u32 | rd)
    end

    # Loads eight bytes stored at *target* into a floating point register,
    # or sixteen if *quad*.
    def ldr_literal(rt : UInt32, target : Label, quad : Bool = false) : Nil
      @fixups << {@code.size, target.id, Fix::Branch19, 0}
      word((quad ? 0x9C00_0000_u32 : 0x5C00_0000_u32) | rt)
    end

    # `ldr dt, target`, or `ldr qt, target` if *vector*.
    def ldr_label(vector : Bool, rt : UInt32, target : Label) : Nil
      @fixups << {@code.size, target.id, Fix::Branch19, 0}
      word((vector ? 0x9C00_0000_u32 : 0x5C00_0000_u32) | rt)
    end

    # Aligns what follows to *size* bytes.
    def align(size : Int32) : Nil
      while @code.size * 4 % size != 0
        word(0_u32)
      end
    end

    # Emits the 32-bit distance from *base* to *target*, for jump tables.
    def table_entry(target : Label, base : Label) : Nil
      @fixups << {@code.size, target.id, Fix::Table32, offset_of(base) // 4}
      word(0_u32)
    end

    # `br rn`
    def br(rn : UInt32) : Nil
      word(0xD61F_0000_u32 | rn << 5)
    end

    # `blr rn`
    def blr(rn : UInt32) : Nil
      word(0xD63F_0000_u32 | rn << 5)
    end

    # `ret`
    def ret : Nil
      word(0xD65F_03C0_u32)
    end

    # `brk #imm`
    def brk(imm : UInt32 = 0_u32) : Nil
      word(0xD420_0000_u32 | imm << 5)
    end

    # :section: Speculation

    # `dsb sy` and `isb`: nothing after them runs ahead. Belongs after a jump that
    # the processor might run past.
    def speculation_barrier : Nil
      word(0xD503_3F9F_u32)
      word(0xD503_3FDF_u32)
    end

    # :section: Scalar floating point

    private def ftype(double : Bool) : UInt32
      double ? 1_u32 << 22 : 0_u32
    end

    {% for name, op in {fmul: 0x1E20_0800, fdiv: 0x1E20_1800, fadd: 0x1E20_2800, fsub: 0x1E20_3800,
                        fmax: 0x1E20_4800, fmin: 0x1E20_5800} %}
      # `{{name}} rd, rn, rm`
      def {{name}}(double : Bool, rd : UInt32, rn : UInt32, rm : UInt32) : Nil
        word({{op}}_u32 | ftype(double) | rm << 16 | rn << 5 | rd)
      end
    {% end %}

    {% for name, op in {fmov: 0x1E20_4000, fabs: 0x1E20_C000, fneg: 0x1E21_4000, fsqrt: 0x1E21_C000,
                        frintn: 0x1E24_4000, frintp: 0x1E24_C000, frintm: 0x1E25_4000, frintz: 0x1E25_C000} %}
      # `{{name}} rd, rn`
      def {{name}}(double : Bool, rd : UInt32, rn : UInt32) : Nil
        word({{op}}_u32 | ftype(double) | rn << 5 | rd)
      end
    {% end %}

    # Converts from double to single precision, or the reverse if *to_double*.
    def fcvt(to_double : Bool, rd : UInt32, rn : UInt32) : Nil
      word((to_double ? 0x1E22_C000_u32 : 0x1E62_4000_u32) | rn << 5 | rd)
    end

    # `fcmp rn, rm`
    def fcmp(double : Bool, rn : UInt32, rm : UInt32) : Nil
      word(0x1E20_2000_u32 | ftype(double) | rm << 16 | rn << 5)
    end

    # `fcsel rd, rn, rm, cond`
    def fcsel(double : Bool, rd : UInt32, rn : UInt32, rm : UInt32, cond : Cond) : Nil
      word(0x1E20_0C00_u32 | ftype(double) | rm << 16 | cond.value << 12 | rn << 5 | rd)
    end

    {% for name, op in {scvtf: 0x1E22_0000, ucvtf: 0x1E23_0000, fcvtzs: 0x1E38_0000, fcvtzu: 0x1E39_0000} %}
      # Converts between an integer register, 64-bit if *sf*, and a floating
      # point register. Conversions to integers saturate.
      def {{name}}(sf : Bool, double : Bool, rd : UInt32, rn : UInt32) : Nil
        word({{op}}_u32 | sf(sf) | ftype(double) | rn << 5 | rd)
      end
    {% end %}

    # Copies the bits of an integer register to a floating point register.
    def fmov_from_int(double : Bool, vd : UInt32, rn : UInt32) : Nil
      word(0x1E27_0000_u32 | sf(double) | ftype(double) | rn << 5 | vd)
    end

    # Copies the bits of a floating point register to an integer register.
    def fmov_to_int(double : Bool, rd : UInt32, vn : UInt32) : Nil
      word(0x1E26_0000_u32 | sf(double) | ftype(double) | vn << 5 | rd)
    end

    # :section: Vectors
    #
    # *size* is log2 of the lane size in bytes. Instructions work on all 128
    # bits unless stated otherwise.

    # Three registers of the same shape. *u* and *op* select the instruction.
    def simd_same(u : Int32, size : Int32, op : Int32, rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      word(0x4E20_0400_u32 | u.to_u32 << 29 | size.to_u32 << 22 | rm << 16 | op.to_u32 << 11 | rn << 5 | rd)
    end

    # Two registers of the same shape. *q* false works on the low 64 bits.
    def simd_misc(u : Int32, size : Int32, op : Int32, rd : UInt32, rn : UInt32, q : Bool = true) : Nil
      word(0x0E20_0800_u32 | (q ? 1_u32 << 30 : 0_u32) | u.to_u32 << 29 | size.to_u32 << 22 |
           op.to_u32 << 12 | rn << 5 | rd)
    end

    # Widening operations. *high* reads the upper half of the operands.
    def simd_diff(u : Int32, size : Int32, op : Int32, rd : UInt32, rn : UInt32, rm : UInt32, high : Bool = false) : Nil
      word(0x0E20_0000_u32 | (high ? 1_u32 << 30 : 0_u32) | u.to_u32 << 29 | size.to_u32 << 22 | rm << 16 |
           op.to_u32 << 12 | rn << 5 | rd)
    end

    # Reductions over all lanes.
    def simd_across(u : Int32, size : Int32, op : Int32, rd : UInt32, rn : UInt32) : Nil
      word(0x4E30_0800_u32 | u.to_u32 << 29 | size.to_u32 << 22 | op.to_u32 << 12 | rn << 5 | rd)
    end

    # Shifts by an immediate, given as the `immh:immb` field.
    def simd_shift_imm(u : Int32, imm : Int32, op : Int32, rd : UInt32, rn : UInt32, q : Bool = true) : Nil
      word(0x0F00_0400_u32 | (q ? 1_u32 << 30 : 0_u32) | u.to_u32 << 29 | imm.to_u32 << 16 |
           op.to_u32 << 11 | rn << 5 | rd)
    end

    # Copies a general register to every lane.
    def dup(size : Int32, rd : UInt32, rn : UInt32) : Nil
      word(0x4E00_0C00_u32 | 1_u32 << (16 + size) | rn << 5 | rd)
    end

    # Copies one lane to every lane.
    def dup_lane(size : Int32, rd : UInt32, rn : UInt32, lane : Int32) : Nil
      word(0x4E00_0400_u32 | lane_field(size, lane) << 16 | rn << 5 | rd)
    end

    # Copies a general register to one lane.
    def ins(size : Int32, rd : UInt32, lane : Int32, rn : UInt32) : Nil
      word(0x4E00_1C00_u32 | lane_field(size, lane) << 16 | rn << 5 | rd)
    end

    # Copies lane *from* of *rn* to lane *lane* of *rd*.
    def ins_lane(size : Int32, rd : UInt32, lane : Int32, rn : UInt32, from : Int32) : Nil
      word(0x6E00_0400_u32 | lane_field(size, lane) << 16 | (from << size).to_u32 << 11 | rn << 5 | rd)
    end

    # Copies one lane to a general register, zero extended.
    def umov(size : Int32, rd : UInt32, rn : UInt32, lane : Int32) : Nil
      word((size == 3 ? 0x4E00_3C00_u32 : 0x0E00_3C00_u32) | lane_field(size, lane) << 16 | rn << 5 | rd)
    end

    # Copies one lane to a 32-bit general register, sign extended.
    def smov(size : Int32, rd : UInt32, rn : UInt32, lane : Int32) : Nil
      word(0x0E00_2C00_u32 | lane_field(size, lane) << 16 | rn << 5 | rd)
    end

    private def lane_field(size : Int32, lane : Int32) : UInt32
      ((lane << (size + 1)) | (1 << size)).to_u32
    end

    {% for name, op in {vand: 0x4E20_1C00, vbic: 0x4E60_1C00, vorr: 0x4EA0_1C00, veor: 0x6E20_1C00,
                        vbsl: 0x6E60_1C00} %}
      # Bitwise operation on all 128 bits.
      def {{name}}(rd : UInt32, rn : UInt32, rm : UInt32) : Nil
        word({{op}}_u32 | rm << 16 | rn << 5 | rd)
      end
    {% end %}

    # Inverts all 128 bits.
    def vnot(rd : UInt32, rn : UInt32) : Nil
      word(0x6E20_5800_u32 | rn << 5 | rd)
    end

    # Copies all 128 bits.
    def vmov(rd : UInt32, rn : UInt32) : Nil
      vorr(rd, rn, rn)
    end

    # Clears all 128 bits.
    def vzero(rd : UInt32) : Nil
      word(0x4F00_E400_u32 | rd)
    end

    # Looks up each byte of *rm* in a table of *count* registers from *rn*.
    def tbl(rd : UInt32, rn : UInt32, rm : UInt32, count : Int32 = 1) : Nil
      word(0x4E00_0000_u32 | rm << 16 | (count - 1).to_u32 << 13 | rn << 5 | rd)
    end

    # `zip1`, `uzp1` and similar: *op* 1 uzp1, 3 zip1, 5 uzp2, 7 zip2.
    def permute(size : Int32, op : Int32, rd : UInt32, rn : UInt32, rm : UInt32) : Nil
      word(0x4E00_0800_u32 | size.to_u32 << 22 | rm << 16 | op.to_u32 << 12 | rn << 5 | rd)
    end
  end
end
