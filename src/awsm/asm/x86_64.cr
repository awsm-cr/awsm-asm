require "./label"

module Awsm::Asm
  # Assembler for x86-64 with SSE up to 4.1.
  #
  # Registers are plain numbers from 0 to 15, in hardware order. Integer
  # instructions take `wide`: true for 64-bit operands, false for 32-bit
  # operands, which clear the upper half of the destination.
  #
  # ```
  # masm = Awsm::Asm::X86_64.new
  # masm.mov_imm(Awsm::Asm::X86_64::RAX, 42_u64)
  # masm.ret
  # code = Awsm::Asm::ExecutableBuffer.new(masm.finish)
  # Proc(Int64).new(code.pointer, Pointer(Void).null).call # => 42
  # ```
  class X86_64
    RAX =  0_u32
    RCX =  1_u32
    RDX =  2_u32
    RBX =  3_u32
    RSP =  4_u32
    RBP =  5_u32
    RSI =  6_u32
    RDI =  7_u32
    R8  =  8_u32
    R9  =  9_u32
    R10 = 10_u32
    R11 = 11_u32
    R12 = 12_u32
    R13 = 13_u32
    R14 = 14_u32
    R15 = 15_u32

    # Condition codes.
    enum Cond : UInt8
      O  =  0
      NO =  1
      B  =  2
      AE =  3
      E  =  4
      NE =  5
      BE =  6
      A  =  7
      S  =  8
      NS =  9
      P  = 10
      NP = 11
      L  = 12
      GE = 13
      LE = 14
      G  = 15

      # The opposite condition.
      def invert : Cond
        Cond.new(value ^ 1)
      end
    end

    # Two-operand arithmetic instructions.
    enum Alu : UInt8
      Add = 0
      Or  = 1
      Adc = 2
      Sbb = 3
      And = 4
      Sub = 5
      Xor = 6
      Cmp = 7
    end

    # Shift and rotate instructions.
    enum Shift : UInt8
      Rol = 0
      Ror = 1
      Shl = 4
      Shr = 5
      Sar = 7
    end

    # Mandatory prefix of an SSE instruction.
    enum Prefix : UInt8
      None =    0
      P66  = 0x66
      F2   = 0xF2
      F3   = 0xF3
    end

    # A memory operand: `[base + index * scale + disp]`.
    struct Mem
      getter base : UInt32
      getter index : UInt32?
      getter scale : Int32
      getter disp : Int32

      # *scale* is log2 of the index multiplier.
      def initialize(@base : UInt32, @disp : Int32 = 0, @index : UInt32? = nil, @scale : Int32 = 0)
      end
    end

    # A register number or a memory operand.
    alias Operand = UInt32 | Mem

    @code : Array(UInt8)
    @labels = [] of Int32
    @fixups = [] of {Int32, Int32, Int32}

    def initialize(capacity : Int32 = 1024)
      @code = Array(UInt8).new(capacity)
    end

    # Current offset in bytes.
    def offset : Int32
      @code.size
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
      at = @labels[label.id]
      raise EncodingError.new("Label was never bound") if at < 0
      at
    end

    # Resolves branches and returns the machine code.
    def finish : Bytes
      @fixups.each do |at, label, base|
        IO::ByteFormat::LittleEndian.encode(offset_of(Label.new(label)) - base, Slice.new(@code.to_unsafe + at, 4))
      end
      @fixups.clear
      Bytes.new(@code.size).tap { |bytes| @code.to_unsafe.copy_to(bytes.to_unsafe, bytes.size) }
    end

    # Appends one byte.
    def byte(value : Int) : Nil
      @code << value.to_u8!
    end

    # Appends a 32-bit value.
    def dword(value : Int) : Nil
      value = value.to_u32!
      4.times { |i| byte(value >> (8 * i)) }
    end

    # Appends a 64-bit value.
    def qword(value : UInt64) : Nil
      8.times { |i| byte(value >> (8 * i)) }
    end

    # Fills up with instructions that do nothing until the offset is a multiple of
    # *size*, a power of two.
    def align(size : Int32) : Nil
      missing = -offset & (size - 1)
      while missing > 0
        count = Math.min(missing, 9)
        missing -= count
        case count
        when 1 then byte(0x90)
        when 2 then byte(0x66); byte(0x90)
        else
          if count == 6 || count == 9
            byte(0x66)
            count -= 1
          end
          # `nop [rax + rax + disp]`, with parts left out.
          byte(0x0F)
          byte(0x1F)
          modrm = {0x00, 0x40, 0x44, 0, 0x80, 0x84}[count - 3]
          byte(modrm)
          byte(0) if modrm & 7 == 4
          (count - (modrm & 7 == 4 ? 4 : 3)).times { byte(0) }
        end
      end
    end

    private def fixup(target : Label) : Nil
      @fixups << {@code.size, target.id, @code.size + 4}
      dword(0)
    end

    private def rex(wide : Bool, reg : UInt32, rm : Operand, byte_regs : Bool = false) : Nil
      value = 0x40_u8
      value |= 8 if wide
      value |= 4 if reg >= 8
      case rm
      in UInt32
        value |= 1 if rm >= 8
        force = byte_regs && (rm >= 4 || reg >= 4)
      in Mem
        value |= 1 if rm.base >= 8
        value |= 2 if rm.index.try(&.>=(8))
        force = byte_regs && reg >= 4
      end
      byte(value) if value != 0x40 || force
    end

    private def modrm(reg : UInt32, rm : Operand) : Nil
      reg_bits = (reg & 7) << 3
      case rm
      in UInt32
        byte(0xC0_u32 | reg_bits | (rm & 7))
      in Mem
        disp = rm.disp
        mod = if disp == 0 && rm.base & 7 != 5
                0x00_u32
              elsif -128 <= disp <= 127
                0x40_u32
              else
                0x80_u32
              end
        if index = rm.index
          raise EncodingError.new("rsp cannot be an index") if index == RSP
          byte(mod | reg_bits | 4)
          byte(rm.scale.to_u32 << 6 | (index & 7) << 3 | (rm.base & 7))
        elsif rm.base & 7 == 4
          byte(mod | reg_bits | 4)
          byte(0x24)
        else
          byte(mod | reg_bits | (rm.base & 7))
        end
        case mod
        when 0x40 then byte(disp)
        when 0x80 then dword(disp)
        end
      end
    end

    private def op(wide : Bool, opcode : Int, reg : UInt32, rm : Operand) : Nil
      rex(wide, reg, rm)
      byte(opcode)
      modrm(reg, rm)
    end

    private def op0f(wide : Bool, opcode : Int, reg : UInt32, rm : Operand, byte_regs : Bool = false) : Nil
      rex(wide, reg, rm, byte_regs)
      byte(0x0F)
      byte(opcode)
      modrm(reg, rm)
    end

    # :section: Integer arithmetic

    # `op dst, src`
    def alu(op : Alu, wide : Bool, dst : UInt32, src : Operand) : Nil
      case src
      in UInt32 then op(wide, op.value << 3 | 1, src, dst)
      in Mem    then op(wide, op.value << 3 | 3, dst, src)
      end
    end

    # `op dst, src`
    def alu(op : Alu, wide : Bool, dst : Mem, src : UInt32) : Nil
      op(wide, op.value << 3 | 1, src, dst)
    end

    # `op dst, imm`, where a 64-bit operation sign extends *imm*.
    def alu_imm(op : Alu, wide : Bool, dst : Operand, imm : Int32) : Nil
      if -128 <= imm <= 127
        op(wide, 0x83, op.value.to_u32, dst)
        byte(imm)
      else
        op(wide, 0x81, op.value.to_u32, dst)
        dword(imm)
      end
    end

    # `test a, b`
    def test(wide : Bool, a : UInt32, b : UInt32) : Nil
      op(wide, 0x85, b, a)
    end

    # `test a, imm`, with a 32-bit constant.
    def test_imm(a : UInt32, imm : Int32) : Nil
      op(false, 0xF7, 0_u32, a)
      dword(imm)
    end

    # `imul dst, src`
    def imul(wide : Bool, dst : UInt32, src : Operand) : Nil
      op0f(wide, 0xAF, dst, src)
    end

    # `imul dst, src, imm`
    def imul_imm(wide : Bool, dst : UInt32, src : Operand, imm : Int32) : Nil
      op(wide, 0x69, dst, src)
      dword(imm)
    end

    # `rdx:rax = rax * factor`, for unsigned 64-bit numbers.
    def mul_wide(factor : UInt32) : Nil
      op(true, 0xF7, 4_u32, factor)
    end

    # `rdx:rax = rax * factor`, for signed 64-bit numbers.
    def imul_wide(factor : UInt32) : Nil
      op(true, 0xF7, 5_u32, factor)
    end

    # Unsigned division of `rdx:rax`.
    def div(wide : Bool, divisor : UInt32) : Nil
      op(wide, 0xF7, 6_u32, divisor)
    end

    # Signed division of `rdx:rax`.
    def idiv(wide : Bool, divisor : UInt32) : Nil
      op(wide, 0xF7, 7_u32, divisor)
    end

    # Sign extends `rax` into `rdx`.
    def cdq(wide : Bool) : Nil
      byte(0x48) if wide
      byte(0x99)
    end

    # `neg dst`
    def neg(wide : Bool, dst : UInt32) : Nil
      op(wide, 0xF7, 3_u32, dst)
    end

    # `not dst`
    def not(wide : Bool, dst : UInt32) : Nil
      op(wide, 0xF7, 2_u32, dst)
    end

    # Shifts by `cl`.
    def shift_cl(op : Shift, wide : Bool, dst : UInt32) : Nil
      op(wide, 0xD3, op.value.to_u32, dst)
    end

    # Shifts by a constant.
    def shift_imm(op : Shift, wide : Bool, dst : UInt32, count : Int32) : Nil
      op(wide, 0xC1, op.value.to_u32, dst)
      byte(count)
    end

    # `bsr dst, src`
    def bsr(wide : Bool, dst : UInt32, src : UInt32) : Nil
      op0f(wide, 0xBD, dst, src)
    end

    # `bsf dst, src`
    def bsf(wide : Bool, dst : UInt32, src : UInt32) : Nil
      op0f(wide, 0xBC, dst, src)
    end

    # `btc dst, bit`: inverts one bit.
    def btc_imm(wide : Bool, dst : UInt32, bit : Int32) : Nil
      op0f(wide, 0xBA, 7_u32, dst)
      byte(bit)
    end

    # `btr dst, bit`: clears one bit.
    def btr_imm(wide : Bool, dst : UInt32, bit : Int32) : Nil
      op0f(wide, 0xBA, 6_u32, dst)
      byte(bit)
    end

    # `setcc dst`, which only writes the low byte.
    def setcc(cond : Cond, dst : UInt32) : Nil
      op0f(false, 0x90 | cond.value, 0_u32, dst, byte_regs: true)
    end

    # `cmovcc dst, src`
    def cmov(cond : Cond, wide : Bool, dst : UInt32, src : Operand) : Nil
      op0f(wide, 0x40 | cond.value, dst, src)
    end

    # :section: Moves

    # `mov dst, src`
    def mov(wide : Bool, dst : UInt32, src : UInt32) : Nil
      op(wide, 0x89, src, dst)
    end

    # Loads any constant with the shortest encoding.
    def mov_imm(dst : UInt32, value : UInt64) : Nil
      if value == 0
        alu(Alu::Xor, false, dst, dst)
      else
        mov_imm_keep_flags(dst, value)
      end
    end

    # Like `mov_imm`, without changing the flags.
    def mov_imm_keep_flags(dst : UInt32, value : UInt64) : Nil
      if value <= UInt32::MAX
        rex(false, 0_u32, dst)
        byte(0xB8_u32 | (dst & 7))
        dword(value)
      elsif value.to_i64! >= Int32::MIN && value.to_i64! < 0
        op(true, 0xC7, 0_u32, dst)
        dword(value)
      else
        rex(true, 0_u32, dst)
        byte(0xB8_u32 | (dst & 7))
        qword(value)
      end
    end

    # Loads 32 or 64 bits.
    def load(wide : Bool, dst : UInt32, mem : Mem) : Nil
      op(wide, 0x8B, dst, mem)
    end

    # Stores 32 or 64 bits.
    def store(wide : Bool, mem : Mem, src : UInt32) : Nil
      op(wide, 0x89, src, mem)
    end

    # Stores a sign extended 32-bit constant.
    def store_imm(wide : Bool, mem : Mem, imm : Int32) : Nil
      op(wide, 0xC7, 0_u32, mem)
      dword(imm)
    end

    # Stores the low byte.
    def store8(mem : Mem, src : UInt32) : Nil
      rex(false, src, mem, byte_regs: true)
      byte(0x88)
      modrm(src, mem)
    end

    # Stores the low 16 bits.
    def store16(mem : Mem, src : UInt32) : Nil
      byte(0x66)
      op(false, 0x89, src, mem)
    end

    # :section: Atomic memory accesses

    # Exchanges the low *bits* of *reg* with memory.
    def xchg(bits : Int32, mem : Mem, reg : UInt32) : Nil
      byte(0x66) if bits == 16
      rex(bits == 64, reg, mem, byte_regs: bits == 8)
      byte(bits == 8 ? 0x86 : 0x87)
      modrm(reg, mem)
    end

    {% for name, opcode in {xadd: 0xC0, cmpxchg: 0xB0} %}
      # `lock {{name}} mem, reg` of *bits* bits.
      def lock_{{name}}(bits : Int32, mem : Mem, reg : UInt32) : Nil
        byte(0x66) if bits == 16
        byte(0xF0)
        op0f(bits == 64, bits == 8 ? {{opcode}} : {{opcode}} + 1, reg, mem, byte_regs: bits == 8)
      end
    {% end %}

    # `mfence`
    def mfence : Nil
      byte(0x0F)
      byte(0xAE)
      byte(0xF0)
    end

    # `pause`, a hint that the thread waits in a loop.
    def pause : Nil
      byte(0xF3)
      byte(0x90)
    end

    # :section: Extensions

    # Zero extends 8 or 16 bits.
    def movzx(bits : Int32, dst : UInt32, src : Operand) : Nil
      op0f(false, bits == 8 ? 0xB6 : 0xB7, dst, src, byte_regs: bits == 8 && src.is_a?(UInt32))
    end

    # Sign extends 8, 16 or 32 bits.
    def movsx(wide : Bool, bits : Int32, dst : UInt32, src : Operand) : Nil
      if bits == 32
        op(true, 0x63, dst, src)
      else
        op0f(wide, bits == 8 ? 0xBE : 0xBF, dst, src, byte_regs: bits == 8 && src.is_a?(UInt32))
      end
    end

    # `lea dst, mem`
    def lea(wide : Bool, dst : UInt32, mem : Mem) : Nil
      op(wide, 0x8D, dst, mem)
    end

    # Loads the address of *target*.
    def lea_label(dst : UInt32, target : Label) : Nil
      byte(dst >= 8 ? 0x4C : 0x48)
      byte(0x8D)
      byte((dst & 7) << 3 | 5)
      fixup(target)
    end

    # `push src`
    def push(src : UInt32) : Nil
      byte(0x41) if src >= 8
      byte(0x50_u32 | (src & 7))
    end

    # `pop dst`
    def pop(dst : UInt32) : Nil
      byte(0x41) if dst >= 8
      byte(0x58_u32 | (dst & 7))
    end

    # :section: Control flow

    # `jmp label`
    def jmp(target : Label) : Nil
      byte(0xE9)
      fixup(target)
    end

    # `jcc label`
    def jcc(cond : Cond, target : Label) : Nil
      byte(0x0F)
      byte(0x80 | cond.value)
      fixup(target)
    end

    # `call label`
    def call(target : Label) : Nil
      byte(0xE8)
      fixup(target)
    end

    # `jmp rm`
    def jmp_indirect(target : Operand) : Nil
      op(false, 0xFF, 4_u32, target)
    end

    # `call rm`
    def call_indirect(target : Operand) : Nil
      op(false, 0xFF, 2_u32, target)
    end

    # Emits the 32-bit distance from *base* to *target*, for jump tables.
    def table_entry(target : Label, base : Label) : Nil
      @fixups << {@code.size, target.id, offset_of(base)}
      dword(0)
    end

    # `ret`
    def ret : Nil
      byte(0xC3)
    end

    # `int3`. After a jump, keeps the processor from running past it.
    def int3 : Nil
      byte(0xCC)
    end

    # `ud2`
    def ud2 : Nil
      byte(0x0F)
      byte(0x0B)
    end

    # :section: SSE

    # An SSE instruction from the `0F` map. *wide* sets `REX.W`, for moves and
    # conversions that involve a 64-bit general register.
    def sse(prefix : Prefix, opcode : Int, dst : UInt32, src : Operand, wide : Bool = false) : Nil
      byte(prefix.value) unless prefix.none?
      op0f(wide, opcode, dst, src)
    end

    # An SSE instruction whose operand is the memory at *src*.
    def sse_label(prefix : Prefix, opcode : Int, dst : UInt32, src : Label) : Nil
      byte(prefix.value) unless prefix.none?
      byte(0x44) if dst >= 8
      byte(0x0F)
      byte(opcode)
      byte((dst & 7) << 3 | 5)
      fixup(src)
    end

    # An SSE instruction from the `0F 38` map.
    def sse38(opcode : Int, dst : UInt32, src : Operand) : Nil
      byte(0x66)
      rex(false, dst, src)
      byte(0x0F)
      byte(0x38)
      byte(opcode)
      modrm(dst, src)
    end

    # An SSE instruction from the `0F 3A` map, which ends in an immediate.
    def sse3a(opcode : Int, dst : UInt32, src : Operand, imm : Int, wide : Bool = false, byte_regs : Bool = false) : Nil
      byte(0x66)
      rex(wide, dst, src, byte_regs)
      byte(0x0F)
      byte(0x3A)
      byte(opcode)
      modrm(dst, src)
      byte(imm)
    end

    # An SSE instruction from the `0F` map that ends in an immediate.
    def sse_imm(prefix : Prefix, opcode : Int, dst : UInt32, src : Operand, imm : Int) : Nil
      sse(prefix, opcode, dst, src)
      byte(imm)
    end

    # Copies all 128 bits.
    def movaps(dst : UInt32, src : UInt32) : Nil
      sse(Prefix::None, 0x28, dst, src)
    end
  end
end
