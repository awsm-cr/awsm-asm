require "./spec_helper"

private alias X = Awsm::Asm::X86_64
private alias M = X::Mem

private def x86(encodings, text : String, & : X ->)
  code = X.new
  yield code
  encodings.check(text, code.finish)
end

describe Awsm::Asm::X86_64 do
  encodings = Encodings.new("x86_64", %w[-triple=x86_64 -x86-asm-syntax=intel -output-asm-variant=1])
  after_all { encodings.save }

  it "encodes integer arithmetic" do
    {% for name in %w[add or adc sbb and sub xor cmp] %}
      x86(encodings, "{{name.id}} rax, r9", &.alu(X::Alu::{{name.id.capitalize}}, true, 0, 9_u32))
      x86(encodings, "{{name.id}} r8d, dword ptr [rbx + 4]", &.alu(X::Alu::{{name.id.capitalize}}, false, 8, M.new(3, 4)))
      x86(encodings, "{{name.id}} qword ptr [r10 + 8], r9", &.alu(X::Alu::{{name.id.capitalize}}, true, M.new(10, 8), 9_u32))
      x86(encodings, "{{name.id}} rbx, 5", &.alu_imm(X::Alu::{{name.id.capitalize}}, true, 3_u32, 5))
      x86(encodings, "{{name.id}} ebx, 500", &.alu_imm(X::Alu::{{name.id.capitalize}}, false, 3_u32, 500))
    {% end %}
    x86(encodings, "test rsi, rdi", &.test(true, 6, 7))
    x86(encodings, "imul eax, r12d", &.imul(false, 0, 12_u32))
    x86(encodings, "imul rax, rcx, 1000", &.imul_imm(true, 0, 1_u32, 1000))
    x86(encodings, "div r9", &.div(true, 9))
    x86(encodings, "mul r10", &.mul_wide(10))
    x86(encodings, "imul r9", &.imul_wide(9))
    x86(encodings, "idiv ecx", &.idiv(false, 1))
    x86(encodings, "cqo", &.cdq(true))
    x86(encodings, "cdq", &.cdq(false))
    x86(encodings, "neg r10", &.neg(true, 10))
    x86(encodings, "not eax", &.not(false, 0))
    {% for name in %w[rol ror shl shr sar] %}
      x86(encodings, "{{name.id}} r9, cl", &.shift_cl(X::Shift::{{name.id.capitalize}}, true, 9))
      x86(encodings, "{{name.id}} eax, 7", &.shift_imm(X::Shift::{{name.id.capitalize}}, false, 0, 7))
    {% end %}
    x86(encodings, "bsr rax, r8", &.bsr(true, 0, 8))
    x86(encodings, "bsf eax, ecx", &.bsf(false, 0, 1))
    x86(encodings, "btc r8, 63", &.btc_imm(true, 8, 63))
    x86(encodings, "btr eax, 31", &.btr_imm(false, 0, 31))
    x86(encodings, "sete sil", &.setcc(X::Cond::E, 6))
    x86(encodings, "seta r9b", &.setcc(X::Cond::A, 9))
    x86(encodings, "setb al", &.setcc(X::Cond::B, 0))
    x86(encodings, "cmovl rax, r9", &.cmov(X::Cond::L, true, 0, 9_u32))
  end

  it "encodes moves" do
    x86(encodings, "mov rax, r15", &.mov(true, 0, 15))
    x86(encodings, "xor eax, eax", &.mov_imm(0, 0))
    x86(encodings, "mov r9d, 5", &.mov_imm(9, 5))
    x86(encodings, "mov eax, 0", &.mov_imm_keep_flags(0, 0))
    x86(encodings, "mov rax, -5", &.mov_imm(0, (-5_i64).to_u64!))
    x86(encodings, "movabs r10, 81985529216486895", &.mov_imm(10, 0x0123456789ABCDEF_u64))
    x86(encodings, "lea rax, [r13 + 4*rcx + 8]", &.lea(true, 0, M.new(13, 8, 1, 2)))
    x86(encodings, "push r12", &.push(12))
    x86(encodings, "pop rbx", &.pop(3))
    x86(encodings, "movzx eax, sil", &.movzx(8, 0, 6_u32))
    x86(encodings, "movzx r9d, word ptr [rax]", &.movzx(16, 9, M.new(0)))
    x86(encodings, "movsx rax, cl", &.movsx(true, 8, 0, 1_u32))
    x86(encodings, "movsx eax, word ptr [rax]", &.movsx(false, 16, 0, M.new(0)))
    x86(encodings, "movsxd rax, ecx", &.movsx(true, 32, 0, 1_u32))
  end

  it "encodes memory accesses" do
    x86(encodings, "mov rax, qword ptr [rsp + 8]", &.load(true, 0, M.new(4, 8)))
    x86(encodings, "mov eax, dword ptr [r12]", &.load(false, 0, M.new(12)))
    x86(encodings, "mov rax, qword ptr [rbp]", &.load(true, 0, M.new(5)))
    x86(encodings, "mov rax, qword ptr [r13]", &.load(true, 0, M.new(13)))
    x86(encodings, "mov rax, qword ptr [rbx + 4096]", &.load(true, 0, M.new(3, 4096)))
    x86(encodings, "mov qword ptr [rbx + 8*r12 - 1], r9", &.store(true, M.new(3, -1, 12, 3), 9))
    x86(encodings, "mov qword ptr [rbx], -1", &.store_imm(true, M.new(3), -1))
    x86(encodings, "mov byte ptr [rbx + rcx], sil", &.store8(M.new(3, 0, 1), 6))
    x86(encodings, "mov word ptr [r11], ax", &.store16(M.new(11), 0))
    expect_raises(Awsm::Asm::EncodingError) { X.new.load(true, 0, M.new(0, 0, X::RSP)) }
  end

  it "encodes atomic memory accesses" do
    x86(encodings, "xchg byte ptr [r10], sil", &.xchg(8, M.new(10), 6))
    x86(encodings, "xchg word ptr [r10], r11w", &.xchg(16, M.new(10), 11))
    x86(encodings, "xchg dword ptr [r12 + rax], ecx", &.xchg(32, M.new(12, 0, 0), 1))
    x86(encodings, "xchg qword ptr [r10], r11", &.xchg(64, M.new(10), 11))
    {% for name in %w[xadd cmpxchg] %}
      x86(encodings, "lock {{name.id}} byte ptr [r10], dil", &.lock_{{name.id}}(8, M.new(10), 7))
      x86(encodings, "lock {{name.id}} word ptr [r10], r9w", &.lock_{{name.id}}(16, M.new(10), 9))
      x86(encodings, "lock {{name.id}} dword ptr [rax], ecx", &.lock_{{name.id}}(32, M.new(0), 1))
      x86(encodings, "lock {{name.id}} qword ptr [r10], r11", &.lock_{{name.id}}(64, M.new(10), 11))
    {% end %}
    x86(encodings, "mfence", &.mfence)
    x86(encodings, "pause", &.pause)
    x86(encodings, "test r9d, 7", &.test_imm(9, 7))
    x86(encodings, "test edi, 3", &.test_imm(7, 3))
  end

  it "encodes control flow" do
    x86(encodings, "jmp r11", &.jmp_indirect(11_u32))
    x86(encodings, "call rax", &.call_indirect(0_u32))
    x86(encodings, "call qword ptr [r14 + 256]", &.call_indirect(M.new(14, 256)))
    x86(encodings, "ret", &.ret)
    x86(encodings, "ud2", &.ud2)
    x86(encodings, "int3", &.int3)
    code = X.new
    top, finish = code.label, code.label
    code.bind(top)
    code.jmp(finish)
    code.jcc(X::Cond::NE, top)
    code.call(top)
    code.lea_label(9, top)
    code.bind(finish)
    code.offset_of(finish).should eq(23)
    code.finish.hexstring.should eq("e912000000" + "0f85f5ffffff" + "e8f0ffffff" + "4c8d0de9ffffff")
  end

  it "encodes vectors" do
    x86(encodings, "paddd xmm1, xmm9", &.sse(X::Prefix::P66, 0xFE, 1, 9_u32))
    x86(encodings, "addsd xmm9, qword ptr [rax]", &.sse(X::Prefix::F2, 0x58, 9, M.new(0)))
    x86(encodings, "movaps xmm8, xmm2", &.movaps(8, 2))
    {"movaps xmm9, xmmword ptr [rip + 4]" => {X::Prefix::None, 0x28, 9_u32}, "movq xmm1, qword ptr [rip + 4]" => {X::Prefix::F3, 0x7E, 1_u32}}.each do |text, (prefix, opcode, register)|
      masm = X.new
      target = masm.label
      masm.sse_label(prefix, opcode, register, target)
      size = masm.offset
      masm.dword(0)
      masm.bind(target)
      encodings.check(text, masm.finish[0, size])
    end
    x86(encodings, "movq xmm1, rax", &.sse(X::Prefix::P66, 0x6E, 1, 0_u32, wide: true))
    x86(encodings, "pshufb xmm9, xmm2", &.sse38(0x00, 9, 2_u32))
    x86(encodings, "roundsd xmm1, xmm2, 9", &.sse3a(0x0B, 1, 2_u32, 9))
    x86(encodings, "pextrb esi, xmm1, 3", &.sse3a(0x14, 1, 6_u32, 3))
    x86(encodings, "pinsrb xmm1, byte ptr [rax], 3", &.sse3a(0x20, 1, M.new(0), 3))
    x86(encodings, "pextrq r8, xmm1, 1", &.sse3a(0x16, 1, 8_u32, 1, wide: true))
    x86(encodings, "pshufd xmm1, xmm2, 78", &.sse_imm(X::Prefix::P66, 0x70, 1, 2_u32, 78))
  end

  it "resolves jump tables" do
    code = X.new
    table, target = code.label, code.label
    code.bind(table)
    code.table_entry(target, table)
    code.qword(1)
    code.bind(target)
    code.finish.should eq(Bytes[12, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0])
    code.jmp(code.label)
    expect_raises(Awsm::Asm::EncodingError, "never bound") { code.finish }
  end

  it "fills up to a boundary with instructions that do nothing" do
    {"nop", "nop", "nop dword ptr [rax]", "nop dword ptr [rax]", "nop dword ptr [rax + rax]", "nop word ptr [rax + rax]",
     "nop dword ptr [rax]", "nop dword ptr [rax + rax]", "nop word ptr [rax + rax]"}.each_with_index(1) do |text, size|
      code = X.new
      (16 - size).times { code.ret }
      code.align(16)
      bytes = code.finish
      bytes.size.should eq 16
      nop = bytes[16 - size, size]
      decode_nop(nop).should eq({text, size})
      code = X.new
      code.align(32)
      code.offset.should eq 0
      code.ret
      code.align(32)
      code.offset.should eq 32
    end
  end
end

# The text and length of the instruction that *code* starts with.
private def decode_nop(code : Bytes) : {String, Int32}
  short = code[0] == 0x66
  code = code[1..] if short
  return {"nop", short ? 2 : 1} if code[0] == 0x90
  code[0, 2].should eq Bytes[0x0f, 0x1f]
  indexed = code[2] & 7 == 4
  size = 3 + (indexed ? 1 : 0) + {0, 1, 4}[code[2] >> 6] + (short ? 1 : 0)
  {"nop #{short ? "" : "d"}word ptr [rax#{" + rax" if indexed}]", size}
end
