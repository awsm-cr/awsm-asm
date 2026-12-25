require "./spec_helper"

private alias A = Awsm::Asm::AArch64

private def aarch64(encodings, text : String, & : A ->)
  code = A.new
  yield code
  encodings.check(text, code.finish)
end

describe Awsm::Asm::AArch64 do
  encodings = Encodings.new("aarch64", %w[-triple=aarch64 -mattr=+neon])
  after_all { encodings.save }

  it "encodes integer arithmetic" do
    {% for name in %w[add adds sub subs and bic orr orn eor ands udiv sdiv lslv lsrv asrv rorv] %}
      aarch64(encodings, "{{name.id}} x1, x2, x30", &.{{name.id}}(true, 1, 2, 30))
      aarch64(encodings, "{{name.id}} w1, w2, w30", &.{{name.id}}(false, 1, 2, 30))
    {% end %}
    {% for name in %w[add sub orr subs] %}
      aarch64(encodings, "{{name.id}} x1, x2, x3, lsl #4", &.{{name.id}}_lsl(true, 1, 2, 3, 4))
    {% end %}
    {% for name in %w[add adds sub subs] %}
      aarch64(encodings, "{{name.id}} x1, x2, #4095", &.{{name.id}}_imm(true, 1, 2, 4095))
      aarch64(encodings, "{{name.id}} w1, w2, #1, lsl #12", &.{{name.id}}_imm(false, 1, 2, 4096))
    {% end %}
    aarch64(encodings, "madd x1, x2, x3, x4", &.madd(true, 1, 2, 3, 4))
    aarch64(encodings, "msub w1, w2, w3, w4", &.msub(false, 1, 2, 3, 4))
    aarch64(encodings, "umulh x1, x2, x3", &.umulh(1, 2, 3))
    aarch64(encodings, "smulh x1, x2, x3", &.smulh(1, 2, 3))
    aarch64(encodings, "mul x1, x2, x3", &.mul(true, 1, 2, 3))
    aarch64(encodings, "cmp x1, x2", &.cmp(true, 1, 2))
    aarch64(encodings, "cmp w1, #7", &.cmp_imm(false, 1, 7))
    aarch64(encodings, "rbit x1, x2", &.rbit(true, 1, 2))
    aarch64(encodings, "clz w1, w2", &.clz(false, 1, 2))
  end

  it "encodes logical immediates" do
    {% for imm in %w[1 0xFF 0xFFFF0000 0x55555555 0x80000001 0x7FFFFFFF 0xFFFFFFFE] %}
      aarch64(encodings, "and w1, w2, {{imm.id}}", &.and_imm(false, 1, 2, {{imm.id}}).should(be_true))
    {% end %}
    aarch64(encodings, "orr x1, x2, #0xff00ff00ff00ff00", &.orr_imm(true, 1, 2, 0xff00ff00ff00ff00_u64))
    aarch64(encodings, "eor x1, x2, #0x8000000000000000", &.eor_imm(true, 1, 2, 0x8000000000000000_u64))
    aarch64(encodings, "ands x1, x2, #0x7ffffffffffffffe", &.ands_imm(true, 1, 2, 0x7ffffffffffffffe_u64))
    A.logical_imm(0_u64, true).should be_nil
    A.logical_imm(5_u64, true).should be_nil
    A.logical_imm(UInt64::MAX, true).should be_nil
    A.new.and_imm(true, 1, 1, 5).should be_false
  end

  it "encodes shifts and extensions" do
    aarch64(encodings, "lsl x1, x2, #5", &.lsl_imm(true, 1, 2, 5))
    aarch64(encodings, "lsl w1, w2, #31", &.lsl_imm(false, 1, 2, 31))
    aarch64(encodings, "lsr w1, w2, #5", &.lsr_imm(false, 1, 2, 5))
    aarch64(encodings, "asr x1, x2, #63", &.asr_imm(true, 1, 2, 63))
    aarch64(encodings, "ror x1, x2, #7", &.ror_imm(true, 1, 2, 7))
    aarch64(encodings, "ror w1, w2, #7", &.ror_imm(false, 1, 2, 7))
    aarch64(encodings, "sxtb w1, w2", &.sxt(false, 1, 2, 8))
    aarch64(encodings, "sxth x1, w2", &.sxt(true, 1, 2, 16))
    aarch64(encodings, "sxtw x1, w2", &.sxt(true, 1, 2, 32))
  end

  it "encodes conditional operations" do
    aarch64(encodings, "csel x1, x2, x3, lt", &.csel(true, 1, 2, 3, A::Cond::LT))
    aarch64(encodings, "ccmp x1, x30, #0, eq", &.ccmp(true, 1, 30, A::Cond::EQ))
    aarch64(encodings, "ccmp w1, w2, #0, lt", &.ccmp(false, 1, 2, A::Cond::LT))
    aarch64(encodings, "csinc w1, w2, w3, hi", &.csinc(false, 1, 2, 3, A::Cond::HI))
    aarch64(encodings, "csinv x1, x2, x3, eq", &.csinv(true, 1, 2, 3, A::Cond::EQ))
    aarch64(encodings, "csneg x1, x2, x3, mi", &.csneg(true, 1, 2, 3, A::Cond::MI))
    aarch64(encodings, "cset w1, ls", &.cset(1, A::Cond::LS))
    aarch64(encodings, "csetm x1, ls", &.csetm(1, A::Cond::LS))
  end

  it "encodes moves" do
    aarch64(encodings, "mov x1, x2", &.mov(true, 1, 2))
    aarch64(encodings, "mov x29, sp", &.mov_sp(29, 31))
    aarch64(encodings, "movz x1, #5, lsl #48", &.movz(true, 1, 5, 3))
    aarch64(encodings, "movn w1, #5", &.movn(false, 1, 5))
    aarch64(encodings, "movk x1, #5, lsl #16", &.movk(true, 1, 5, 1))
    aarch64(encodings, "mov x1, #0", &.mov_imm(1, 0))
    aarch64(encodings, "mov x1, #-1", &.mov_imm(1, UInt64::MAX))
    aarch64(encodings, "mov x1, #-2", &.mov_imm(1, UInt64::MAX - 1))
    aarch64(encodings, "mov x1, #0x5555555555555555", &.mov_imm(1, 0x5555555555555555_u64))
  end

  it "encodes memory accesses" do
    aarch64(encodings, "ldr x1, [x2, #32760]", &.ldst(3, 1, 1, 2, 32760))
    aarch64(encodings, "str w1, [x2, #4]", &.ldst(2, 0, 1, 2, 4))
    aarch64(encodings, "ldrb w1, [x2]", &.ldst(0, 1, 1, 2, 0))
    aarch64(encodings, "ldrsb x1, [x2, #1]", &.ldst(0, 2, 1, 2, 1))
    aarch64(encodings, "ldrsh w1, [x2, #2]", &.ldst(1, 3, 1, 2, 2))
    aarch64(encodings, "ldrsw x1, [x2, #4]", &.ldst(2, 2, 1, 2, 4))
    aarch64(encodings, "ldur x1, [x2, #-8]", &.ldst(3, 1, 1, 2, -8))
    aarch64(encodings, "ldr d1, [x2, #8]", &.ldst(3, 1, 1, 2, 8, fp: true))
    aarch64(encodings, "str s1, [x2, #4]", &.ldst(2, 0, 1, 2, 4, fp: true))
    aarch64(encodings, "ldr q1, [x2, #16]", &.ldst_q(true, 1, 2, 16))
    aarch64(encodings, "stur q1, [x2, #8]", &.ldst_q(false, 1, 2, 8))
    aarch64(encodings, "ldr x1, [x2, x3]", &.ldst_reg(3, 1, 1, 2, 3))
    aarch64(encodings, "ldr x1, [x2, x3, lsl #3]", &.ldst_reg(3, 1, 1, 2, 3, scaled: true))
    aarch64(encodings, "ldrsh x1, [x2, x3]", &.ldst_reg(1, 2, 1, 2, 3))
    aarch64(encodings, "ldrb w1, [x2, w3, uxtw]", &.ldst_reg(0, 1, 1, 2, 3, narrow: true))
    aarch64(encodings, "str q1, [x2, w3, uxtw]", &.ldst_q_reg(false, 1, 2, 3, narrow: true))
    aarch64(encodings, "add x1, x2, w3, uxtw", &.add_narrow(1, 2, 3))
    aarch64(encodings, "str s1, [x2, x3]", &.ldst_reg(2, 0, 1, 2, 3, fp: true))
    aarch64(encodings, "ldr q1, [x2, x3]", &.ldst_q_reg(true, 1, 2, 3))
    aarch64(encodings, "str q1, [x2, x3]", &.ldst_q_reg(false, 1, 2, 3))
    aarch64(encodings, "ldr x1, [x2, #8]", &.ldr(1, 2, 8))
    aarch64(encodings, "str x1, [x2, #8]", &.str(1, 2, 8))
    aarch64(encodings, "stp x29, x30, [sp, #-32]!", &.stp_pre(29, 30, 31, -32))
    aarch64(encodings, "ldp x29, x30, [sp], #32", &.ldp_post(29, 30, 31, 32))
    aarch64(encodings, "stp x1, x2, [sp, #16]", &.stp(1, 2, 31, 16))
    aarch64(encodings, "ldp x1, x2, [x3, #-16]", &.ldp(1, 2, 3, -16))
    aarch64(encodings, "stp d8, d9, [sp, #16]", &.stp_d(8, 9, 31, 16))
    aarch64(encodings, "ldp d8, d9, [sp, #16]", &.ldp_d(8, 9, 31, 16))
    A.new.ldst(3, 1, 1, 2, 32768).should be_false
    expect_raises(Awsm::Asm::EncodingError) { A.new.ldr(1, 2, 7001) }
    expect_raises(Awsm::Asm::EncodingError) { A.new.str(1, 2, -4096) }
  end

  it "encodes control flow" do
    aarch64(encodings, "br x3", &.br(3))
    aarch64(encodings, "blr x3", &.blr(3))
    aarch64(encodings, "ret", &.ret)
    aarch64(encodings, "brk #1", &.brk(1))
    aarch64(encodings, "b #0") { |a| a.label.tap { |l| a.bind(l) }.tap { |l| a.b(l) } }
    aarch64(encodings, "bl #0") { |a| a.label.tap { |l| a.bind(l) }.tap { |l| a.bl(l) } }
    aarch64(encodings, "b.ne #0") { |a| a.label.tap { |l| a.bind(l) }.tap { |l| a.b_cond(A::Cond::NE, l) } }
    aarch64(encodings, "cbz x1, #4") { |a| a.label.tap { |l| a.cbz(true, 1, l) }.tap { |l| a.bind(l) } }
    aarch64(encodings, "cbnz w1, #4") { |a| a.label.tap { |l| a.cbnz(false, 1, l) }.tap { |l| a.bind(l) } }
    {false, true}.each_with_index do |vector, i|
      masm = A.new
      target = masm.label
      masm.ldr_label(vector, 1_u32 + i, target)
      masm.align(8)
      masm.bind(target)
      encodings.check("ldr #{vector ? "q2" : "d1"}, #8", masm.finish[0, 4])
    end
    aarch64(encodings, "adr x1, #4") { |a| a.label.tap { |l| a.adr(1, l) }.tap { |l| a.bind(l) } }
    aarch64(encodings, "ldr d1, #4") { |a| a.label.tap { |l| a.ldr_literal(1, l) }.tap { |l| a.bind(l) } }
    aarch64(encodings, "ldr q1, #4") { |a| a.label.tap { |l| a.ldr_literal(1, l, quad: true) }.tap { |l| a.bind(l) } }
  end

  it "encodes scalar floating point" do
    {% for name in %w[fmul fdiv fadd fsub fmax fmin] %}
      aarch64(encodings, "{{name.id}} d1, d2, d3", &.{{name.id}}(true, 1, 2, 3))
      aarch64(encodings, "{{name.id}} s1, s2, s3", &.{{name.id}}(false, 1, 2, 3))
    {% end %}
    {% for name in %w[fmov fabs fneg fsqrt frintn frintp frintm frintz] %}
      aarch64(encodings, "{{name.id}} d1, d2", &.{{name.id}}(true, 1, 2))
      aarch64(encodings, "{{name.id}} s1, s2", &.{{name.id}}(false, 1, 2))
    {% end %}
    {% for name in %w[scvtf ucvtf] %}
      aarch64(encodings, "{{name.id}} d1, x2", &.{{name.id}}(true, true, 1, 2))
      aarch64(encodings, "{{name.id}} s1, w2", &.{{name.id}}(false, false, 1, 2))
    {% end %}
    {% for name in %w[fcvtzs fcvtzu] %}
      aarch64(encodings, "{{name.id}} x1, s2", &.{{name.id}}(true, false, 1, 2))
      aarch64(encodings, "{{name.id}} w1, d2", &.{{name.id}}(false, true, 1, 2))
    {% end %}
    aarch64(encodings, "fcvt d1, s2", &.fcvt(true, 1, 2))
    aarch64(encodings, "fcvt s1, d2", &.fcvt(false, 1, 2))
    aarch64(encodings, "fcmp d1, d2", &.fcmp(true, 1, 2))
    aarch64(encodings, "fcsel s1, s2, s3, gt", &.fcsel(false, 1, 2, 3, A::Cond::GT))
    aarch64(encodings, "fmov d1, x2", &.fmov_from_int(true, 1, 2))
    aarch64(encodings, "fmov s1, w2", &.fmov_from_int(false, 1, 2))
    aarch64(encodings, "fmov x1, d2", &.fmov_to_int(true, 1, 2))
    aarch64(encodings, "fmov w1, s2", &.fmov_to_int(false, 1, 2))
  end

  it "encodes vectors" do
    aarch64(encodings, "add v1.4s, v2.4s, v3.4s", &.simd_same(0, 2, 0x10, 1, 2, 3))
    aarch64(encodings, "uqsub v1.16b, v2.16b, v3.16b", &.simd_same(1, 0, 0x05, 1, 2, 3))
    aarch64(encodings, "neg v1.2d, v2.2d", &.simd_misc(1, 3, 0x0B, 1, 2))
    aarch64(encodings, "smull2 v1.2d, v2.4s, v3.4s", &.simd_diff(0, 2, 0x0C, 1, 2, 3, high: true))
    aarch64(encodings, "umaxv b1, v2.16b", &.simd_across(1, 0, 0x0A, 1, 2))
    aarch64(encodings, "sshll v1.8h, v2.8b, #0", &.simd_shift_imm(0, 8, 0x14, 1, 2, q: false))
    aarch64(encodings, "dup v1.8h, w2", &.dup(1, 1, 2))
    aarch64(encodings, "dup v1.4s, v2.s[3]", &.dup_lane(2, 1, 2, 3))
    aarch64(encodings, "ins v1.h[5], w2", &.ins(1, 1, 5, 2))
    aarch64(encodings, "ins v1.d[1], v2.d[0]", &.ins_lane(3, 1, 1, 2, 0))
    aarch64(encodings, "umov w1, v2.b[7]", &.umov(0, 1, 2, 7))
    aarch64(encodings, "umov x1, v2.d[1]", &.umov(3, 1, 2, 1))
    aarch64(encodings, "smov w1, v2.h[3]", &.smov(1, 1, 2, 3))
    {% for name in %w[and bic orr eor bsl] %}
      aarch64(encodings, "{{name.id}} v1.16b, v2.16b, v3.16b", &.v{{name.id}}(1, 2, 3))
    {% end %}
    aarch64(encodings, "mvn v1.16b, v2.16b", &.vnot(1, 2))
    aarch64(encodings, "mov v1.16b, v2.16b", &.vmov(1, 2))
    aarch64(encodings, "movi v1.16b, #0", &.vzero(1))
    aarch64(encodings, "tbl v1.16b, { v2.16b }, v3.16b", &.tbl(1, 2, 3))
    aarch64(encodings, "tbl v1.16b, { v2.16b, v3.16b }, v4.16b", &.tbl(1, 2, 4, 2))
    aarch64(encodings, "zip1 v1.8h, v2.8h, v3.8h", &.permute(1, 3, 1, 2, 3))
  end

  it "encodes atomic memory accesses" do
    {% for suffix, size in {"b w1" => 0, "h w1" => 1, " w1" => 2, " x1" => 3} %}
      aarch64(encodings, "ldar{{suffix.id}}, [x30]", &.ldar({{size}}, 1, 30))
      aarch64(encodings, "ldaxr{{suffix.id}}, [x2]", &.ldaxr({{size}}, 1, 2))
      aarch64(encodings, "stlr{{suffix.id}}, [x2]", &.stlr({{size}}, 1, 2))
      aarch64(encodings, "stlxr{{suffix.split(" ")[0].id}} w17, {{suffix.split(" ")[1].id}}, [x2]", &.stlxr({{size}}, 17, 1, 2))
    {% end %}
    aarch64(encodings, "dmb ish", &.dmb_ish)
    aarch64(encodings, "dmb ishst", &.dmb_ishst)
    aarch64(encodings, "yield", &.yield_hint)
    aarch64(encodings, "cmp w1, w2, uxtb", &.cmp_ext(1, 2, 0))
    aarch64(encodings, "cmp w1, w30, uxth", &.cmp_ext(1, 30, 1))
  end

  it "encodes what controls speculation" do
    aarch64(encodings, "dsb sy; isb", &.speculation_barrier)
  end

  it "resolves jump tables" do
    code = A.new
    table, target = code.label, code.label
    code.bind(table)
    code.table_entry(target, table)
    code.bind(target)
    code.offset_of(target).should eq(4)
    code.finish.should eq(Bytes[4, 0, 0, 0])
  end

  it "rejects unbound labels and distant branches" do
    code = A.new
    code.b(code.label)
    expect_raises(Awsm::Asm::EncodingError, "never bound") { code.finish }
    code = A.new
    far = code.label
    code.b_cond(A::Cond::EQ, far)
    (1 << 18).times { code.word(0) }
    code.bind(far)
    expect_raises(Awsm::Asm::EncodingError, "out of range") { code.finish }
  end
end
