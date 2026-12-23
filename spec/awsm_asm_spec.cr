require "./spec_helper"

describe "awsm-asm (General-Purpose Native Assemblers & W^X Memory)" do
  it "assembles AArch64 instructions cleanly" do
    a = Awsm::Runtime::JIT::AArch64Assembler.new
    a.movz(Awsm::Runtime::JIT::AArch64Assembler::X0, 42_u32, 0_u32)
    a.ret
    a.to_slice.size.should eq(2)
  end

  it "assembles x86_64 instructions cleanly" do
    a = Awsm::Runtime::JIT::X86_64Assembler.new
    a.mov_imm64(Awsm::Runtime::JIT::X86_64Assembler::RAX, 42_u64)
    a.ret
    a.to_bytes.size.should be > 0
  end

  {% if flag?(:aarch64) %}
    it "allocates W^X executable memory and executes native AArch64 code" do
      a = Awsm::Runtime::JIT::AArch64Assembler.new
      a.movz(Awsm::Runtime::JIT::AArch64Assembler::X0, 42_u32, 0_u32)
      a.ret
      buf = Awsm::Runtime::JIT::ExecutableBuffer.new(a.to_slice)
      fn = Proc(Int64).new(buf.ptr, Pointer(Void).null)
      fn.call.should eq(42_i64)
    end
  {% elsif flag?(:x86_64) %}
    it "allocates W^X executable memory and executes native x86_64 code" do
      a = Awsm::Runtime::JIT::X86_64Assembler.new
      a.mov_imm64(Awsm::Runtime::JIT::X86_64Assembler::RAX, 42_u64)
      a.ret
      buf = Awsm::Runtime::JIT::ExecutableBuffer.new(a.to_bytes)
      fn = Proc(Int64).new(buf.ptr, Pointer(Void).null)
      fn.call.should eq(42_i64)
    end
  {% end %}
end
