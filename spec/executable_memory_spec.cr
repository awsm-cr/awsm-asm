require "./spec_helper"

private def return_constant(value : UInt64) : Bytes
  code = {{ flag?(:aarch64) ? "Awsm::Asm::AArch64".id : "Awsm::Asm::X86_64".id }}.new
  code.mov_imm(0, value)
  code.ret
  code.finish
end

private def call(address) : Int64
  Proc(Int64).new(address.as(Void*), Pointer(Void).null).call
end

describe Awsm::Asm::ExecutableRegion do
  it "runs code written at different times" do
    region = Awsm::Asm::ExecutableRegion.new
    first = region.write(return_constant(42)).not_nil!
    second = region.write(return_constant(0x0123456789ABCDEF)).not_nil!
    call(first).should eq(42)
    call(second).should eq(0x0123456789ABCDEF)
    (first.address & ~(Awsm::Asm::ExecutableRegion::SIZE - 1)).should eq(region.base.address)
    (second.address % 16).should eq(0)
  end

  it "keeps a header at its start" do
    region = Awsm::Asm::ExecutableRegion.new
    region.write_header(Bytes[1, 2, 3])
    Slice.new(region.base, 3).should eq(Bytes[1, 2, 3])
    expect_raises(ArgumentError) { region.write_header(Bytes.new(65)) }
  end

  it "reports when it is full" do
    region = Awsm::Asm::ExecutableRegion.new
    region.write(Bytes.new(Awsm::Asm::ExecutableRegion::SIZE)).should be_nil
    region.write(return_constant(1)).should_not be_nil
  end
end

describe Awsm::Asm::ExecutableBuffer do
  it "runs its code" do
    call(Awsm::Asm::ExecutableBuffer.new(return_constant(7)).pointer).should eq(7)
  end

  it "rejects code that is too large" do
    expect_raises(Awsm::Asm::MemoryError) do
      Awsm::Asm::ExecutableBuffer.new(Bytes.new(Awsm::Asm::ExecutableRegion::SIZE))
    end
  end
end
