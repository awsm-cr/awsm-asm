require "./spec_helper"

describe Awsm::Asm::Speculation do
  it "keeps values whose index is within the limit" do
    top = UInt64::MAX
    { {0_u64, 0_u64}, {1_u64, 2_u64}, {top, top}, {top // 2, top // 2 + 1} }.each do |index, limit|
      Awsm::Asm::Speculation.guard(42_u64, index, limit).should eq 42
    end
  end

  it "clears values whose index is not" do
    top = UInt64::MAX
    { {1_u64, 0_u64}, {top, top - 1}, {top, 0_u64}, {top // 2 + 1, top // 2} }.each do |index, limit|
      Awsm::Asm::Speculation.guard(42_u64, index, limit).should eq 0
    end
  end

  it "takes pointers" do
    pointer = Pointer(Int32).malloc(1, 7)
    Awsm::Asm::Speculation.guard(pointer, 1, 1).value.should eq 7
    Awsm::Asm::Speculation.guard(pointer, 2, 1).null?.should be_true
  end

  it "keeps ranges within the bounds and empties others" do
    values = Pointer(UInt32).malloc(4)
    range = ->(index : UInt64, count : UInt64) { Awsm::Asm::Speculation.range(values, index, count, 4_u64) }
    range.call(1_u64, 3_u64).should eq({values + 1, 3_u64})
    range.call(4_u64, 0_u64).should eq({values + 4, 0_u64})
    nothing = {Pointer(UInt32).null, 0_u64}
    range.call(1_u64, 4_u64).should eq nothing
    range.call(5_u64, 0_u64).should eq nothing
    range.call(UInt64::MAX, 2_u64).should eq nothing
    range.call(5_u64, UInt64::MAX).should eq nothing
  end
end
