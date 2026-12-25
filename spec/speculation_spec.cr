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
end
