module Awsm::Asm
  # :nodoc:
  # Keeps bounds checks effective while a processor runs ahead of them.
  #
  # A processor guesses how a branch goes, and continues before it knows. What it
  # loads in the meantime is thrown away if the guess was wrong, but leaves traces
  # in caches that a program can measure. So the address that a check protects
  # must become harmless without a branch.
  module Speculation
    # Whether to do that. Programs that only run WebAssembly they trust can turn it
    # off with `-Dawsm_no_speculation_guards`.
    GUARDED = {{ !flag?(:awsm_no_speculation_guards) }}

    # Returns *value* if *index* is at most *limit*, and zero otherwise.
    @[AlwaysInline]
    def self.guard(value : UInt64, index : UInt64, limit : UInt64) : UInt64
      {% if flag?(:awsm_no_speculation_guards) %}
        value
      {% elsif flag?(:aarch64) %}
        result = uninitialized UInt64
        asm("cmp $2, $3
             csel $0, $1, xzr, ls" : "=r"(result) : "r"(value), "r"(index), "r"(limit) : "cc")
        result
      {% elsif flag?(:x86_64) %}
        # The operands are in the order of AT&T: this subtracts *index*.
        asm("cmpq $2, $3
             cmovbq $4, $0" : "=r"(value) : "0"(value), "r"(index), "r"(limit), "r"(0_u64) : "cc")
        value
      {% else %}
        {% raise "awsm supports aarch64 and x86_64" %}
      {% end %}
    end

    # Like the above, for something at an address.
    @[AlwaysInline]
    def self.guard(value : Pointer(T), index : UInt64, limit : UInt64) : Pointer(T) forall T
      Pointer(T).new(guard(value.address, index, limit))
    end

    # The address of *count* values from *index* on, and *count*, or null and zero
    # if they are not all among the *size* values at *base*. Copying starts at
    # either end, so both matter.
    @[AlwaysInline]
    def self.range(base : Pointer(T), index : UInt64, count : UInt64, size : UInt64) : {Pointer(T), UInt64} forall T
      rest = size &- index
      start = Pointer(T).new(base.address &+ index &* sizeof(T))
      {guard(guard(start, index, size), count, rest), guard(guard(count, index, size), count, rest)}
    end
  end
end
