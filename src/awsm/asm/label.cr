module Awsm::Asm
  # A position in the code being assembled. Create one with `Buffer#label`,
  # branch to it any number of times, and place it with `Buffer#bind`.
  struct Label
    # :nodoc:
    getter id : Int32

    # :nodoc:
    def initialize(@id : Int32)
    end
  end

  # Raised when code cannot be encoded: a branch out of range, an immediate
  # that does not fit, or a label that was never bound.
  class EncodingError < Exception
  end
end
