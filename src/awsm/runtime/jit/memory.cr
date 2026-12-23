# Native JIT memory management and machine-code assemblers for AArch64 and x86_64.
#
# Provides W^X executable memory allocation (`ExecutableBuffer`) alongside
# pure-Crystal assemblers (`AArch64Assembler` and `X86_64Assembler`) for emitting
# and executing machine code at runtime.
#
# ```
# asm = Awsm::Runtime::JIT::AArch64Assembler.new
# asm.mov_imm32(Awsm::Runtime::JIT::AArch64Assembler::X0, 42_u32)
# asm.ret
# buf = Awsm::Runtime::JIT::ExecutableBuffer.from_words(asm.to_slice)
# ```
module Awsm::Runtime::JIT
  # Platform bindings for W^X executable JIT memory allocation.
  # On macOS Apple Silicon (aarch64-darwin), uses MAP_JIT + pthread_jit_write_protect_np + sys_icache_invalidate.
  # On Linux, uses mmap(RW) -> mprotect(RX) so pages are never simultaneously writable and executable.
  {% if flag?(:darwin) %}
    lib LibJIT
      PROT_READ   =   0x01
      PROT_WRITE  =   0x02
      PROT_EXEC   =   0x04
      MAP_PRIVATE = 0x0002
      MAP_ANON    = 0x1000
      MAP_JIT     = 0x0800

      fun mmap(addr : Void*, len : LibC::SizeT, prot : Int32, flags : Int32, fd : Int32, offset : LibC::OffT) : Void*
      fun munmap(addr : Void*, len : LibC::SizeT) : Int32
      fun pthread_jit_write_protect_np(enabled : Int32) : Void
      fun sys_icache_invalidate(start : Void*, len : LibC::SizeT) : Void
    end
  {% elsif flag?(:linux) %}
    lib LibJIT
      PROT_READ   =   0x01
      PROT_WRITE  =   0x02
      PROT_EXEC   =   0x04
      MAP_PRIVATE = 0x0002
      MAP_ANON    = 0x0020

      fun mmap(addr : Void*, len : LibC::SizeT, prot : Int32, flags : Int32, fd : Int32, offset : LibC::OffT) : Void*
      fun munmap(addr : Void*, len : LibC::SizeT) : Int32
      fun mprotect(addr : Void*, len : LibC::SizeT, prot : Int32) : Int32
    end
  {% end %}

  # Owns a page-aligned W^X executable memory region for JIT-compiled machine code.
  #
  # Supports both AArch64 (32-bit instruction words) and x86_64 (variable-length bytes)
  # on macOS (`MAP_JIT` + `pthread_jit_write_protect_np` + `sys_icache_invalidate`)
  # and Linux (`mmap` RW followed by `mprotect` RX). Pages are never simultaneously
  # writable and executable on Linux, and write protection is re-enabled before
  # returning on Apple Silicon. The mapping is automatically released via `munmap`
  # when the buffer is garbage-collected.
  #
  # ```
  # # Allocate executable memory from x86_64 machine code bytes (`mov eax, 7; ret`)
  # bytes = Bytes[0xB8, 0x07, 0x00, 0x00, 0x00, 0xC3]
  # buf = Awsm::Runtime::JIT::ExecutableBuffer.new(bytes)
  # fn = Proc(Int32).new(buf.ptr, Pointer(Void).null)
  # fn.call # => 7
  # ```
  class ExecutableBuffer
    # Returns the base pointer to the mapped executable memory region.
    getter ptr : Pointer(Void)

    # Returns the total allocated size in bytes, rounded up to a platform page boundary.
    getter size : LibC::SizeT

    # Allocates an `ExecutableBuffer` from a slice of 32-bit instruction words
    # (such as output from `AArch64Assembler#to_slice`).
    #
    # - `code`: Little-endian 32-bit instruction words to copy into executable memory.
    #
    # Returns a newly allocated `ExecutableBuffer` containing the executable code.
    # Raises if `mmap` or `mprotect` fails, or if the current platform is unsupported.
    #
    # ```
    # asm = Awsm::Runtime::JIT::AArch64Assembler.new
    # asm.mov_imm32(Awsm::Runtime::JIT::AArch64Assembler::X0, 99_u32)
    # asm.ret
    # buf = Awsm::Runtime::JIT::ExecutableBuffer.from_words(asm.to_slice)
    # ```
    def self.from_words(code : Slice(UInt32)) : ExecutableBuffer
      new(code.to_unsafe.as(UInt8*).to_slice(code.size * 4))
    end

    # Creates a new `ExecutableBuffer` and copies 32-bit instruction words into it.
    #
    # - `code`: Slice of 32-bit instruction words (4 bytes per word).
    #
    # Raises if `mmap` or `mprotect` fails, or if the current platform is not
    # Darwin or Linux.
    #
    # ```
    # words = Slice[0xD2800540_u32, 0xD65F03C0_u32] # movz x0, #42; ret
    # buf = Awsm::Runtime::JIT::ExecutableBuffer.new(words)
    # ```
    def initialize(code : Slice(UInt32))
      @ptr = Pointer(Void).null
      @size = 0_u64
      allocate_and_write(code.to_unsafe.as(UInt8*).to_slice(code.size * 4))
    end

    # Creates a new `ExecutableBuffer` and copies raw machine-code bytes into it.
    #
    # - `code`: Raw machine-code bytes to write into the page-aligned W^X buffer.
    #
    # Raises if `mmap` or `mprotect` fails, or if the current platform is not
    # Darwin or Linux.
    #
    # ```
    # buf = Awsm::Runtime::JIT::ExecutableBuffer.new(Bytes[0xC3]) # x86_64 ret
    # ```
    def initialize(code : Bytes)
      @ptr = Pointer(Void).null
      @size = 0_u64
      allocate_and_write(code)
    end

    private def allocate_and_write(bytes : Bytes) : Nil
      byte_len = bytes.size.to_u64
      page_size = {% if flag?(:darwin) && flag?(:aarch64) %} 16384_u64 {% else %} 4096_u64 {% end %}
      @size = ((byte_len + page_size - 1) // page_size) * page_size
      @size = page_size if @size == 0

      {% if flag?(:darwin) %}
        mem = LibJIT.mmap(
          Pointer(Void).null,
          @size,
          LibJIT::PROT_READ | LibJIT::PROT_WRITE | LibJIT::PROT_EXEC,
          LibJIT::MAP_PRIVATE | LibJIT::MAP_ANON | LibJIT::MAP_JIT,
          -1,
          0
        )
        raise "JIT mmap failed" if mem.address == UInt64::MAX

        {% if flag?(:aarch64) %}
          LibJIT.pthread_jit_write_protect_np(0)
        {% end %}
        bytes.copy_to(mem.as(UInt8*), bytes.size)
        {% if flag?(:aarch64) %}
          LibJIT.pthread_jit_write_protect_np(1)
          LibJIT.sys_icache_invalidate(mem, byte_len)
        {% end %}
        @ptr = mem
      {% elsif flag?(:linux) %}
        mem = LibJIT.mmap(
          Pointer(Void).null,
          @size,
          LibJIT::PROT_READ | LibJIT::PROT_WRITE,
          LibJIT::MAP_PRIVATE | LibJIT::MAP_ANON,
          -1,
          0
        )
        raise "JIT mmap failed" if mem.address == UInt64::MAX
        bytes.copy_to(mem.as(UInt8*), bytes.size)
        if LibJIT.mprotect(mem, @size, LibJIT::PROT_READ | LibJIT::PROT_EXEC) != 0
          LibJIT.munmap(mem, @size)
          raise "JIT mprotect(RX) failed"
        end
        @ptr = mem
      {% else %}
        raise "Native JIT is only supported on darwin/linux (aarch64/x86_64)"
      {% end %}
    end

    # Releases the underlying `mmap`ed executable memory region when this buffer
    # is finalized by the garbage collector.
    # :nodoc:
    def finalize
      {% if flag?(:darwin) || flag?(:linux) %}
        LibJIT.munmap(@ptr, @size) unless @ptr.null?
      {% end %}
    end
  end
end
