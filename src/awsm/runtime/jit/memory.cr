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
  # Supports both AArch64 (32-bit instruction words) and x86_64 (variable-length bytes)
  # on macOS (MAP_JIT + pthread_jit_write_protect_np) and Linux (mmap RW -> mprotect RX).
  # Automatically unmapped when garbage-collected.
  class ExecutableBuffer
    getter ptr : Pointer(Void)
    getter size : LibC::SizeT

    def self.from_words(code : Slice(UInt32)) : ExecutableBuffer
      new(code.to_unsafe.as(UInt8*).to_slice(code.size * 4))
    end

    def initialize(code : Slice(UInt32))
      @ptr = Pointer(Void).null
      @size = 0_u64
      allocate_and_write(code.to_unsafe.as(UInt8*).to_slice(code.size * 4))
    end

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

    def finalize
      {% if flag?(:darwin) || flag?(:linux) %}
        LibJIT.munmap(@ptr, @size) unless @ptr.null?
      {% end %}
    end
  end
end
