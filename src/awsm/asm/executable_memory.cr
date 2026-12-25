module Awsm::Asm
  # Raised when the operating system refuses executable memory.
  class MemoryError < Exception
  end

  # :nodoc:
  lib LibMap
    PROT_NONE   =    0
    PROT_READ   =    1
    PROT_WRITE  =    2
    PROT_EXEC   =    4
    MAP_SHARED  =    1
    MAP_PRIVATE =    2
    MAP_FIXED   = 0x10
    {% if flag?(:darwin) %}
      MAP_ANON    = 0x1000
      MAP_JIT     = 0x0800
      MAP_RESERVE = 0x0040
      fun pthread_jit_write_protect_np(enabled : Int32) : Void
      fun sys_icache_invalidate(start : Void*, len : LibC::SizeT) : Void
    {% else %}
      MAP_ANON    = 0x20
      MAP_RESERVE = 0x4000
      fun memfd_create(name : UInt8*, flags : UInt32) : Int32
      fun ftruncate(fd : Int32, size : Int64) : Int32
      fun close(fd : Int32) : Int32
      {% if flag?(:aarch64) %}
        SYS_MEMBARRIER = 283
        # Makes all threads of the process discard instructions fetched ahead.
        MEMBARRIER_SYNC_CORE          = 1 << 5
        MEMBARRIER_REGISTER_SYNC_CORE = 1 << 6
        fun __clear_cache(start : Void*, finish : Void*) : Void
        fun syscall(number : LibC::Long, ...) : LibC::Long
      {% end %}
    {% end %}
    fun mmap(addr : Void*, len : LibC::SizeT, prot : Int32, flags : Int32, fd : Int32, offset : Int64) : Void*
    fun munmap(addr : Void*, len : LibC::SizeT) : Int32
    fun mprotect(addr : Void*, len : LibC::SizeT, prot : Int32) : Int32
  end

  # An aligned region of address space that holds machine code.
  #
  # Memory is never writable and executable at the same address and time: on
  # Linux the region is mapped twice, once writable and once executable, and on
  # Apple Silicon write access is granted to the calling thread only while
  # copying. Pages cost nothing until code is written to them. The region is
  # unmapped when the object is collected, so keep a reference to it for as long
  # as its code may run.
  #
  # ```
  # region = Awsm::Asm::ExecutableRegion.new
  # entry = region.write(machine_code).not_nil!
  # Proc(Int32).new(entry.as(Void*), Pointer(Void).null).call
  # ```
  class ExecutableRegion
    # Size and alignment of a region. Clearing the low bits of any code address
    # gives the start of its region.
    SIZE = 16_u64 * 1024 * 1024

    # Start of the region. The first `HEADER` bytes are left to the user.
    getter base : UInt8* = Pointer(UInt8).null

    # Bytes reserved at the start of the region for `write_header`.
    HEADER = 64

    # Processors fetch and cache decoded instructions in blocks of up to 32 bytes.
    private ALIGNMENT = 32_u64

    # One bit for each place that a region can have in 48 bits of address space,
    # which says if one is there. Takes no memory where no bit was ever set.
    @@places : Atomic(UInt64)* = begin
      size = (1_u64 << 48) // SIZE // 8
      map = LibMap.mmap(Pointer(Void).null, size, LibMap::PROT_READ | LibMap::PROT_WRITE, LibMap::MAP_PRIVATE | LibMap::MAP_ANON | LibMap::MAP_RESERVE, -1, 0)
      raise MemoryError.new("mmap failed: #{Errno.value.message}") if map.address == UInt64::MAX
      map.as(Atomic(UInt64)*)
    end

    # :nodoc:
    # Whether *address* is in a region. Can be asked in a signal handler, once there
    # has been a region.
    def self.include?(address : UInt64) : Bool
      place = address // SIZE
      address >> 48 == 0 && @@places[place // 64].get(:acquire).bit(place % 64) == 1
    end

    protected def self.mark(base : UInt8*, present : Bool) : Nil
      place = base.address // SIZE
      word, bit = @@places + place // 64, 1_u64 << (place % 64)
      present ? word.value.or(bit) : word.value.and(~bit)
    end

    @writable : UInt8* = Pointer(UInt8).null
    @used : Atomic(UInt64)

    def initialize
      @used = Atomic(UInt64).new(HEADER.to_u64)
      reserved = map(Pointer(Void).null, SIZE * 2, LibMap::PROT_NONE, anonymous)
      start = (reserved.address + SIZE - 1) & ~(SIZE - 1)
      {% if flag?(:darwin) %}
        # MAP_JIT memory cannot be placed with MAP_FIXED, so the reservation
        # only finds a free aligned address to ask for.
        LibMap.munmap(reserved, SIZE * 2)
        @base = map_jit(start)
        @writable = @base
      {% else %}
        LibMap.munmap(reserved, start - reserved.address) if start > reserved.address
        tail = reserved.address + SIZE * 2 - (start + SIZE)
        LibMap.munmap(Pointer(Void).new(start + SIZE), tail) if tail > 0
        @base = Pointer(UInt8).new(start)
        @writable = map_twice
        {% if flag?(:aarch64) %}
          LibMap.syscall(LibMap::SYS_MEMBARRIER, LibMap::MEMBARRIER_REGISTER_SYNC_CORE, 0, 0)
        {% end %}
      {% end %}
      ExecutableRegion.mark(@base, true)
    end

    private def anonymous : Int32
      LibMap::MAP_PRIVATE | LibMap::MAP_ANON | LibMap::MAP_RESERVE
    end

    private def map(addr, size, prot, flags, fd = -1) : Void*
      result = LibMap.mmap(addr, size, prot, flags, fd, 0)
      if result.address == UInt64::MAX
        # Regions that are no longer used may still hold address space.
        GC.collect
        result = LibMap.mmap(addr, size, prot, flags, fd, 0)
      end
      raise MemoryError.new("mmap failed: #{Errno.value.message}") if result.address == UInt64::MAX
      result
    end

    {% if flag?(:darwin) %}
      private def map_jit(start : UInt64) : UInt8*
        prot = LibMap::PROT_READ | LibMap::PROT_WRITE | LibMap::PROT_EXEC
        flags = LibMap::MAP_PRIVATE | LibMap::MAP_ANON | LibMap::MAP_JIT
        16.times do |i|
          hint = Pointer(Void).new(start + SIZE * i)
          result = map(hint, SIZE, prot, flags)
          return result.as(UInt8*) if result.address & (SIZE - 1) == 0
          LibMap.munmap(result, SIZE)
        end
        raise MemoryError.new("No aligned address space for code")
      end
    {% else %}
      private def map_twice : UInt8*
        fd = LibMap.memfd_create("awsm-code", 1_u32)
        raise MemoryError.new("memfd_create failed: #{Errno.value.message}") if fd < 0
        begin
          raise MemoryError.new("ftruncate failed: #{Errno.value.message}") if LibMap.ftruncate(fd, SIZE) != 0
          map(@base.as(Void*), SIZE, LibMap::PROT_READ | LibMap::PROT_EXEC, LibMap::MAP_SHARED | LibMap::MAP_FIXED, fd)
          map(Pointer(Void).null, SIZE, LibMap::PROT_READ | LibMap::PROT_WRITE, LibMap::MAP_SHARED, fd).as(UInt8*)
        ensure
          LibMap.close(fd)
        end
      end
    {% end %}

    # Copies *code* into the region and returns its address, aligned to 32
    # bytes, or nil if the region is full. Safe to call from several threads.
    def write(code : Bytes) : UInt8*?
      size = (code.size.to_u64 + ALIGNMENT - 1) & ~(ALIGNMENT - 1)
      offset = @used.get
      loop do
        return if offset + size > SIZE
        offset, reserved = @used.compare_and_set(offset, offset + size)
        break if reserved
      end
      copy(offset, code)
      @base + offset
    end

    # Copies *data* to the start of the region.
    def write_header(data : Bytes) : Nil
      raise ArgumentError.new("Header is larger than #{HEADER} bytes") if data.size > HEADER
      copy(0_u64, data)
    end

    private def copy(offset : UInt64, bytes : Bytes) : Nil
      {% if flag?(:darwin) && flag?(:aarch64) %}
        LibMap.pthread_jit_write_protect_np(0)
        bytes.copy_to(@writable + offset, bytes.size)
        LibMap.pthread_jit_write_protect_np(1)
        LibMap.sys_icache_invalidate((@base + offset).as(Void*), bytes.size)
      {% else %}
        bytes.copy_to(@writable + offset, bytes.size)
        {% if flag?(:aarch64) %}
          LibMap.__clear_cache((@base + offset).as(Void*), (@base + offset + bytes.size).as(Void*))
          # Other processors may have fetched what was at these addresses before.
          # Kernels before 4.16 do not know the call, which is why it may fail.
          LibMap.syscall(LibMap::SYS_MEMBARRIER, LibMap::MEMBARRIER_SYNC_CORE, 0, 0)
        {% end %}
      {% end %}
    end

    # :nodoc:
    def finalize
      return if @base.null?
      ExecutableRegion.mark(@base, false)
      LibMap.munmap(@writable.as(Void*), SIZE) unless @writable.null? || @writable == @base
      LibMap.munmap(@base.as(Void*), SIZE)
    end
  end

  # Executable memory holding a single piece of code.
  class ExecutableBuffer
    # Address of the code.
    getter pointer : Void*

    def initialize(code : Bytes)
      @region = ExecutableRegion.new
      address = @region.write(code) || raise MemoryError.new("Code is larger than #{ExecutableRegion::SIZE} bytes")
      @pointer = address.as(Void*)
    end
  end
end
