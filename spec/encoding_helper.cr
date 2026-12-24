# Checks encodings against fixtures produced by LLVM's assembler.
#
# To add an instruction, add a line to the spec and run it once with
# `LLVM_MC=/path/to/llvm-mc`, which rewrites the fixture file.
class Encodings
  def initialize(@arch : String, @flags : Array(String))
    @path = "#{__DIR__}/fixtures/#{@arch}.txt"
    @known = {} of String => String
    @seen = [] of {String, String}
    if File.exists?(@path)
      File.each_line(@path) do |line|
        hex, _, text = line.partition("  ")
        @known[text] = hex
      end
    end
  end

  def check(text : String, code : Bytes) : Nil
    if mc = ENV["LLVM_MC"]?
      @known[text] = reference(mc, text)
    end
    @seen << {text, @known[text]? || "missing"}
    {text, code.hexstring}.should eq({text, @known[text]?})
  end

  private def reference(mc : String, text : String) : String
    output = IO::Memory.new
    Process.run(mc, @flags + ["-show-encoding"], input: IO::Memory.new(text + "\n"), output: output)
    match = output.to_s.match!(/encoding: \[([^\]]*)\]/)
    match[1].split(',').map(&.lchop("0x")).join
  end

  def save : Nil
    return unless ENV["LLVM_MC"]?
    Dir.mkdir_p(File.dirname(@path))
    File.write(@path, @seen.uniq.map { |text, hex| "#{hex}  #{text}\n" }.join)
  end
end
