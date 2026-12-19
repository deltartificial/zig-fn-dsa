require_relative "lib/fndsa/version"

Gem::Specification.new do |spec|
  spec.name = "fndsa"
  spec.version = Falcon::VERSION
  spec.summary = "FN-DSA (Falcon) signatures over the Zig library's C ABI, through fiddle"
  spec.authors = ["falcon contributors"]
  spec.licenses = ["LicenseRef-MITNC-1.0"]
  spec.required_ruby_version = ">= 2.6"
  spec.files = Dir["lib/**/*.rb", "lib/*.{so,dylib,dll}", "README.md"]
  spec.homepage = "https://github.com/deltartificial/zig-fn-dsa"
  spec.add_dependency "fiddle", "~> 1.0"
  # A platform gem (FALCON_GEM_PLATFORM, such as x86_64-linux-gnu) bundles the library of
  # `rake native` built for that platform; without it the gem is for this machine.
  # Given as [cpu, os, version]: older RubyGems would not parse x64-mingw-ucrt.
  platform = ENV["FALCON_GEM_PLATFORM"].to_s
  spec.platform = Gem::Platform.new(platform.split("-", 3)) unless platform.empty?
end
