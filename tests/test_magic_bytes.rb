#!/usr/bin/ruby
# frozen_string_literal: true

require 'tmpdir'
require 'fileutils'

# Load UniMount core without starting WEBrick daemon
load File.expand_path('../daemon/unimountd.rb', __dir__)

failures = 0
passed = 0

Dir.mktmpdir('unimount_magic_test') do |dir|
  tests = [
    ['renamed_qcow2.bin', "QFI\xFB\x00\x00\x00\x03".b, 'qcow2'],
    ['renamed_vmdk.img', "KDMV\x01\x00\x00\x00".b, 'vmdk'],
    ['renamed_vdi.bin', '<<< Oracle VM VirtualBox Disk Image >>>'.b, 'vdi'],
    ['renamed_vhdx.bin', 'vhdxfile'.b + ("\x00".b * 64), 'vhdx'],
    ['renamed_vhd.bin', 'conectix'.b + ("\x00".b * 512), 'vhd'],
    ['renamed_sparse.bin', "sprs\x00\x00\x00\x00".b, 'sparseimage'],
    ['renamed_dmg.bin', ("\x00".b * 512) + 'koly'.b + ("\x00".b * 508), 'dmg'],
    ['renamed_e01.bin', "EVF\x09\x0D\x0A\xFF\x00".b, 'e01'],
    ['renamed_squashfs.bin', "hsqs\x00\x00\x00\x00".b, 'squashfs'],
    ['renamed_iso.bin', ("\x00".b * 0x8001) + 'CD001'.b + ("\x00".b * 128), 'iso'],
    ['renamed_gpt.bin', ("\x00".b * 0x200) + 'EFI PART'.b + ("\x00".b * 64), 'raw'],
    ['renamed_ext4.bin', ("\x00".b * 0x438) + "\x53\xEF".b + ("\x00".b * 64), 'raw'],
    ['renamed_zst.unknown', "\x28\xB5\x2F\xFD\x00\x00".b, 'zst'],
    ['renamed_zip.dat', "PK\x03\x04\x14\x00".b, 'zip']
  ]

  tests.each do |filename, payload, expected|
    path = File.join(dir, filename)
    File.binwrite(path, payload)
    result = UniMount.detect_image_magic(path)
    actual = result[:format]

    if actual == expected
      passed += 1
      puts "PASS: #{filename} -> #{actual} (#{result[:description]})"
    else
      failures += 1
      warn "FAIL: #{filename} -> got '#{actual}', expected '#{expected}'"
    end
  end
end

puts "\nMagic-Bytes Test Summary: #{passed} passed, #{failures} failed"
exit(failures.zero? ? 0 : 1)
