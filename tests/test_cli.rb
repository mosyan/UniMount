#!/usr/bin/ruby
# frozen_string_literal: true

require 'json'
require 'open3'

CLI = File.expand_path('../bin/unimount', __dir__)
failures = 0
passed = 0

def check(name)
  ok = yield
  if ok
    puts "PASS: #{name}"
    true
  else
    warn "FAIL: #{name}"
    false
  end
end

[
  ['version text', -> {
    out, _, st = Open3.capture3('/usr/bin/ruby', CLI, 'version')
    st.success? && out.strip == 'unimount v1.0.0'
  }],
  ['version --json', -> {
    out, _, st = Open3.capture3('/usr/bin/ruby', CLI, 'version', '--json')
    data = JSON.parse(out) rescue {}
    st.success? && data['name'] == 'unimount' && data['author'] == 'Mochamad Syaiful Anwar'
  }],
  ['about --json', -> {
    out, _, st = Open3.capture3('/usr/bin/ruby', CLI, 'about', '--json')
    data = JSON.parse(out) rescue {}
    st.success? && data['github_owner'] == 'https://github.com/mosyan/UniMount' && data['repository'] == 'https://github.com/mosyan/UniMount'
  }],
  ['completions zsh', -> {
    out, _, st = Open3.capture3('/usr/bin/ruby', CLI, 'completions', 'zsh')
    st.success? && out.include?('#compdef unimount')
  }],
  ['completions bash', -> {
    out, _, st = Open3.capture3('/usr/bin/ruby', CLI, 'completions', 'bash')
    st.success? && out.include?('_unimount_completions')
  }],
  ['completions fish', -> {
    out, _, st = Open3.capture3('/usr/bin/ruby', CLI, 'completions', 'fish')
    st.success? && out.include?('complete -c unimount')
  }],
  ['invalid command returns exit code 2', -> {
    _, _, st = Open3.capture3('/usr/bin/ruby', CLI, 'nonexistent-cmd-xyz')
    st.exitstatus == 2
  }],
  ['mount missing target returns exit code 2', -> {
    _, _, st = Open3.capture3('/usr/bin/ruby', CLI, 'mount')
    st.exitstatus == 2
  }]
].each do |label, fn|
  if check(label, &fn)
    passed += 1
  else
    failures += 1
  end
end

puts "\nCLI Test Summary: #{passed} passed, #{failures} failed"
exit(failures.zero? ? 0 : 1)
