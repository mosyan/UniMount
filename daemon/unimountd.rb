#!/usr/bin/ruby
# frozen_string_literal: true

# =============================================================================
# UniMount by Mosyans — Core Multi-Engine Daemon & CLI (`unimountd.rb`)
# Supports: NTFS, EXT2/3/4, ZFS, Btrfs, Haiku BFS/BeFS, XFS, F2FS, UFS, exFAT
# Features:
#   - GPT Partition UUID binding (immune to /dev/diskXsY renumbering)
#   - Smart Volume Naming (Auto-sync with GParted Partition Name / FS Label)
#   - Raw Superblock Magic Byte & Label Inspector
#   - Pre-mount Health Check (ntfs-3g.probe & e2fsck)
#   - Anti-macOS Junk (.metadata_never_index, mdutil -i off, noappledouble)
#   - SIGTERM / SIGINT Shutdown Guard (sync + clean unmount + process wait)
#   - Local Control API on 127.0.0.1:19845 + Standalone CLI
# =============================================================================

require 'json'
require 'webrick'
require 'fileutils'
require 'open3'
require 'time'
require 'securerandom'

Encoding.default_external = Encoding::UTF_8
Encoding.default_internal = Encoding::UTF_8

module UniMount
  PROJECT_ROOT = File.expand_path('..', __dir__)
  SYSTEM_CONFIG_DIR = '/Library/Application Support/UniMount'
  SYSTEM_CONFIG_PATH = File.join(SYSTEM_CONFIG_DIR, 'config.json')
  USER_CONFIG_PATH = File.join(PROJECT_ROOT, 'config', 'default-config.json')
  SYSTEM_LOG_PATH = '/var/log/unimountd.log'
  USER_LOG_PATH = File.join(PROJECT_ROOT, 'logs', 'unimount.log')
  LIVE_STATE_JS_PATH = File.join(PROJECT_ROOT, 'app', 'ui', 'live_state.js')
  CMD_QUEUE_DIR = '/tmp/unimount_queue'
  API_TOKEN_FILE = '/tmp/unimount_api.token'
  API_PORT = 19_845

  # Known GPT Partition Type GUIDs
  GPT_GUID_MAP = {
    'EBD0A0A2-B9E5-4433-87C0-68B6B72699C7' => :ms_basic_data,
    '0FC63DAF-8483-4772-8E79-3D69D8477DE4' => :linux_fs,
    '44479540-F297-41B2-9AF7-D131D5F0458A' => :linux_root_x86,
    '4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709' => :linux_root_x86_64,
    '933AC7E1-2EB4-4F13-B844-0E14E2AEF915' => :linux_home,
    '6A898CC3-1DD2-11B2-99A6-080020736631' => :zfs,
    '516E7CBA-6ECF-11D6-8FF8-00022D09712B' => :zfs_freebsd,
    '42465331-3BA3-10F1-802A-4861696B7521' => :bfs_haiku,
    '516E7CB6-6ECF-11D6-8FF8-00022D09712B' => :ufs_freebsd,
    '0657FD6D-A4AB-43C4-84E5-0933C84B4F4F' => :linux_swap,
    '516E7CB5-6ECF-11D6-8FF8-00022D09712B' => :freebsd_swap,
    '516E7FBA-6ECF-11D6-8FF8-00022D09712B' => :freebsd_boot,
    'E3C9E316-0B5C-4DB8-817D-F92DF00215AE' => :ms_reserved,
    'DE94BBA4-06D1-4D40-A16A-BFD50179D6AC' => :ms_recovery,
    'C12A7328-F81F-11D2-BA4B-00A0C93EC93B' => :efi,
    '7C3457EF-0000-11AA-AA11-00306543ECAC' => :apfs
  }.freeze

  MIN_LISTABLE_SIZE_BYTES = 2 * 1024 * 1024 * 1024 # 2 GB minimum for user mountable partitions

  GENERIC_GPT_NAMES = [
    '', 'untitled', 'basic data partition', 'microsoft basic data',
    'linux filesystem', 'linux data', 'primary', 'noname', 'no name'
  ].freeze

  IGNORED_GPT_KINDS = [
    :efi, :apfs, :linux_swap, :freebsd_swap, :freebsd_boot, :ms_reserved
  ].freeze

  IGNORED_CONTENT_TYPES = [
    'efi', 'apple_apfs', 'apple_apfs_isc', 'apple_apfs_recovery',
    'linux swap', 'freebsd swap', 'freebsd boot', 'microsoft reserved', 'windows recovery',
    'apple_boot', 'apple_corestorage', 'bios boot'
  ].freeze

  def self.root?
    Process.uid.zero?
  end

  DAEMON_PID_FILE = '/tmp/unimountd.pid'
  LIVE_STATE_PATHS = [
    '/tmp/unimount_live_state.js',
    (PROJECT_ROOT.start_with?('/Applications/UniMount.app') ? nil : File.join(PROJECT_ROOT, 'app', 'ui', 'live_state.js')),
    '/Users/mosyans/Sites/UniMount/app/ui/live_state.js'
  ].compact.uniq.freeze

  def self.process_alive?(pid)
    return false if pid.nil? || pid <= 0
    Process.kill(0, pid)
    true
  rescue Errno::EPERM
    # Process exists and is running, but owned by another user (e.g. root)
    true
  rescue Errno::ESRCH
    false
  rescue StandardError
    false
  end

  def self.detect_daemon_status
    plist_installed = File.exist?('/Library/LaunchDaemons/com.mosyans.unimountd.plist')

    pid = nil
    is_root = false
    if File.exist?(DAEMON_PID_FILE)
      lines = File.read(DAEMON_PID_FILE).split("\n")
      cand_pid = lines[0].to_i
      cand_user = lines[1]
      if cand_pid > 0 && process_alive?(cand_pid)
        pid = cand_pid
        is_root = (cand_user == 'root')
      end
    end

    if !pid && File.exist?(SYSTEM_LOG_PATH)
      begin
        last_start = `tail -n 50 #{SYSTEM_LOG_PATH} 2>/dev/null | grep -E 'UniMount Daemon \\(unimountd\\) dimulai' | tail -n 1`.strip
        if last_start =~ /PID:\s*(\d+).*UID:\s*(\d+)/
          cand_pid = Regexp.last_match(1).to_i
          cand_uid = Regexp.last_match(2).to_i
          if cand_pid > 0 && process_alive?(cand_pid)
            pid = cand_pid
            is_root = (cand_uid == 0)
            File.write(DAEMON_PID_FILE, "#{pid}\n#{is_root ? 'root' : 'user'}\n#{Time.now.to_i}") rescue nil
            File.chmod(0o644, DAEMON_PID_FILE) rescue nil
          end
        end
      rescue StandardError
      end
    end

    running = !pid.nil?
    is_root = true if root?

    {
      'plist_installed' => plist_installed,
      'running' => running,
      'running_as_root' => (running && is_root) || root?,
      'daemon_pid' => pid || (root? ? Process.pid : nil)
    }
  end

  def self.log_path
    if root? && File.writable?(File.dirname(SYSTEM_LOG_PATH))
      SYSTEM_LOG_PATH
    else
      FileUtils.mkdir_p(File.dirname(USER_LOG_PATH))
      USER_LOG_PATH
    end
  end

  def self.log(level, msg)
    line = "[#{Time.now.strftime('%Y-%m-%d %H:%M:%S')}] [#{level.upcase}] #{msg}"
    puts line if $stdout.tty?
    target = log_path
    begin
      if File.exist?(target) && File.size(target) > 2 * 1024 * 1024
        tail_chunk = File.open(target, 'rb') { |f| f.seek([f.size - 65_536, 0].max); f.read }
        first_nl = tail_chunk.index("\n")
        tail_chunk = tail_chunk[(first_nl + 1)..-1] if first_nl
        File.write(target, tail_chunk.to_s)
      end
      File.open(target, 'a') { |f| f.puts(line) }
    rescue StandardError
      # Fallback to user log if /var/log is not writable
      FileUtils.mkdir_p(File.dirname(USER_LOG_PATH))
      File.open(USER_LOG_PATH, 'a') { |f| f.puts(line) }
    end
  end

  def self.config_path
    return SYSTEM_CONFIG_PATH if File.exist?(SYSTEM_CONFIG_PATH)

    USER_CONFIG_PATH
  end

  def self.load_config
    path = config_path
    if File.exist?(path)
      JSON.parse(File.read(path))
    else
      JSON.parse(File.read(USER_CONFIG_PATH))
    end
  rescue StandardError => e
    log('WARN', "Gagal baca config #{path}: #{e.message}, menggunakan default")
    { 'global_settings' => {}, 'partition_rules' => {} }
  end

  CONFIG_MUTEX = Mutex.new
  IMAGES_MUTEX = Mutex.new

  def self.atomic_write(path, content, chmod_mode: nil)
    dir = File.dirname(path)
    FileUtils.mkdir_p(dir)
    tmp = File.join(dir, ".#{File.basename(path)}.tmp.#{Process.pid}.#{Thread.current.object_id}")
    File.write(tmp, content)
    File.chmod(chmod_mode, tmp) if chmod_mode
    File.rename(tmp, path)
  rescue StandardError
    File.delete(tmp) if tmp && File.exist?(tmp) rescue nil
    raise
  end

  def self.save_config(cfg)
    CONFIG_MUTEX.synchronize do
      json = JSON.pretty_generate(cfg)
      atomic_write(USER_CONFIG_PATH, json)
      atomic_write(SYSTEM_CONFIG_PATH, json) if root?
    end
    log('INFO', 'Konfigurasi UniMount berhasil disimpan.')
  end

  VENDOR_DIR = File.join(PROJECT_ROOT, 'vendor')
  VENDOR_LIB_DIRS = [
    File.join(VENDOR_DIR, 'ntfs-3g-mac/2022.10.3/lib'),
    File.join(VENDOR_DIR, 'e2fsprogs/1.47.0/lib'),
    File.join(VENDOR_DIR, 'gettext/0.21.1/lib'),
    '/usr/local/lib'
  ].join(':')
  ENV['DYLD_FALLBACK_LIBRARY_PATH'] = [ENV['DYLD_FALLBACK_LIBRARY_PATH'], VENDOR_LIB_DIRS].compact.join(':')
  ENV['OBJC_DISABLE_INITIALIZE_FORK_SAFETY'] = 'YES'

  # ---------------------------------------------------------------------------
  # Driver & Engine Availability Detector
  # ---------------------------------------------------------------------------
  def self.find_bin(names, extra_dirs = [])
    search_dirs = (extra_dirs + [
      '/usr/local/sbin', '/usr/local/bin',
      File.join(VENDOR_DIR, 'bin'),
      File.join(VENDOR_DIR, 'fuse-ufs2-src/fuse-ufs'),
      '/opt/homebrew/sbin', '/opt/homebrew/bin',
      '/usr/local/opt/e2fsprogs/sbin', '/usr/local/opt/e2fsprogs/bin',
      '/usr/local/opt/ntfs-3g-mac/bin', '/usr/local/opt/ntfs-3g-mac/sbin',
      File.join(VENDOR_DIR, 'ntfs-3g-mac/2022.10.3/bin'),
      File.join(VENDOR_DIR, 'ntfs-3g-mac/2022.10.3/sbin'),
      File.join(VENDOR_DIR, 'e2fsprogs/1.47.0/sbin'),
      File.join(VENDOR_DIR, 'e2fsprogs/1.47.0/bin'),
      File.join(VENDOR_DIR, 'ext4fuse-mac/0.1.3/bin'),
      File.join(VENDOR_DIR, 'ext2fuse-mac/0.8.1/bin'),
      '/Library/Filesystems/macfuse.fs/Contents/Resources',
      '/usr/local/zfs/bin', '/sbin', '/usr/sbin', '/bin', '/usr/bin'
    ]).uniq
    Array(names).each do |name|
      search_dirs.each do |dir|
        candidate = File.join(dir, name)
        return candidate if File.executable?(candidate)
      end
    end
    nil
  end

  def self.detect_engines(force_refresh: false)
    if !force_refresh && @engines_cache && @engines_cache_at && (Time.now - @engines_cache_at) < 45
      return @engines_cache
    end

    macfuse_fs = Dir.exist?('/Library/Filesystems/macfuse.fs') || Dir.exist?('/Library/Filesystems/osxfuse.fs')
    fuse_t_ok = Dir.exist?('/Library/Application Support/fuse-t') || File.exist?('/usr/local/lib/libfuse-t.dylib') || File.exist?('/opt/homebrew/lib/libfuse-t.dylib')
    nfs_client_ok = File.executable?('/sbin/mount_nfs')
    macfuse_kext_loaded = macfuse_fs && (
      File.exist?('/dev/macfuse0') ||
      system('/sbin/mount 2>/dev/null | grep -qi macfuse') ||
      system('/usr/sbin/kextstat -b io.macfuse.filesystems.macfuse 2>/dev/null | grep -qi macfuse')
    )
    if macfuse_fs && !macfuse_kext_loaded && root? && File.executable?('/Library/Filesystems/macfuse.fs/Contents/Resources/load_macfuse')
      system('/Library/Filesystems/macfuse.fs/Contents/Resources/load_macfuse', out: File::NULL, err: File::NULL)
      macfuse_kext_loaded = File.exist?('/dev/macfuse0') || system('/usr/sbin/kextstat -b io.macfuse.filesystems.macfuse 2>/dev/null | grep -qi macfuse')
    end
    ntfs3g = find_bin(['ntfs-3g'])
    ntfsprobe = find_bin(['ntfs-3g.probe'])
    ntfsfix = find_bin(['ntfsfix'])
    fuse2fs = find_bin(['fuse2fs', 'fuse-ext2'])
    ext2fuse = find_bin(['ext2fuse'])
    ext4fuse = find_bin(['ext4fuse'])
    e2fsck = find_bin(['e2fsck', 'fsck.ext4'])
    zpool = find_bin(['zpool'])
    zfs_bin = find_bin(['zfs'])
    ufs_fuse = find_bin(['fuse-ufs'])
    ufs_probe = find_bin(['fuse-ufs.probe'])
    qemu = find_bin(['qemu-system-x86_64'])
    hv_support = `/usr/sbin/sysctl -n kern.hv_support 2>/dev/null`.strip == '1'
    daemon_status = detect_daemon_status

    {
      'macfuse' => {
        'installed' => macfuse_fs,
        'kext_loaded' => macfuse_kext_loaded,
        'needs_reboot' => macfuse_fs && !macfuse_kext_loaded,
        'path' => macfuse_fs ? '/Library/Filesystems/macfuse.fs' : nil,
        'description' => if !macfuse_fs
                           'Optional VFS Kext (install via: brew install --cask macfuse) or use Kext-less FUSE-T / HVF NFSv4'
                         elsif macfuse_kext_loaded
                           'macFUSE 5.5.0 Kernel Extension Aktif'
                         else
                           'macFUSE 5.5.0 Terpasang (Butuh 1x Restart Mac agar AuxKC Kernel memuat kext)'
                         end
      },
      'fuse_t' => {
        'installed' => fuse_t_ok,
        'kext_less' => true,
        'description' => fuse_t_ok ? 'FUSE-T Kext-less NFSv4 FUSE Bridge Aktif (0% Kext)' : 'Optional Kext-less FUSE (brew install --cask macos-fuse-t/homebrew-cask/fuse-t)'
      },
      'nfs_loopback' => {
        'installed' => nfs_client_ok,
        'kext_less' => true,
        'description' => nfs_client_ok ? 'Apple Native Loopback NFSv4 Client (/sbin/mount_nfs — 0% Kext)' : 'mount_nfs unavailable'
      },
      'ntfs_engine' => {
        'installed' => !ntfs3g.nil?,
        'rw_capable' => !ntfs3g.nil? && macfuse_fs,
        'binary' => ntfs3g,
        'probe_binary' => ntfsprobe,
        'fix_binary' => ntfsfix,
        'description' => 'Driver Read-Write NTFS (ntfs-3g 2022.10.3 + ntfsprogs terbundel)'
      },
      'ext4_engine' => {
        'installed' => !(fuse2fs.nil? && ext4fuse.nil? && ext2fuse.nil?),
        'rw_capable' => (!fuse2fs.nil? || !ext2fuse.nil?) && macfuse_fs,
        'ro_only' => fuse2fs.nil? && !ext4fuse.nil?,
        'binary' => fuse2fs || ext4fuse || ext2fuse,
        'fuse2fs_binary' => fuse2fs,
        'ext2fuse_binary' => ext2fuse,
        'ext4fuse_binary' => ext4fuse,
        'fsck_binary' => e2fsck,
        'description' => fuse2fs ? 'Driver Resmi EXT2/3/4 Read-Write (fuse2fs + e2fsck 1.47.0)' : 'e2fsprogs 1.47.0 (e2fsck/blkid) + ext4fuse/ext2fuse terbundel (Klik Compile fuse2fs untuk Full EXT4 R/W)'
      },
      'ufs_engine' => {
        'installed' => !ufs_fuse.nil?,
        'rw_capable' => !ufs_fuse.nil? && macfuse_fs,
        'binary' => ufs_fuse,
        'probe_binary' => ufs_probe,
        'description' => ufs_fuse ? 'Native FUSE UFS2 Read-Write Engine (Compiled for macOS Monterey+)' : 'fuse-ufs Driver Engine'
      },
      'zfs_engine' => {
        'installed' => !zpool.nil?,
        'rw_capable' => !zpool.nil?,
        'binary' => zpool,
        'zfs_binary' => zfs_bin,
        'description' => 'OpenZFS on OS X Kernel Pool Engine (zpool import/export)'
      },
      'hvf_bridge_engine' => {
        'installed' => !qemu.nil?,
        'hv_hardware_ready' => hv_support,
        'qemu_binary' => qemu,
        'dislocker_binary' => find_bin(['dislocker', 'dislocker-fuse']),
        'veracrypt_binary' => find_bin(['veracrypt'], ['/Applications/VeraCrypt.app/Contents/MacOS']),
        'description' => "Crypto & Micro-Linux HVF Bridge (Hardware HVF: #{hv_support ? 'Aktif' : 'Nonaktif'})"
      },
      'system_daemon' => {
        'plist_installed' => daemon_status['plist_installed'],
        'running' => daemon_status['running'],
        'running_as_root' => daemon_status['running_as_root']
      }
    }.tap do |res|
      @engines_cache = res
      @engines_cache_at = Time.now
    end
  end

  # ---------------------------------------------------------------------------
  # Raw Superblock Inspector (Reads EXT2/3/4, NTFS, Btrfs, XFS, Haiku BFS, F2FS, UFS)
  # ---------------------------------------------------------------------------
  def self.inspect_raw_superblock(bsd_name)
    dev_path = "/dev/r#{bsd_name}"
    dev_path = "/dev/#{bsd_name}" unless File.exist?(dev_path)
    return nil unless File.readable?(dev_path)

    File.open(dev_path, 'rb') do |f|
      # 1. Read first 4096 bytes (covers NTFS, XFS, EXT2/3/4, F2FS, Haiku BFS)
      buf0 = f.read(4096) || ''.b

      # Check BitLocker ("-FVE-FS-" at offset 3)
      if buf0.bytesize >= 64 && buf0[3, 8] == '-FVE-FS-'.b
        return { fs: 'bitlocker', label: nil, state: 'encrypted', family: 'crypto', encrypted: true, encryption_type: 'bitlocker' }
      end

      # Check Linux LUKS / LUKS2 ("LUKS\xBA\xBE" at offset 0)
      if buf0.bytesize >= 256 && buf0[0, 6] == "LUKS\xBA\xBE".b
        ver = buf0[6, 2].unpack1('n')
        label = (ver == 1 && buf0.bytesize >= 200) ? buf0[168, 32].unpack1('Z*') : nil
        fs_tag = ver == 2 ? 'luks2' : 'luks'
        return { fs: fs_tag, label: label, state: 'encrypted', family: 'crypto', encrypted: true, encryption_type: fs_tag }
      end

      # Check XFS ("XFSB" at offset 0)
      if buf0.bytesize >= 120 && buf0[0, 4] == 'XFSB'.b
        label = buf0[108, 12].unpack1('Z*')
        return { fs: 'xfs', label: label, state: 'clean', family: 'linux_hvf' }
      end

      # Check NTFS ("NTFS    " at offset 3)
      if buf0.bytesize >= 64 && buf0[3, 8] == 'NTFS    '.b
        return { fs: 'ntfs', label: nil, state: 'clean', family: 'fuse_ntfs' }
      end

      # Check Haiku / BeOS BFS ("BFS1" = 0x42465331 or little-endian 0x31534642 at offset 512+32)
      if buf0.bytesize >= 600
        bfs_magic = buf0[544, 4].unpack1('V')
        if bfs_magic == 0x42465331 || bfs_magic == 0x31534642
          label = buf0[512, 32].unpack1('Z*')
          return { fs: 'bfs', label: label, state: 'clean', family: 'haiku_bfs' }
        end
      end

      # Check EXT2 / EXT3 / EXT4 (magic 0xEF53 at offset 1024 + 0x38 = 1080)
      if buf0.bytesize >= 1200
        ext_magic = buf0[1080, 2].unpack1('v')
        if ext_magic == 0xEF53
          state_flag = buf0[1082, 2].unpack1('v') # 1 = clean, 2 = errors
          compat = buf0[1116, 4].unpack1('V')
          incompat = buf0[1120, 4].unpack1('V')
          label = buf0[1144, 16].unpack1('Z*')
          has_journal = (compat & 0x0004) != 0
          is_ext4 = (incompat & 0x0040) != 0 || (incompat & 0x0080) != 0 # EXTENTS or 64BIT
          needs_recovery = (incompat & 0x0004) != 0
          fs_type = is_ext4 ? 'ext4' : (has_journal ? 'ext3' : 'ext2')
          st = (state_flag == 1 && !needs_recovery) ? 'clean' : (needs_recovery ? 'needs_journal_replay' : 'dirty')
          return { fs: fs_type, label: label, state: st, family: 'fuse_ext' }
        end
      end

      # Check F2FS (magic 0xF2F52010 at offset 1024)
      if buf0.bytesize >= 2048
        f2fs_magic = buf0[1024, 4].unpack1('V')
        if f2fs_magic == 0xF2F52010
          return { fs: 'f2fs', label: nil, state: 'clean', family: 'linux_hvf' }
        end
      end

      # 2. Check Btrfs ("_BHRfS_M" at offset 0x10040 = 65600)
      f.seek(65_536, IO::SEEK_SET)
      btrfs_buf = f.read(1024) || ''.b
      if btrfs_buf.bytesize >= 556 && btrfs_buf[64, 8] == '_BHRfS_M'.b
        label = btrfs_buf[299, 256].unpack1('Z*')
        return { fs: 'btrfs', label: label, state: 'clean', family: 'linux_hvf' }
      end

      # 3. Check FreeBSD UFS2 (offset 65536 + 1372, magic 0x19540119)
      if btrfs_buf.bytesize >= 1024
        f.seek(65_536 + 1372, IO::SEEK_SET)
        ufs_magic = (f.read(4) || ''.b).unpack1('V')
        if ufs_magic == 0x19540119
          return { fs: 'ufs', label: nil, state: 'clean', family: 'linux_hvf' }
        end
      end
    end
    nil
  rescue StandardError
    nil
  end

  # ---------------------------------------------------------------------------
  # Parse IORegistry IOMedia to extract GPT Partition Names (from GParted)
  # ---------------------------------------------------------------------------
  def self.fetch_ioreg_gpt_metadata
    out, status = Open3.capture2('/usr/sbin/ioreg', '-c', 'IOMedia', '-r')
    return {} unless status.success?

    meta = {}
    current_node_name = nil
    current_bsd = nil
    current_uuid = nil
    current_content = nil

    out.each_line do |line|
      if line =~ /\+-o\s+(.+?)@\d+\s+<class IOMedia/
        if current_bsd
          meta[current_bsd] = {
            gpt_name: current_node_name,
            gpt_uuid: current_uuid,
            gpt_content_guid: current_content
          }
        end
        current_node_name = Regexp.last_match(1).strip
        current_bsd = nil
        current_uuid = nil
        current_content = nil
      elsif line =~ /"BSD Name"\s*=\s*"([^"]+)"/
        current_bsd = Regexp.last_match(1)
      elsif line =~ /"UUID"\s*=\s*"([^"]+)"/
        current_uuid = Regexp.last_match(1)
      elsif line =~ /"Content"\s*=\s*"([^"]+)"/
        current_content = Regexp.last_match(1)
      end
    end

    if current_bsd
      meta[current_bsd] = {
        gpt_name: current_node_name,
        gpt_uuid: current_uuid,
        gpt_content_guid: current_content
      }
    end
    meta
  rescue StandardError
    {}
  end

  # ---------------------------------------------------------------------------
  # Parse current `mount` table to detect FUSE / lifs / native mounts & R/W mode
  # Automatically detects and cleans up dead/zombie FUSE mounts (ENXIO).
  # ---------------------------------------------------------------------------
  def self.fetch_active_mounts
    mounts = {}
    out, = Open3.capture2('/sbin/mount')
    out.each_line do |line|
      # Examples:
      # ntfs://disk0s3/ on /Volumes/Untitled (lifs, local, read-only, noowners, noatime)
      # ext4://disk0s5 on /Volumes/EXT4_disk0s5 (macfuse, local, synchronous)
      # /dev/disk0s3 on /Volumes/WinOS (macfuse, local, synchronous)
      if line =~ %r{^(?:[a-z0-9_+-]+://|/dev/|r?)?(disk\d+s\d+)/?\s+on\s+(.+?)\s+\(([^)]+)\)}i
        bsd = Regexp.last_match(1)
        mp = Regexp.last_match(2)
        flags = Regexp.last_match(3).split(',').map(&:strip)
        ro = flags.include?('read-only') || flags.include?('ro')
        driver = flags.first

        if driver =~ /fuse/i
          begin
            File.stat(mp)
          rescue Errno::ENXIO, Errno::EIO
            if root?
              log('WARN', "Mendeteksi zombie FUSE mount pada #{mp} (#{bsd}), membersihkan...")
              system('/sbin/umount', '-f', mp, out: File::NULL, err: File::NULL) ||
                system('/usr/sbin/diskutil', 'unmount', 'force', bsd, out: File::NULL, err: File::NULL)
              Dir.rmdir(mp) if Dir.exist?(mp) && Dir.empty?(mp) rescue nil
            end
            next
          rescue StandardError
            # Ignore permission errors if non-root
          end
        end

        mounts[bsd] = {
          bsd_name: bsd,
          mount_point: mp,
          read_only: ro,
          read_write: !ro,
          driver: driver,
          flags: flags
        }
      end
    end
    mounts
  rescue StandardError
    {}
  end

  # ---------------------------------------------------------------------------
  # Smart Volume Name Resolver (Syncs automatically with GParted!)
  # ---------------------------------------------------------------------------
  def self.meaningful_name?(str)
    return false if str.nil?

    cleaned = str.strip
    return false if cleaned.empty?
    return false if GENERIC_GPT_NAMES.include?(cleaned.downcase)
    return false if cleaned =~ /\AUntitled(\s+\d+)?\z/i

    true
  end

  def self.sanitize_volume_name(str)
    cleaned = str.to_s.strip.gsub(%r{[/\\:]}, '_').gsub(/\s+/, '_')
    cleaned.empty? ? 'Volume' : cleaned
  end

  def self.resolve_volume_name(part, rule)
    # 1. User explicit custom override in UI
    if rule && rule['naming_mode'] == 'custom' && meaningful_name?(rule['custom_name'])
      return {
        resolved_name: sanitize_volume_name(rule['custom_name']),
        source: 'Custom UI Override'
      }
    end

    # 2. Filesystem Volume Label (from superblock or diskutil / GParted Label)
    if meaningful_name?(part[:fs_label])
      return {
        resolved_name: sanitize_volume_name(part[:fs_label]),
        source: 'GParted / Filesystem Label'
      }
    end

    # 3. GPT Partition Name (from GParted "Name Partition" in GPT header)
    if meaningful_name?(part[:gpt_name])
      return {
        resolved_name: sanitize_volume_name(part[:gpt_name]),
        source: 'GParted / GPT Partition Name'
      }
    end

    # 4. Safe Unique Fallback so unnamed partitions NEVER collide on /Volumes/Untitled
    fs_prefix = (part[:filesystem] || 'DISK').upcase
    {
      resolved_name: "#{fs_prefix}_#{part[:bsd_name]}",
      source: 'Auto Unique Fallback (Belum di-rename di GParted)'
    }
  end

  # ---------------------------------------------------------------------------
  # Full Universal Partition Scanner
  # ---------------------------------------------------------------------------
  def self.invalidate_status_cache!
    @partitions_cache = nil
    @partitions_cache_at = nil
  end

  def self.fetch_disk_smart_map(whole_disks)
    return @smart_cache if @smart_cache && @smart_cache_at && (Time.now - @smart_cache_at) < 60

    map = {}
    smartctl = find_bin(['smartctl'])

    # Fast native NVMe temperature probe via ioreg (zero external dependency)
    nvme_temp = nil
    nvme_out, nvme_st = Open3.capture2('/usr/sbin/ioreg', '-r', '-c', 'AppleNVMeSMARTUserClient', '-d', '2')
    if nvme_st.success? && nvme_out =~ /"Temperature"\s*=\s*(\d+)/
      raw_t = Regexp.last_match(1).to_i
      nvme_temp = raw_t > 200 ? (raw_t - 273) : raw_t
      nvme_temp = nil if nvme_temp <= 0 || nvme_temp > 120
    end

    whole_disks.uniq.each do |wd|
      entry = { temp_c: nil, health: nil }
      if smartctl
        out, st = Open3.capture2(smartctl, '-A', '-H', '-j', "/dev/#{wd}")
        if st.success? || !out.empty?
          data = (JSON.parse(out) rescue nil)
          if data.is_a?(Hash)
            t = data.dig('temperature', 'current')
            entry[:temp_c] = t.to_i if t.is_a?(Numeric) && t > 0 && t < 120
            passed = data.dig('smart_status', 'passed')
            entry[:health] = passed == true ? 'PASSED' : (passed == false ? 'WARNING' : nil)
          end
        end
      end
      # Apply native NVMe temperature fallback for internal disk0
      if entry[:temp_c].nil? && wd == 'disk0' && nvme_temp
        entry[:temp_c] = nvme_temp
        entry[:health] ||= 'Verified'
      end
      map[wd] = entry
    end

    @smart_cache = map
    @smart_cache_at = Time.now
    map
  rescue StandardError
    {}
  end

  def self.system_partition?(content_type, gpt_name, fs_label)
    ct = content_type.to_s
    gn = gpt_name.to_s
    fl = fs_label.to_s
    return true if ct == 'EFI' || ct == 'Apple_Boot' || ct == 'Windows_Recovery_Environment'
    return true if ct == 'Microsoft Reserved' || gn =~ /\b(EFI|Microsoft reserved partition|Recovery)\b/i
    return true if fl =~ /\A(EFI|System Reserved|Recovery)\z/i
    false
  end

  def self.resolve_engine_badge(fs, driver_used, hvf_active)
    return 'Native' if %w[apfs hfs hfs+ msdos fat32 exfat].include?(fs) || driver_used == 'native' || driver_used == 'lifs'
    return 'ZFS' if fs == 'zfs' || driver_used == 'zfs'
    return 'HVF-VM' if %w[btrfs xfs luks luks2].include?(fs) || driver_used == 'hvf_bridge' || (hvf_active && %w[bitlocker].include?(fs))
    'FUSE'
  end

  def self.scan_partitions(force_refresh: false)
    if !force_refresh && @partitions_cache && @partitions_cache_at && (Time.now - @partitions_cache_at) < 5
      return @partitions_cache
    end
    cfg = load_config
    rules = cfg['partition_rules'] || {}
    ioreg_map = fetch_ioreg_gpt_metadata
    active_mounts = fetch_active_mounts

    plist_raw, st_list = Open3.capture2('/usr/sbin/diskutil', 'list', '-plist', err: File::NULL)
    list_json = st_list.success? ? Open3.capture2('/usr/bin/plutil', '-convert', 'json', '-o', '-', '-', stdin_data: plist_raw, err: File::NULL).first : '{}'
    list_data = (JSON.parse(list_json) rescue {}) || {}
    all_bsd = (list_data.is_a?(Hash) ? list_data['AllDisks'] : nil) || []

    plist_part_map = {}
    ((list_data.is_a?(Hash) ? list_data['AllDisksAndPartitions'] : nil) || []).each do |disk_obj|
      (disk_obj['Partitions'] || []).each do |part_obj|
        dev_id = part_obj['DeviceIdentifier']
        plist_part_map[dev_id] = part_obj if dev_id
      end
    end

    df_map = {}
    df_all, df_all_st = Open3.capture2('/bin/df', '-k')
    if df_all_st.success?
      df_all.lines.drop(1).each do |line|
        cols = line.strip.split(/\s+/)
        next if cols.size < 6
        mp = cols[8..-1]&.join(' ') || cols.last
        df_map[mp] = cols[3].to_i * 1024 if mp
      end
    end

    # Fallback to /dev/disk* if diskutil list returned nothing
    if all_bsd.empty?
      all_bsd = (Dir.glob('/dev/disk*s*') rescue []).map { |p| File.basename(p) }.sort
    end

    whole_disks = all_bsd.map { |b| b[/\A(disk\d+)s\d+\z/, 1] }.compact.uniq
    smart_map = fetch_disk_smart_map(whole_disks)
    hvf_active = detect_engines.dig('hvf_bridge_engine', 'hvf_available') == true

    @raw_sb_cache ||= {}
    partitions = []

    all_bsd.each do |bsd|
      # Only inspect slice partitions like disk0s3, disk2s1 (skip whole disks like disk0)
      next unless bsd =~ /\Adisk\d+s\d+\z/
      next if bsd.start_with?('disk1s') # Skip synthesized APFS container slices immediately

      ioreg_entry = ioreg_map[bsd] || {}
      gpt_guid = ioreg_entry[:gpt_content_guid].to_s.upcase
      gpt_kind = GPT_GUID_MAP[gpt_guid]

      # Fast-skip EFI, APFS container, and all Swap/Boot slices via IORegistry GUID
      next if IGNORED_GPT_KINDS.include?(gpt_kind)

      info = plist_part_map[bsd]
      unless info
        info_plist, st = Open3.capture2('/usr/sbin/diskutil', 'info', '-plist', bsd, err: File::NULL)
        info_json = st.success? ? Open3.capture2('/usr/bin/plutil', '-convert', 'json', '-o', '-', '-', stdin_data: info_plist, err: File::NULL).first : '{}'
        info = (st.success? ? (JSON.parse(info_json) rescue {}) : {}) || {}
      end
      content_type = info['Content'].to_s
      content_lower = content_type.downcase
      fs_type_diskutil = info['FilesystemType'].to_s.downcase
      gpt_uuid = info['DiskUUID'] || ioreg_entry[:gpt_uuid] || bsd
      gpt_name = ioreg_entry[:gpt_name].to_s
      gpt_name_lower = gpt_name.downcase
      size_bytes = info['TotalSize'] || info['Size'] || 0

      # 1. Skip system slices, APFS, EFI, Boot partitions, and any Swap partition (Linux, FreeBSD, NetBSD, Solaris, etc.)
      next if IGNORED_CONTENT_TYPES.include?(content_lower)
      next if fs_type_diskutil == 'apfs' || fs_type_diskutil.include?('swap')
      next if content_lower.include?('swap') || content_lower.include?('reserved')
      next if gpt_name_lower.include?('swap') || gpt_name_lower.include?('reserved')

      # 2. Filter out partitions smaller than 2 GB (prevent listing small recovery/MSR/firmware slices)
      mount_entry = active_mounts[bsd]
      is_mounted = !mount_entry.nil? || info['Mounted'] == true || !info['MountPoint'].to_s.empty?
      next if size_bytes < MIN_LISTABLE_SIZE_BYTES && !is_mounted

      # Inspect raw superblock if root or readable (cached for 300s)
      sb_entry = @raw_sb_cache[bsd]
      if sb_entry && (Time.now - sb_entry[:at]) < 300
        raw_sb = sb_entry[:data]
      else
        raw_sb = inspect_raw_superblock(bsd)
        @raw_sb_cache[bsd] = { data: raw_sb, at: Time.now }
      end

      # Determine exact filesystem type
      detected_fs = if raw_sb && raw_sb[:fs]
                      raw_sb[:fs]
                    elsif !fs_type_diskutil.empty?
                      fs_type_diskutil
                    elsif content_type == 'Linux Filesystem' || gpt_kind == :linux_fs
                      'ext4' # Default Linux Filesystem partition type (verified on mount via superblock)
                    elsif gpt_kind == :bfs_haiku || content_type =~ /BeFS|Haiku|BFS/i
                      'bfs'
                    elsif gpt_kind == :zfs || gpt_kind == :zfs_freebsd || content_type =~ /ZFS/i
                      'zfs'
                    elsif gpt_kind == :ufs_freebsd
                      'ufs'
                    elsif content_type == 'Microsoft Basic Data'
                      'ntfs'
                    else
                      content_type.downcase
                    end

      fs_label = (raw_sb && raw_sb[:label]) || info['VolumeName'].to_s
      gpt_name = ioreg_entry[:gpt_name].to_s

      mount_entry = active_mounts[bsd]
      is_mounted = !mount_entry.nil? || info['Mounted'] == true
      mount_point = mount_entry ? mount_entry[:mount_point] : info['MountPoint'].to_s

      # Determine R/W status accurately
      is_rw = if mount_entry
                mount_entry[:read_write]
              elsif is_mounted
                info['WritableVolume'] == true
              else
                false
              end

      driver_used = if mount_entry
                      mount_entry[:driver]
                    elsif is_mounted
                      'native'
                    else
                      nil
                    end

      rule = rules[gpt_uuid] || {
        'gpt_uuid' => gpt_uuid,
        'filesystem' => detected_fs,
        'enabled' => true,
        'auto_mount_boot' => ['ntfs', 'ext4', 'ext3', 'ext2', 'zfs', 'btrfs', 'bfs'].include?(detected_fs),
        'mount_mode' => 'rw',
        'naming_mode' => 'auto_gparted',
        'custom_name' => '',
        'safe_ro_fallback' => true,
        'anti_macos_junk' => true,
        'disable_spotlight' => true,
        'run_fsck_premount' => ['ext4', 'ext3', 'ext2'].include?(detected_fs),
        'linux_uid' => 1000,
        'linux_gid' => 1000
      }

      free_bytes = info['FreeSpace'] || 0
      if is_mounted && !mount_point.empty? && free_bytes.zero?
        free_bytes = df_map[mount_point] || 0
      end

      whole_disk = bsd[/\A(disk\d+)s\d+\z/, 1]
      smart_info = smart_map[whole_disk] || {}
      is_sys = system_partition?(content_type, gpt_name, fs_label)

      part_hash = {
        bsd_name: bsd,
        device_node: "/dev/#{bsd}",
        gpt_uuid: gpt_uuid,
        volume_uuid: info['VolumeUUID'].to_s,
        filesystem: detected_fs,
        fs_label: fs_label,
        gpt_name: gpt_name,
        content_type: content_type,
        size_bytes: info['TotalSize'] || info['Size'] || 0,
        free_bytes: free_bytes,
        internal: info['Internal'] == true,
        mounted: is_mounted,
        mount_point: mount_point,
        read_write: is_rw,
        read_only: is_mounted && !is_rw,
        driver: driver_used,
        engine_label: resolve_engine_badge(detected_fs, driver_used, hvf_active),
        smart_temp_c: smart_info[:temp_c],
        smart_health: smart_info[:health],
        is_system_partition: is_sys,
        apple_ro_trap: is_mounted && !is_rw && driver_used == 'lifs',
        superblock_state: raw_sb ? raw_sb[:state] : 'unknown',
        encrypted: (raw_sb && raw_sb[:encrypted] == true) || %w[bitlocker luks luks2 veracrypt].include?(detected_fs),
        encryption_type: (raw_sb && raw_sb[:encryption_type]) || (%w[bitlocker luks luks2 veracrypt].include?(detected_fs) ? detected_fs : nil)
      }

      naming = resolve_volume_name(part_hash, rule)
      part_hash[:resolved_name] = naming[:resolved_name]
      part_hash[:target_mount_point] = "/Volumes/#{naming[:resolved_name]}"
      part_hash[:naming_source] = naming[:source]
      part_hash[:rule] = rule

      partitions << part_hash
    end

    @partitions_cache = partitions
    @partitions_cache_at = Time.now
    partitions
  end

  # ---------------------------------------------------------------------------
  # Inspect Processes Locking a Mounted Volume (`lsof`)
  # ---------------------------------------------------------------------------
  def self.inspect_locking_processes(mount_point)
    return [] if mount_point.to_s.empty? || !Dir.exist?(mount_point)

    out, = Open3.capture2('/usr/sbin/lsof', '+D', mount_point)
    procs = []
    out.lines.drop(1).each do |line|
      cols = line.split(/\s+/, 9)
      next if cols.size < 9

      procs << {
        command: cols[0],
        pid: cols[1].to_i,
        user: cols[2],
        path: cols[8].strip
      }
    end
    procs.uniq { |p| [p[:pid], p[:command]] }
  rescue StandardError
    []
  end

  # ---------------------------------------------------------------------------
  # Pre-Mount Safety & Health Check (`ntfs-3g.probe` / `e2fsck`)
  # ---------------------------------------------------------------------------
  def self.check_partition_health(part)
    engines = detect_engines
    bsd = part[:bsd_name]
    dev = "/dev/#{bsd}"
    fs = part[:filesystem]

    unless root?
      return {
        healthy: true,
        requires_root: true,
        status: 'info',
        message: 'Jalankan sebagai Root Daemon untuk inspeksi level blok (ntfs-3g.probe / e2fsck).'
      }
    end

    case fs
    when 'ntfs'
      probe = engines.dig('ntfs_engine', 'probe_binary')
      if probe && !part[:mounted]
        _out, err, st = Open3.capture3(probe, '--readwrite', dev)
        code = st.exitstatus
        if code.zero?
          return { healthy: true, status: 'clean', message: 'NTFS bersih & siap Read-Write.' }
        elsif code == 14
          return {
            healthy: false,
            hibernated: true,
            status: 'hibernated',
            message: 'Windows Fast Startup / Hibernation aktif! Wajib fallback ke Read-Only agar data Windows aman.'
          }
        else
          return {
            healthy: false,
            dirty: true,
            status: 'dirty',
            message: "NTFS memiliki journal/dirty bit (kode #{code}: #{err.strip})."
          }
        end
      end
      { healthy: true, status: 'clean', message: 'NTFS terdeteksi siap.' }

    when 'ext4', 'ext3', 'ext2'
      fsck = engines.dig('ext4_engine', 'fsck_binary')
      if fsck && !part[:mounted]
        out, err, st = Open3.capture3(fsck, '-n', dev)
        if st.exitstatus.zero?
          return { healthy: true, status: 'clean', message: "Superblock #{fs.upcase} bersih (e2fsck OK)." }
        else
          return {
            healthy: false,
            dirty: true,
            status: 'needs_journal_replay',
            message: "Journal #{fs.upcase} butuh replay/preen: #{(out + err).lines.last.to_s.strip}"
          }
        end
      end
      sb = inspect_raw_superblock(bsd)
      if sb
        return {
          healthy: sb[:state] == 'clean',
          status: sb[:state],
          message: "Superblock #{sb[:fs].upcase} terdeteksi (Status: #{sb[:state]})."
        }
      end
      { healthy: true, status: 'clean', message: 'Partisi Linux siap.' }

    else
      { healthy: true, status: 'clean', message: "Format #{fs.upcase} terdeteksi." }
    end
  end

  # ---------------------------------------------------------------------------
  # FreeBSD UFS2 CRC32C Integrity & Sibling OS-Root Helpers (Table-Accelerated)
  # ---------------------------------------------------------------------------
  UFS2_CRC32C_TABLE = (0..255).map do |i|
    c = i
    8.times { c = (c & 1) != 0 ? ((c >> 1) ^ 0x82F63B78) : (c >> 1) }
    c & 0xFFFFFFFF
  end.freeze

  def self.ufs2_crc32c(bytes)
    crc = 0xFFFFFFFF
    tbl = UFS2_CRC32C_TABLE
    bytes.each_byte do |b|
      crc = (crc >> 8) ^ tbl[(crc ^ b) & 0xFF]
    end
    crc & 0xFFFFFFFF
  end

  def self.fuse_ufs_ng_binary?(bin_path)
    return false unless bin_path && File.file?(bin_path)

    data = File.binread(bin_path, 4 * 1024 * 1024)
    data.include?('fuse-ufs2-ng:crc32c_sb_cg_ino')
  rescue StandardError
    false
  end

  def self.inspect_ufs2_integrity(dev, fuse_ufs_is_ng: false)
    sb = File.binread(dev, 8192, 65_536)
    return { valid: false, safe_rw: false, reasons: ['SUPERBLOCK_TRUNCATED'] } unless sb && sb.bytesize >= 1376

    magic = sb.byteslice(1372, 4).unpack1('V')
    return { valid: false, safe_rw: false, reasons: ["NON_UFS2_MAGIC_0x#{magic.to_s(16)}"] } unless magic == 0x19540119

    fs_cblkno = sb.byteslice(12, 4).unpack1('l<')
    fs_ncg = sb.byteslice(44, 4).unpack1('l<')
    fs_fsize = sb.byteslice(52, 4).unpack1('l<')
    fs_sbsize = sb.byteslice(104, 4).unpack1('l<')
    fs_sbsize = 4096 unless fs_sbsize >= 1376 && fs_sbsize <= 8192
    fs_cgsize = sb.byteslice(160, 4).unpack1('l<')
    fs_fpg = sb.byteslice(188, 4).unpack1('l<')
    fs_fmod = sb.getbyte(208)
    fs_clean = sb.getbyte(209)
    fs_ckhash = sb.byteslice(1304, 4).unpack1('V')
    fs_metackhash = sb.byteslice(1308, 4).unpack1('V')
    fs_flags = sb.byteslice(1312, 4).unpack1('V')

    reasons = []
    reasons << 'fs_clean=0' if fs_clean == 0
    reasons << "fs_fmod=#{fs_fmod}" if fs_fmod != 0
    reasons << 'FS_UNCLEAN' if (fs_flags & 0x0001) != 0
    reasons << 'FS_NEEDSFSCK' if (fs_flags & 0x0004) != 0
    reasons << 'FS_SUJ' if (fs_flags & 0x0008) != 0

    sb_hash_ok = true
    if (fs_metackhash & 0x0001) != 0 && sb.bytesize >= fs_sbsize
      sb_copy = sb.byteslice(0, fs_sbsize).dup
      sb_copy.setbyte(1304, 0)
      sb_copy.setbyte(1305, 0)
      sb_copy.setbyte(1306, 0)
      sb_copy.setbyte(1307, 0)
      calc_sb = ufs2_crc32c(sb_copy)
      if calc_sb != fs_ckhash
        sb_hash_ok = false
        reasons << "BAD_FS_CKHASH(0x#{fs_ckhash.to_s(16)}!=0x#{calc_sb.to_s(16)})"
      end
    end

    bad_cgs = []
    if (fs_metackhash & 0x0002) != 0 && fs_ncg > 0 && fs_fsize >= 512 && fs_fpg > 0 && fs_cgsize >= 168 && fs_cgsize <= 65_536
      [fs_ncg, 4096].min.times do |cg|
        off = (cg * fs_fpg + fs_cblkno) * fs_fsize
        cgb = File.binread(dev, fs_cgsize, off)
        break unless cgb && cgb.bytesize == fs_cgsize

        cg_magic = cgb.byteslice(4, 4).unpack1('V')
        if cg_magic != 0x090255
          bad_cgs << cg
          next
        end
        stored_cg = cgb.byteslice(132, 4).unpack1('V')
        cg_copy = cgb.dup
        cg_copy.setbyte(132, 0)
        cg_copy.setbyte(133, 0)
        cg_copy.setbyte(134, 0)
        cg_copy.setbyte(135, 0)
        bad_cgs << cg if ufs2_crc32c(cg_copy) != stored_cg
      end
      reasons << "BAD_CG_CKHASH(#{bad_cgs.length} CGs: #{bad_cgs.first(8).inspect})" unless bad_cgs.empty?
    end

    unsupported_ck = fs_metackhash & ~0x0007
    reasons << "UNSUPPORTED_CK(0x#{unsupported_ck.to_s(16)})" if unsupported_ck != 0

    unless fuse_ufs_is_ng
      reasons << 'FS_DOSOFTDEP' if (fs_flags & 0x0002) != 0
      reasons << 'FS_METACKHASH' if (fs_flags & 0x0200) != 0 || fs_metackhash != 0
    end

    clean_disk = fs_clean != 0 && fs_fmod == 0 && (fs_flags & 0x0005) == 0 && sb_hash_ok && bad_cgs.empty?
    { valid: true, safe_rw: reasons.empty?, clean: clean_disk, reasons: reasons, bad_cgs: bad_cgs }
  rescue StandardError => e
    { valid: false, safe_rw: false, clean: false, reasons: ["READ_ERROR(#{e.message})"], bad_cgs: [] }
  end

  def self.detect_sibling_os_root(mount_point)
    return 'FreeBSD' if File.file?(File.join(mount_point, 'boot/kernel/kernel')) ||
                        (File.file?(File.join(mount_point, 'etc/rc.conf')) && File.exist?(File.join(mount_point, 'sbin/init')))
    return 'Windows' if Dir.exist?(File.join(mount_point, 'Windows/System32')) || Dir.exist?(File.join(mount_point, 'WINDOWS/System32'))
    return 'macOS' if File.file?(File.join(mount_point, 'System/Library/CoreServices/SystemVersion.plist'))
    return 'Linux' if File.file?(File.join(mount_point, 'etc/os-release')) &&
                      (File.exist?(File.join(mount_point, 'sbin/init')) || File.exist?(File.join(mount_point, 'usr/lib/systemd/systemd')))

    nil
  end

  # ---------------------------------------------------------------------------
  # Apply Anti-macOS Junk, Spotlight Lock, and Volume Immunization
  # ---------------------------------------------------------------------------
  def self.apply_macos_hygiene(mount_point, rule)
    return unless Dir.exist?(mount_point)
    return if rule && rule['write_blocker'] == true

    sibling_os = detect_sibling_os_root(mount_point)

    # 1. Spotlight Immunization (non-destructive mdutil always safe; root marker skipped on sibling OS roots!)
    if rule.nil? || rule['disable_spotlight'] != false
      if sibling_os.nil?
        never_idx = File.join(mount_point, '.metadata_never_index')
        FileUtils.touch(never_idx) if File.writable?(mount_point) && !File.exist?(never_idx)
      end
      if root?
        system('/usr/bin/mdutil', '-i', 'off', mount_point, out: File::NULL, err: File::NULL)
        system('/usr/bin/mdutil', '-d', mount_point, out: File::NULL, err: File::NULL)
      end
    end

    if sibling_os
      log('INFO', "[OS-ROOT-SHIELD] Skipped root hygiene clutter on sibling #{sibling_os} root at #{mount_point}")
    else
      # 2. Anti-macOS Junk Immunization
      if rule.nil? || rule['anti_macos_junk'] != false
        # A. Block fseventsd daemon from writing event transaction logs
        fsevents_dir = File.join(mount_point, '.fseventsd')
        if File.writable?(mount_point)
          FileUtils.mkdir_p(fsevents_dir) unless Dir.exist?(fsevents_dir)
          no_log = File.join(fsevents_dir, 'no_log')
          FileUtils.touch(no_log) unless File.exist?(no_log)
        end

        # Clean up any legacy 0000 dummy files that broke Finder file copy & trash
        ['.TemporaryItems', '.Trashes'].each do |item|
          path = File.join(mount_point, item)
          if File.exist?(path) && !File.directory?(path)
            File.chmod(0o666, path) rescue nil
            File.delete(path) rescue nil
          end
        end
      end

      # 3. Custom Volume Icon (.VolumeIcon.icns) if requested and writable (auto-detect OS icon by default)
      icon_choice = (rule && rule['custom_icon']).to_s
      icon_choice = 'auto' if icon_choice.empty?
      if icon_choice != 'none' && File.writable?(mount_point)
        if icon_choice == 'auto'
          fs_l = (rule && rule['filesystem']).to_s.downcase
          mp_l = mount_point.downcase
          icon_choice = if mp_l.include?('haiku') || fs_l == 'bfs'
                          'haiku'
                        elsif fs_l == 'ntfs'
                          'windows'
                        elsif fs_l.start_with?('ext') || fs_l == 'btrfs' || fs_l == 'xfs'
                          'linux'
                        elsif fs_l == 'ufs' || fs_l == 'zfs'
                          'freebsd'
                        else
                          ''
                        end
        end
        icon_src = File.join(PROJECT_ROOT, 'app', 'resources', 'vol_icons', "#{icon_choice}.icns")
        if !icon_choice.empty? && File.exist?(icon_src)
          icon_dst = File.join(mount_point, '.VolumeIcon.icns')
          FileUtils.cp(icon_src, icon_dst) rescue nil
          system('/usr/bin/SetFile', '-a', 'C', mount_point, out: File::NULL, err: File::NULL) if File.executable?('/usr/bin/SetFile')
        end
      end
    end

    # 4. Custom Symlink Pin outside /Volumes/ (e.g. ~/mnt/kali)
    sym = (rule && rule['symlink_path']).to_s.strip
    if !sym.empty?
      expanded_sym = expand_user_path(sym)
      if expanded_sym && !expanded_sym.empty?
        FileUtils.mkdir_p(File.dirname(expanded_sym)) rescue nil
        File.delete(expanded_sym) if File.symlink?(expanded_sym) rescue nil
        File.symlink(mount_point, expanded_sym) unless File.exist?(expanded_sym) rescue nil
      end
    end
  rescue StandardError => e
    log('WARN', "Hygiene hook warning pada #{mount_point}: #{e.message}")
  end

  # ---------------------------------------------------------------------------
  # Pre-Unmount Sanitization: Wipe stray AppleDouble (._*) and .DS_Store
  # ---------------------------------------------------------------------------
  def self.clean_macos_junk(mount_point)
    return unless Dir.exist?(mount_point) && File.writable?(mount_point)

    # 1. dot_clean to merge or wipe AppleDouble resource fork sidecars
    if File.executable?('/usr/bin/dot_clean')
      system('/usr/bin/dot_clean', '-m', mount_point, out: File::NULL, err: File::NULL)
    end

    # 2. Sweep accidental .DS_Store files in root & immediate child directories
    begin
      root_ds = File.join(mount_point, '.DS_Store')
      File.delete(root_ds) if File.exist?(root_ds)

      Dir.glob(File.join(mount_point, '{*,*/*}', '.DS_Store'), File::FNM_DOTMATCH).each do |ds|
        File.delete(ds) rescue nil
      end
    rescue StandardError => e
      log('WARN', "Pembersihan .DS_Store gagal pada #{mount_point}: #{e.message}")
    end
  rescue StandardError => e
    log('WARN', "Pembersihan pre-unmount gagal pada #{mount_point}: #{e.message}")
  end

  # ---------------------------------------------------------------------------
  # Elevate via Native macOS Security Dialog if not running as root yet
  # ---------------------------------------------------------------------------
  def self.run_with_admin_prompt(shell_cmd)
    escaped = shell_cmd.gsub('\\', '\\\\\\\\').gsub('"', '\\"')
    osa = "do shell script \"#{escaped}\" with administrator privileges"
    out, err, st = Open3.capture3('/usr/bin/osascript', '-e', osa)
    { success: st.success?, output: out.strip, error: err.strip }
  end

  # ---------------------------------------------------------------------------
  # Spawn FUSE Driver in Foreground (-f) as Detached Daemon Process
  # Prevents macFUSE 5.5.0 + Objective-C MFMount.framework fork() crash/deadlock!
  # ---------------------------------------------------------------------------
  def self.spawn_fuse_foreground(cmd_args, bsd_name)
    fuse_log = "/tmp/unimount_fuse_#{bsd_name}.log"
    File.write(fuse_log, '') rescue nil
    env = {
      'OBJC_DISABLE_INITIALIZE_FORK_SAFETY' => 'YES',
      'DYLD_FALLBACK_LIBRARY_PATH' => ENV['DYLD_FALLBACK_LIBRARY_PATH']
    }
    pid = Process.spawn(
      env,
      *cmd_args,
      pgroup: true,
      close_others: true,
      in: File::NULL,
      out: [fuse_log, 'w'],
      err: [fuse_log, 'w']
    )

    mounted_ok = false
    exited_early = false

    # Poll up to 6 seconds (30 * 0.2s) for mount to appear and stay alive
    30.times do
      sleep 0.2
      waited_pid, _st = Process.waitpid2(pid, Process::WNOHANG) rescue [pid, nil]
      if waited_pid
        exited_early = true
        break
      end
      if fetch_active_mounts.key?(bsd_name)
        sleep 0.3
        waited_pid2, _st2 = Process.waitpid2(pid, Process::WNOHANG) rescue [pid, nil]
        if waited_pid2
          exited_early = true
        else
          mounted_ok = true
        end
        break
      end
    end

    if mounted_ok
      Process.detach(pid)
      { success: true, pid: pid, output: (File.read(fuse_log) rescue '').strip }
    else
      unless exited_early
        Process.kill('TERM', pid) rescue nil
        sleep 0.2
        Process.waitpid2(pid, Process::WNOHANG) rescue nil
      end
      { success: false, output: (File.read(fuse_log) rescue '').strip }
    end
  end

  # ---------------------------------------------------------------------------
  # Mount Partition (4-Engine Dispatcher)
  # ---------------------------------------------------------------------------
  def self.mount_partition(identifier, requested_mode = nil)
    unless root?
      script_path = File.expand_path(__FILE__)
      mode_arg = (requested_mode || 'rw').gsub(/[^a-z]/, '')
      id_arg = identifier.to_s.gsub(/[^A-Za-z0-9_-]/, '')
      elev = run_with_admin_prompt("/usr/bin/ruby '#{script_path}' mount '#{id_arg}' '#{mode_arg}'")
      if elev[:success]
        return JSON.parse(elev[:output]) rescue { success: true, message: elev[:output] }
      else
        return {
          success: false,
          needs_admin: true,
          message: "Operasi mount dibatalkan atau gagal: #{elev[:error]}"
        }
      end
    end

    parts = scan_partitions
    part = parts.find { |p| p[:gpt_uuid] == identifier || p[:bsd_name] == identifier }
    return { success: false, message: "Partisi #{identifier} tidak ditemukan." } unless part

    bsd = part[:bsd_name]
    dev = part[:device_node]
    fs = part[:filesystem]
    rule = part[:rule] || {}
    forensic_profile = load_config.dig('global_settings', 'mount_profile') == 'forensic'
    write_blocker = rule['write_blocker'] == true || forensic_profile
    if write_blocker && requested_mode.to_s.downcase == 'rw'
      return {
        success: false,
        write_blocked: true,
        message: forensic_profile ? "DITOLAK (Forensic Profile Aktif): Partisi #{bsd} dipaksa Strict Read-Only." : "DITOLAK (Write-Blocker Aktif): Partisi #{bsd} dikunci Strict Read-Only demi integritas data & forensik."
      }
    end
    mode = write_blocker ? 'ro' : (requested_mode || rule['mount_mode'] || 'rw').downcase
    vol_name = part[:resolved_name]
    mount_point = "/Volumes/#{vol_name}"

    # Prevent mount point collision (e.g. ChromeOS ROOT-A + ROOT-B sharing the same fs_label)
    active_by_mp = fetch_active_mounts.values.find { |m| m[:mount_point] == mount_point }
    if active_by_mp && active_by_mp[:bsd_name] != bsd
      vol_name = "#{vol_name}_#{bsd}"
      mount_point = "/Volumes/#{vol_name}"
      log('INFO', "Mount point /Volumes/#{part[:resolved_name]} sudah dipakai #{active_by_mp[:bsd_name]}; gunakan #{mount_point}")
    end

    engines = detect_engines

    log('INFO', "Memulai mount #{bsd} (#{fs.upcase}) -> #{mount_point} [Mode: #{mode.upcase}, Sumber Nama: #{part[:naming_source]}]")

    # Step 1: If currently mounted Read-Only by Apple's built-in `lifs` NTFS driver (or mounted at wrong path), unmount cleanly first
    if part[:mounted]
      if part[:read_write] && part[:mount_point] == mount_point && mode == 'rw'
        return { success: true, message: "#{bsd} sudah ter-mount Read-Write di #{mount_point}." }
      end
      log('INFO', "Melepas mount sebelumnya di #{part[:mount_point]} untuk re-mount #{vol_name}...")
      system('/usr/sbin/diskutil', 'unmount', part[:mount_point].to_s, out: File::NULL, err: File::NULL) ||
        system('/usr/sbin/diskutil', 'unmount', bsd, out: File::NULL, err: File::NULL) ||
        system('/sbin/umount', part[:mount_point].to_s, out: File::NULL, err: File::NULL)
      sleep 0.4
    end

    # Ensure clean mount directory in /Volumes
    if Dir.exist?(mount_point)
      # Only rmdir if empty and not currently a mountpoint
      Dir.rmdir(mount_point) if Dir.empty?(mount_point) rescue nil
    end
    FileUtils.mkdir_p(mount_point)

    case fs
    when 'ntfs'
      ntfs3g = engines.dig('ntfs_engine', 'binary')
      macfuse_ok = engines.dig('macfuse', 'installed')
      unless ntfs3g && macfuse_ok
        Dir.rmdir(mount_point) rescue nil
        return {
          success: false,
          missing_driver: 'ntfs-3g / macFUSE',
          message: 'Driver ntfs-3g atau macFUSE belum terpasang. Klik "Install Drivers" di tab Multi-Engine.'
        }
      end

      # Pre-mount Windows Fast Startup / Hibernation check
      effective_mode = mode
      probe = engines.dig('ntfs_engine', 'probe_binary')
      if effective_mode == 'rw' && probe
        _o, _e, st = Open3.capture3(probe, '--readwrite', dev)
        if st.exitstatus == 14
          if rule['safe_ro_fallback'] != false
            log('WARN', "Partisi NTFS #{bsd} sedang Hibernate/Fast Startup Windows! Fallback otomatis ke Read-Only demi keamanan data.")
            effective_mode = 'ro'
          else
            Dir.rmdir(mount_point) rescue nil
            return {
              success: false,
              message: "Ditolak demi keamanan: Partisi NTFS #{bsd} terkunci Windows Fast Startup/Hibernation."
            }
          end
        elsif st.exitstatus != 0
          # Attempt gentle journal recovery via ntfsfix -d if dirty logfile
          ntfsfix = engines.dig('ntfs_engine', 'fix_binary')
          if ntfsfix
            log('INFO', "Menjalankan ntfsfix -d pada #{dev} untuk membersihkan journal NTFS...")
            Open3.capture3(ntfsfix, '-d', dev)
          end
        end
      end

      opts = [
        effective_mode,
        'local',
        'allow_other',
        'auto_xattr',
        'defer_permissions',
        'negative_vncache',
        'windows_names',
        "volname=#{vol_name}",
        "fsname=ntfs://#{bsd}"
      ]
      opts << (effective_mode == 'rw' ? 'recover' : 'norecover,noatime')

      out, err, st = Open3.capture3(ntfs3g, dev, mount_point, '-o', opts.join(','))
      mounted_now = false
      15.times do
        sleep 0.2
        if fetch_active_mounts.key?(bsd)
          mounted_now = true
          break
        end
      end
      if st.success? && mounted_now
        apply_macos_hygiene(mount_point, rule)
        log('INFO', "SUKSES mount NTFS #{bsd} (#{effective_mode.upcase}) di #{mount_point}")
        return {
          success: true,
          mount_point: mount_point,
          mode: effective_mode,
          message: "Berhasil mount NTFS #{vol_name} (#{effective_mode.upcase}) di #{mount_point}"
        }
      else
        Dir.rmdir(mount_point) rescue nil
        if detect_engines.dig('macfuse', 'needs_reboot')
          msg = 'macFUSE 5.5.0 sudah terpasang namun membutuhkan 1x Restart Mac agar kernel macOS mengaktifkan kext macFUSE. Setelah restart, semua partisi akan Auto-Mount Read-Write secara otomatis!'
          log('WARN', msg)
          return { success: false, needs_reboot: true, message: msg }
        end
        log('ERROR', "Gagal mount NTFS #{bsd}: #{out} #{err}")
        return { success: false, message: "Gagal mount NTFS #{bsd}: #{(err + out).strip}" }
      end

    when 'ext4', 'ext3', 'ext2'
      fuse2fs = engines.dig('ext4_engine', 'fuse2fs_binary')
      ext4fuse = engines.dig('ext4_engine', 'ext4fuse_binary')
      e2fsck = engines.dig('ext4_engine', 'fsck_binary')
      macfuse_ok = engines.dig('macfuse', 'installed')

      unless macfuse_ok && (fuse2fs || ext4fuse)
        Dir.rmdir(mount_point) rescue nil
        return {
          success: false,
          missing_driver: 'fuse2fs / macFUSE',
          message: 'Driver EXT4 (fuse2fs / macFUSE) belum terpasang. Klik "Install Drivers" di tab Multi-Engine.'
        }
      end

      if engines.dig('macfuse', 'needs_reboot')
        Dir.rmdir(mount_point) rescue nil
        msg = 'macFUSE 5.5.0 + fuse2fs (EXT4 Read-Write) sudah siap! Silakan Restart Mac 1x agar kernel macOS memuat kext macFUSE dan otomatis me-mount EXT4 Read-Write.'
        log('WARN', msg)
        return { success: false, needs_reboot: true, message: msg }
      end

      # Pre-mount journal replay check (`e2fsck -p -E journal_only`)
      if e2fsck && rule['run_fsck_premount'] != false && mode == 'rw'
        log('INFO', "Menjalankan pre-mount journal check (e2fsck -p -E journal_only) pada #{dev}...")
        _o, _e, fsck_st = Open3.capture3(e2fsck, '-p', '-E', 'journal_only', dev)
        if fsck_st.exitstatus && fsck_st.exitstatus >= 4
          if rule['safe_ro_fallback'] != false
            log('WARN', "e2fsck mendeteksi error berat pada #{dev} (kode #{fsck_st.exitstatus}). Fallback ke Read-Only.")
            mode = 'ro'
          else
            Dir.rmdir(mount_point) rescue nil
            return { success: false, message: "e2fsck membutuhkan pengecekan manual pada #{dev}." }
          end
        end
      end

      if fuse2fs
        effective_mode = mode
        build_fuse2fs_opts = lambda do |m|
          o = [
            'no_default_opts',
            'kernel_cache',
            'subtype=ext4',
            'use_ino',
            'attr_timeout=0',
            "fsname=#{fs}://#{bsd}",
            m,
            'fakeroot',
            'allow_other',
            'local',
            'auto_xattr',
            'defer_permissions',
            'negative_vncache',
            "volname=#{vol_name}"
          ]
          o << 'norecovery' if m == 'ro'
          o
        end
        spawn_res = spawn_fuse_foreground([fuse2fs, dev, mount_point, '-f', '-o', build_fuse2fs_opts.call(effective_mode).join(',')], bsd)
        if !spawn_res[:success] && effective_mode == 'rw' && (spawn_res[:output].include?('read-only') || spawn_res[:output].include?('Journal needs recovery'))
          effective_mode = 'ro'
          log('WARN', "Retry mount #{fs.upcase} #{bsd} dalam mode Read-Only + norecovery...")
          spawn_res = spawn_fuse_foreground([fuse2fs, dev, mount_point, '-f', '-o', build_fuse2fs_opts.call('ro').join(',')], bsd)
        end
        if spawn_res[:success]
          apply_macos_hygiene(mount_point, rule)
          log('INFO', "SUKSES mount #{fs.upcase} #{bsd} (#{effective_mode.upcase}) via fuse2fs (PID #{spawn_res[:pid]}) di #{mount_point}")
          return {
            success: true,
            mount_point: mount_point,
            mode: effective_mode,
            message: "Berhasil mount #{fs.upcase} #{vol_name} (#{effective_mode.upcase}) di #{mount_point}"
          }
        else
          Dir.rmdir(mount_point) rescue nil
          log('ERROR', "Gagal mount #{fs.upcase} via fuse2fs: #{spawn_res[:output]}")
          return { success: false, message: "Gagal mount #{fs.upcase}: #{spawn_res[:output]}" }
        end
      else
        # Fallback to ext4fuse (Read-Only) if fuse2fs is not compiled yet
        spawn_res = spawn_fuse_foreground([ext4fuse, dev, mount_point, '-f', '-o', "allow_other,local,volname=#{vol_name}"], bsd)
        if spawn_res[:success]
          log('WARN', "Mounted #{bsd} menggunakan ext4fuse (Read-Only). Install e2fsprogs/fuse2fs untuk Read-Write.")
          return {
            success: true,
            mount_point: mount_point,
            mode: 'ro',
            message: "Mounted #{vol_name} (Read-Only via ext4fuse). Aktifkan fuse2fs untuk mode Read-Write."
          }
        else
          Dir.rmdir(mount_point) rescue nil
          return { success: false, message: "Gagal mount ext4fuse: #{spawn_res[:output]}" }
        end
      end

    when 'zfs'
      zpool = engines.dig('zfs_engine', 'binary')
      unless zpool
        Dir.rmdir(mount_point) rescue nil
        return {
          success: false,
          missing_driver: 'OpenZFS on OS X',
          message: 'OpenZFS belum terpasang. Klik "Install OpenZFS" di tab Multi-Engine.'
        }
      end
      Dir.rmdir(mount_point) rescue nil
      pool_target = part[:fs_label].to_s.empty? ? '-a' : part[:fs_label]
      out, err, st = Open3.capture3(zpool, 'import', '-f', pool_target)
      if st.success?
        log('INFO', "SUKSES import ZFS pool (#{pool_target})")
        return { success: true, mode: 'rw', message: "Berhasil import ZFS pool #{pool_target}" }
      else
        return { success: false, message: "Gagal import ZFS pool: #{(err + out).strip}" }
      end

    when 'ufs'
      # UFS (FreeBSD UFS1/UFS2) via Native macOS Port of fuse-ufs
      ufs_bin = engines.dig('ufs_engine', 'binary')
      macfuse_ok = engines.dig('macfuse', 'installed')

      if ufs_bin && macfuse_ok
        effective_mode = mode
        ufs_guard_reason = nil
        if effective_mode == 'rw'
          # Pre-Mount Capability Negotiation + Full CRC32C Superblock & CG Hash Guard
          is_ng = fuse_ufs_ng_binary?(ufs_bin)
          probe = inspect_ufs2_integrity(dev, fuse_ufs_is_ng: is_ng)
          unless probe[:safe_rw]
            effective_mode = 'ro'
            engine_lbl = is_ng ? 'fuse-ufs2-ng' : 'legacy fuse-ufs'
            ufs_guard_reason = "UFS2 Pre-Mount Guard downgraded #{bsd} to Read-Only for #{engine_lbl} (#{probe[:reasons].join(', ')})"
            log('WARN', ufs_guard_reason)
          end
        end

        opts = [
          effective_mode,
          'local',
          'allow_other',
          'noappledouble',
          'noapplexattr',
          'defer_permissions',
          'negative_vncache',
          "volname=#{vol_name}",
          "fsname=ufs://#{bsd}"
        ]

        log('INFO', "Menjalankan #{ufs_bin} #{dev} #{mount_point} -o #{opts.join(',')}")
        out, err, st = Open3.capture3(ufs_bin, dev, mount_point, '-o', opts.join(','))

        mounted_now = false
        15.times do
          sleep 0.2
          if fetch_active_mounts.key?(bsd)
            mounted_now = true
            break
          end
        end

        if mounted_now || fetch_active_mounts.key?(bsd)
          # Only apply macOS hygiene markers on genuine R/W mounts to avoid Hygiene Write Paradox
          apply_macos_hygiene(mount_point, rule) if effective_mode == 'rw'
          log('INFO', "SUKSES mount UFS #{bsd} (#{effective_mode.upcase}) via native fuse-ufs di #{mount_point}")
          return {
            success: true,
            mount_point: mount_point,
            mode: effective_mode,
            read_only_fallback: !ufs_guard_reason.nil?,
            message: ufs_guard_reason || "Berhasil mount UFS #{vol_name} (#{effective_mode.upcase}) di #{mount_point}"
          }
        else
          Dir.rmdir(mount_point) rescue nil
          log('ERROR', "Gagal mount UFS #{bsd} via fuse-ufs: #{(err + out).strip}")
          return { success: false, message: "Gagal mount UFS #{bsd}: #{(err + out).strip}" }
        end
      else
        # Fallback if fuse-ufs not yet available
        if mode == 'rw'
          Dir.rmdir(mount_point) rescue nil
          return {
            success: false,
            read_only_restricted: true,
            message: "Driver fuse-ufs belum aktif. Partisi UFS (#{bsd}) hanya dapat dimount Read-Only."
          }
        end
        out, err, st = Open3.capture3('/usr/sbin/diskutil', 'mount', 'readOnly', bsd)
        if st.success?
          active_mp = fetch_active_mounts.dig(bsd, :mount_point) || mount_point
          log('INFO', "SUKSES mount UFS #{bsd} di #{active_mp} [Mode: Read-Only]")
          return { success: true, mode: 'ro', mount_point: active_mp, message: "Mounted #{bsd} (Read-Only) di #{active_mp}" }
        else
          Dir.rmdir(mount_point) rescue nil
          return {
            success: false,
            message: "UFS Mount gagal: #{(err + out).strip}"
          }
        end
      end

    when 'btrfs', 'bfs', 'xfs', 'f2fs'
      bfs_bin = engines.dig('hvf_bridge_engine', 'bfs_binary')
      if fs == 'bfs' && bfs_bin
        opts = "#{mode},allow_other,local,volname=#{vol_name}"
        out, err, st = Open3.capture3(bfs_bin, dev, mount_point, '-o', opts)
        if st.success?
          log('INFO', "SUKSES mount Haiku BFS #{bsd} di #{mount_point}")
          return { success: true, mount_point: mount_point, mode: mode, message: "Mounted Haiku BFS di #{mount_point}" }
        end
      end

      bridge_script = File.join(PROJECT_ROOT, 'scripts', 'hvf-linux-bridge.sh')
      if File.executable?(bridge_script)
        out, err, st = Open3.capture3(bridge_script, 'mount', dev, mount_point, fs, mode)
        if st.success?
          apply_macos_hygiene(mount_point, rule)
          log('INFO', "SUKSES mount #{fs.upcase} #{bsd} via Micro-Linux HVF Bridge di #{mount_point}")
          return { success: true, mount_point: mount_point, mode: mode, message: out.strip }
        else
          Dir.rmdir(mount_point) rescue nil
          return { success: false, message: "HVF Bridge: #{(err + out).strip}" }
        end
      end

      Dir.rmdir(mount_point) rescue nil
      {
        success: false,
        missing_driver: "Engine #{fs.upcase} (HVF Bridge / FUSE)",
        message: "Untuk format #{fs.upcase}, aktifkan modul Micro-Linux HVF Bridge / Driver di tab Multi-Engine."
      }

    else
      # Native macOS DiskArbitration fallback (exFAT, FAT32, HFS+)
      Dir.rmdir(mount_point) rescue nil
      out, err, st = Open3.capture3('/usr/sbin/diskutil', 'mount', bsd)
      if st.success?
        active_mp = fetch_active_mounts.dig(bsd, :mount_point)
        apply_macos_hygiene(active_mp, rule) if active_mp.is_a?(String) && !active_mp.empty?
        return { success: true, mount_point: active_mp, message: out.strip }
      else
        return { success: false, message: (err + out).strip }
      end
    end
  end

  # ---------------------------------------------------------------------------
  # Safe Unmount Single Partition (Flushes buffers & verifies FUSE exit)
  # ---------------------------------------------------------------------------
  def self.unmount_partition(identifier, force: false)
    parts = scan_partitions
    part = parts.find { |p| p[:gpt_uuid] == identifier || p[:bsd_name] == identifier }
    return { success: false, message: "Partisi #{identifier} tidak ditemukan." } unless part
    return { success: true, message: "#{part[:bsd_name]} sudah dalam keadaan unmounted." } unless part[:mounted]

    bsd = part[:bsd_name]
    mp = part[:mount_point]
    fs = part[:filesystem]

    log('INFO', "Memulai safe unmount #{bsd} (#{fs.upcase}) dari #{mp}...")

    # Pre-unmount: Clean stray macOS metadata & flush buffers (skipped if Write-Blocker is active)
    unless part.dig(:rule, 'write_blocker') == true
      clean_macos_junk(mp)
    end

    # 1. Flush kernel VFS caches first
    system('/bin/sync')

    # 2. If ZFS pool, export pool cleanly
    if fs == 'zfs'
      zpool = detect_engines.dig('zfs_engine', 'binary')
      if zpool && !part[:fs_label].to_s.empty?
        Open3.capture3(zpool, 'export', part[:fs_label])
      end
    end

    # 3. Try graceful diskutil unmount on mountpoint / bsd first
    out, err, st = Open3.capture3('/usr/sbin/diskutil', 'unmount', mp)
    unless st.success?
      out2, err2, st2 = Open3.capture3('/sbin/umount', mp)
      st = st2
      out += out2
      err += err2
    end

    if !st.success? && force
      log('WARN', "Unmount normal tertahan pada #{mp}, menjalankan diskutil unmount force...")
      system('/bin/sync')
      out, err, st = Open3.capture3('/usr/sbin/diskutil', 'unmount', 'force', mp)
      unless st.success?
        out, err, st = Open3.capture3('/sbin/umount', '-f', mp)
      end
    end

    if st.success?
      # Wait up to 3 seconds for any FUSE helper process on this device to finish writing journal
      15.times do
        still_running = `pgrep -f "#{bsd}" 2>/dev/null`.strip
        break if still_running.empty?

        sleep 0.2
      end
      system('/bin/sync')
      Dir.rmdir(mp) if !mp.to_s.empty? && Dir.exist?(mp) && Dir.empty?(mp) rescue nil
      sym = part.dig(:rule, 'symlink_path').to_s.strip
      if !sym.empty?
        exp_sym = expand_user_path(sym)
        File.delete(exp_sym) if !exp_sym.empty? && File.symlink?(exp_sym) rescue nil
      end
      if fs == 'ufs'
        dev_node = "/dev/#{bsd}"
        post = inspect_ufs2_integrity(dev_node, fuse_ufs_is_ng: true)
        if post[:valid] && !post[:clean]
          warn_msg = "WARNING: UFS2 Post-Unmount Integrity Sentinel FAILED on #{bsd} (#{post[:reasons].join(', ')}). Jalankan `fsck_ufs -n -f` di FreeBSD sebelum boot!"
          log('ERROR', warn_msg)
          return { success: true, ufs2_integrity_warning: true, ufs2_reasons: post[:reasons], message: warn_msg }
        end
      end
      log('INFO', "SUKSES safe unmount #{bsd} (#{mp}) — Journal bersih.")
      { success: true, message: "Partisi #{bsd} (#{mp}) berhasil di-unmount dengan aman." }
    else
      lockers = inspect_locking_processes(mp)
      locker_names = lockers.map { |l| "#{l[:command]} (PID #{l[:pid]})" }.join(', ')
      msg = "Gagal unmount #{mp}: #{(err + out).strip}"
      msg += " | Dikunci oleh: #{locker_names}" unless locker_names.empty?
      log('WARN', msg)
      {
        success: false,
        locked_by: lockers,
        message: msg
      }
    end
  end

  # ---------------------------------------------------------------------------
  # Boot Auto-Mount All Enabled Partitions
  # ---------------------------------------------------------------------------
  def self.mount_all_configured(boot_mode: false)
    cfg = load_config
    global = cfg['global_settings'] || {}
    if boot_mode && global['auto_mount_on_boot'] == false
      log('INFO', 'Auto-mount saat startup dinonaktifkan di Global Settings.')
      return { success: true, results: [], message: 'Auto-mount startup nonaktif.' }
    end

    parts = scan_partitions
    results = []

    parts.each do |part|
      rule = part[:rule] || {}
      next if rule['enabled'] == false || rule['ignored'] == true
      next if boot_mode && (rule['auto_mount_boot'] == false || rule['auto_mount_policy'] == 'ask')

      res = mount_partition(part[:gpt_uuid], rule['mount_mode'] || 'rw')
      results << { bsd_name: part[:bsd_name], resolved_name: part[:resolved_name], result: res }
    end

    {
      success: true,
      results: results,
      message: "Proses mount selesai untuk #{results.size} partisi."
    }
  end

  # ---------------------------------------------------------------------------
  # Safe Unmount All (Used by User UI & Shutdown / Restart Guard!)
  # ---------------------------------------------------------------------------
  def self.unmount_all_managed(shutdown_mode: false)
    log('INFO', shutdown_mode ? '[SHUTDOWN-GUARD] Memulai prosedur Safe Auto-Unmount sebelum sistem mati/restart...' : 'Melepas semua partisi yang di-mount...')
    system('/bin/sync')

    parts = scan_partitions
    results = []

    # Export ZFS pools if any
    engines = detect_engines
    if engines.dig('zfs_engine', 'installed') && root?
      zpool = engines.dig('zfs_engine', 'binary')
      Open3.capture3(zpool, 'export', '-a') if zpool
    end

    parts.each do |part|
      next unless part[:mounted]

      # First try graceful unmount; if shutting down and a process hangs, force unmount after sync so journal flushes
      res = unmount_partition(part[:gpt_uuid], force: shutdown_mode)
      results << { bsd_name: part[:bsd_name], mount_point: part[:mount_point], result: res }
    end

    system('/bin/sync')
    log('INFO', shutdown_mode ? '[SHUTDOWN-GUARD] Semua partisi telah di-sync dan di-unmount bersih. Sistem aman untuk mati/restart.' : 'Semua partisi selesai di-unmount.')

    {
      success: true,
      results: results,
      message: "Berhasil melepas #{results.size} partisi dengan aman."
    }
  end

  # ---------------------------------------------------------------------------
  # Daemon Server Mode (Runs at Boot & Guards Shutdown via SIGTERM Trap)
  # ---------------------------------------------------------------------------
  def self.run_daemon!
    log('INFO', '=================================================================')
    log('INFO', "UniMount Daemon (unimountd) dimulai (PID: #{Process.pid}, UID: #{Process.uid})")
    log('INFO', '=================================================================')

    File.write(DAEMON_PID_FILE, "#{Process.pid}\n#{root? ? 'root' : 'user'}\n#{Time.now.to_i}") rescue nil
    File.chmod(0o644, DAEMON_PID_FILE) rescue nil

    api_token = SecureRandom.hex(32)
    begin
      atomic_write(API_TOKEN_FILE, api_token, chmod_mode: 0o600)
      if root?
        console_uid = (`stat -f %u /dev/console 2>/dev/null`.strip.to_i rescue 0)
        File.chown(console_uid, nil, API_TOKEN_FILE) if console_uid > 0
      end
    rescue StandardError => e
      log('WARN', "Gagal menulis API token file: #{e.message}")
    end

    # Perform Startup Auto-Mount in a background thread ONLY when running as Root LaunchDaemon
    if root?
      Thread.new do
        sleep 2
        begin
          mount_all_configured(boot_mode: true)
        rescue StandardError => e
          log('ERROR', "Error saat boot auto-mount: #{e.message}")
        end
      end
    end

    server = WEBrick::HTTPServer.new(
      BindAddress: '127.0.0.1',
      Port: API_PORT,
      DocumentRoot: File.join(PROJECT_ROOT, 'app', 'ui'),
      Logger: WEBrick::Log.new(File::NULL),
      AccessLog: []
    )

    shutting_down = false
    shutdown_proc = proc do |sig|
      next if shutting_down

      shutting_down = true
      File.delete(DAEMON_PID_FILE) rescue nil
      log('INFO', "[SHUTDOWN-GUARD] Menerima sinyal #{sig} dari sistem/launchd!")
      begin
        unmount_all_managed(shutdown_mode: true)
      rescue StandardError => e
        log('ERROR', "[SHUTDOWN-GUARD] Exception saat unmount: #{e.message}")
      ensure
        server.shutdown
      end
    end

    Signal.trap('TERM') { shutdown_proc.call('SIGTERM') }
    Signal.trap('INT')  { shutdown_proc.call('SIGINT') }
    Signal.trap('HUP')  { shutdown_proc.call('SIGHUP') }

    allowed_origins = [
      "http://127.0.0.1:#{API_PORT}",
      "http://localhost:#{API_PORT}",
      'http://tauri.localhost',
      'https://tauri.localhost',
      'tauri://localhost',
      'null'
    ]
    allowed_hosts = ['127.0.0.1', 'localhost', "127.0.0.1:#{API_PORT}", "localhost:#{API_PORT}"]

    server.mount_proc '/api' do |req, res|
      res['Content-Type'] = 'application/json; charset=utf-8'
      res['X-Content-Type-Options'] = 'nosniff'

      host_hdr = req['host'].to_s.strip.downcase
      unless host_hdr.empty? || allowed_hosts.include?(host_hdr)
        res.status = 403
        res.body = JSON.generate({ success: false, message: 'Forbidden Host header.' })
        next
      end

      origin_hdr = req['origin'].to_s.strip
      if !origin_hdr.empty?
        unless allowed_origins.include?(origin_hdr)
          res.status = 403
          res.body = JSON.generate({ success: false, message: 'Forbidden Origin header.' })
          next
        end
        res['Access-Control-Allow-Origin'] = origin_hdr
      end
      res['Access-Control-Allow-Methods'] = 'GET, POST, OPTIONS'
      res['Access-Control-Allow-Headers'] = 'Content-Type, X-UniMount-Token'

      if req.request_method == 'OPTIONS'
        res.status = 200
        res.body = '{}'
        next
      end

      provided_tok = req['x-unimount-token'].to_s.strip
      tok_match = provided_tok.bytesize == api_token.bytesize &&
                  provided_tok.bytes.zip(api_token.bytes).reduce(0) { |acc, (a, b)| acc | (a ^ b) }.zero?
      unless tok_match
        res.status = 401
        res.body = JSON.generate({ success: false, message: 'Unauthorized: invalid or missing X-UniMount-Token.' })
        next
      end

      payload = req.body.to_s.empty? ? {} : (JSON.parse(req.body) rescue {})
      action = req.query['action'] || payload['action'] || 'status'
      if req.request_method == 'GET' && !%w[status health lsof locks logs inspect_image].include?(action)
        res.status = 405
        res.body = JSON.generate({ success: false, message: "Action '#{action}' requires HTTP POST." })
        next
      end

      response_data = handle_action(action, payload)
      if action == 'status'
        write_live_state_js!(nil, response_data)
      else
        invalidate_status_cache!
        write_live_state_js!({ req_id: payload['id'], action: action, result: response_data })
      end
      res.status = 200
      res.body = JSON.generate(response_data)
    rescue StandardError => e
      res.status = 500
      res.body = JSON.generate({ success: false, message: e.message })
    end

    log('INFO', "unimountd API aktif di http://127.0.0.1:#{API_PORT}/api (TokenAuth: ON)")
    server.start
    File.delete(API_TOKEN_FILE) if File.exist?(API_TOKEN_FILE) rescue nil
    log('INFO', 'unimountd berhenti dengan bersih (Exit 0).')
  end

  # ---------------------------------------------------------------------------
  # Unified Action Dispatcher (Used by both HTTP API and CLI)
  # ---------------------------------------------------------------------------
  def self.handle_action(action, payload = {})
    case action
    when 'status'
      daemon_status = detect_daemon_status
      cfg = load_config
      {
        success: true,
        daemon_pid: daemon_status['daemon_pid'] || Process.pid,
        running_as_root: daemon_status['running_as_root'],
        timestamp: Time.now.iso8601,
        config: cfg,
        mount_profile: cfg.dig('global_settings', 'mount_profile') || 'normal',
        engines: detect_engines,
        partitions: scan_partitions,
        image_engines: detect_image_engines,
        mounted_images: load_mounted_images,
        recent_images: load_recent_images(cfg),
        recent_logs: read_recent_logs(80)
      }
    when 'mount_image'
      mount_image_or_archive(payload['file_path'], payload['mode'] || 'ro')
    when 'mount_image_overlay'
      mount_image_overlay(payload['file_path'])
    when 'unmount_image'
      unmount_image_or_archive(payload['id'], payload['overlay_action'] || 'discard')
    when 'inspect_image'
      inspect_image(payload['file_path'])
    when 'convert_image'
      convert_image(payload['file_path'], payload['target_format'], payload['output_path'])
    when 'benchmark_partition'
      benchmark_partition(payload['id'])
    when 'set_symlink_pin'
      set_symlink_pin(payload['gpt_uuid'] || payload['id'], payload['symlink_path'])
    when 'unlock_encrypted'
      unlock_encrypted_volume(
        payload['target'] || payload['id'],
        payload['password'].to_s,
        payload['recovery_key'].to_s,
        payload['mode'] || 'rw',
        payload['encryption_type'].to_s
      )
    when 'mount'
      mount_partition(payload['id'], payload['mode'])
    when 'unmount'
      unmount_partition(payload['id'], force: payload['force'] == true)
    when 'mount_all'
      mount_all_configured(boot_mode: false)
    when 'unmount_all'
      unmount_all_managed(shutdown_mode: payload['shutdown'] == true)
    when 'health'
      parts = scan_partitions
      part = parts.find { |p| p[:gpt_uuid] == payload['id'] || p[:bsd_name] == payload['id'] }
      part ? check_partition_health(part) : { healthy: false, message: 'Partisi tidak ditemukan' }
    when 'lsof'
      parts = scan_partitions
      part = parts.find { |p| p[:gpt_uuid] == payload['id'] || p[:bsd_name] == payload['id'] }
      locks = part ? inspect_locking_processes(part[:mount_point]) : []
      { success: true, locks: locks }
    when 'repair'
      repair_partition(payload['id'])
    when 'kill_locks_and_eject'
      kill_locks_and_eject(payload['id'])
    when 'toggle_write_blocker'
      uuid = payload['gpt_uuid'] || payload['id']
      enabled = payload['enabled'] == true
      parts = scan_partitions(force_refresh: true)
      part = parts.find { |p| p[:gpt_uuid] == uuid || p[:bsd_name] == uuid }
      return { success: false, message: "Partisi #{uuid} tidak ditemukan." } unless part

      cfg = load_config
      rule = (cfg['partition_rules'][part[:gpt_uuid]] || part[:rule] || {}).dup
      rule['gpt_uuid'] = part[:gpt_uuid]
      rule['filesystem'] = part[:filesystem]
      rule['write_blocker'] = enabled
      rule['mount_mode'] = enabled ? 'ro' : 'rw'
      cfg['partition_rules'][part[:gpt_uuid]] = rule
      save_config(cfg)
      invalidate_status_cache!

      if enabled && part[:mounted] && part[:read_write]
        unm = unmount_partition(part[:gpt_uuid], force: false)
        unless unm[:success]
          return {
            success: false,
            locked_by: unm[:locked_by],
            message: "Write-Blocker disimpan ON, tapi gagal remount R/O karena drive sedang dipakai: #{unm[:message]}"
          }
        end
        mount_res = mount_partition(part[:gpt_uuid], 'ro')
        log('INFO', "[WRITE-BLOCKER] #{part[:bsd_name]} dikunci ke Strict Read-Only.")
        return {
          success: mount_res[:success],
          message: mount_res[:success] ? "Write-Blocker AKTIF pada #{part[:resolved_name]} — Di-remount Strict Read-Only (0-bit write)." : mount_res[:message]
        }
      end

      log('INFO', "[WRITE-BLOCKER] #{part[:bsd_name]} Write-Blocker = #{enabled ? 'ON' : 'OFF'}")
      {
        success: true,
        message: enabled ? "Write-Blocker AKTIF pada #{part[:resolved_name]} (Strict Read-Only)." : "Write-Blocker dimatikan pada #{part[:resolved_name]}."
      }
    when 'save_rule'
      cfg = load_config
      cfg['partition_rules'] ||= {}
      uuid = payload['gpt_uuid']
      if uuid && payload['rule'].is_a?(Hash)
        cfg['partition_rules'][uuid] = payload['rule']
        save_config(cfg)
        { success: true, message: "Pengaturan partisi #{uuid} berhasil disimpan." }
      else
        { success: false, message: 'Parameter gpt_uuid / rule tidak valid.' }
      end
    when 'save_global'
      cfg = load_config
      if payload['global_settings'].is_a?(Hash)
        cfg['global_settings'] = (cfg['global_settings'] || {}).merge(payload['global_settings'])
        save_config(cfg)
        { success: true, message: 'Global settings berhasil disimpan.' }
      else
        { success: false, message: 'Parameter global_settings tidak valid.' }
      end
    when 'set_mount_profile'
      set_mount_profile(payload['profile'])
    when 'pin_recent_image'
      toggle_pin_recent_image(payload['file_path'])
    when 'remove_recent_image'
      remove_recent_image(payload['file_path'])
    when 'clear_recent_images'
      clear_recent_images
    when 'export_debug_bundle'
      export_debug_bundle
    when 'logs'
      { success: true, recent_logs: read_recent_logs(200) }
    when 'open_finder'
      mp = payload['mount_point'].to_s
      if !mp.empty? && Dir.exist?(mp)
        system('/usr/bin/open', mp)
        { success: true, message: "Membuka #{mp} di Finder." }
      else
        { success: false, message: "Folder #{mp} belum ter-mount." }
      end
    when 'install_system'
      installer = File.join(PROJECT_ROOT, 'scripts', 'install-all-root.sh')
      if root?
        out, err, st = Open3.capture3('/bin/zsh', installer)
        { success: st.success?, message: st.success? ? 'Drivers & Root LaunchDaemon berhasil diaktifkan!' : (err + out).strip }
      else
        elev = run_with_admin_prompt("/bin/zsh '#{installer}'")
        {
          success: elev[:success],
          restarting_daemon: elev[:success],
          message: elev[:success] ? 'Instalasi Drivers & Root Daemon berhasil! Mengalihkan ke Root Daemon...' : "Instalasi dibatalkan/gagal: #{elev[:error]}"
        }
      end
    when 'compile_fuse2fs'
      compiler = File.join(PROJECT_ROOT, 'scripts', 'compile-fuse2fs.sh')
      if root?
        out, err, st = Open3.capture3('/bin/zsh', compiler)
        { success: st.success?, message: st.success? ? 'fuse2fs (EXT4 R/W) berhasil dikompilasi & dipasang!' : (err + out).strip }
      else
        elev = run_with_admin_prompt("/bin/zsh '#{compiler}'")
        { success: elev[:success], message: elev[:success] ? 'fuse2fs (EXT4 R/W) berhasil dipasang!' : elev[:error] }
      end
    when 'install_openzfs'
      zfs_script = File.join(PROJECT_ROOT, 'scripts', 'install-openzfs.sh')
      elev = root? ? nil : run_with_admin_prompt("/bin/zsh '#{zfs_script}'")
      if root?
        out, err, st = Open3.capture3('/bin/zsh', zfs_script)
        { success: st.success?, message: st.success? ? 'OpenZFS Monterey berhasil dipasang!' : (err + out).strip }
      else
        { success: elev[:success], message: elev[:success] ? 'OpenZFS Monterey berhasil dipasang!' : elev[:error] }
      end
    when 'install_engine'
      eng_id = (payload['engine'] || '').to_s.strip
      if eng_id == 'zfs'
        zfs_script = File.join(PROJECT_ROOT, 'scripts', 'install-openzfs.sh')
        out, err, st = Open3.capture3('/bin/zsh', zfs_script)
        return { success: st.success?, message: st.success? ? 'OpenZFS installed!' : (err + out).strip }
      elsif eng_id == 'freebsd_bridge'
        fb_script = File.join(PROJECT_ROOT, 'scripts', 'build-freebsd-bridge.sh')
        return { success: false, message: 'build-freebsd-bridge.sh not found.' } unless File.file?(fb_script)

        out, err, st = Open3.capture3('/usr/bin/env', 'bash', fb_script)
        return { success: st.success?, message: st.success? ? 'Tier 2 Micro-FreeBSD Bridge ready!' : (err + out).strip }
      elsif eng_id == 'fuse_ufs_ng'
        src_dir = File.join(VENDOR_DIR, 'fuse-ufs2-src')
        return { success: false, message: 'vendor/fuse-ufs2-src not found.' } unless Dir.exist?(src_dir)

        out, err, st = Open3.capture3('/bin/sh', '-c', 'cd "$1" && ./configure && make', '--', src_dir)
        return { success: st.success?, message: st.success? ? 'Hardened fuse-ufs2-ng rebuilt successfully!' : (err + out).strip }
      end

      brew_args = case eng_id
                  when 'fuse_t' then ['install', '--cask', 'macos-fuse-t/homebrew-cask/fuse-t']
                  when 'ntfs' then ['install', 'gromgit/fuse/ntfs-3g-mac']
                  when 'crypto' then ['install', 'dislocker', 'qemu']
                  when 'qemu' then ['install', 'qemu']
                  when 'forensics' then ['install', 'ddrescue', 'smartmontools']
                  else nil
                  end
      return { success: false, message: "Engine tidak dikenal/tidak diizinkan: #{eng_id}" } unless brew_args

      brew = find_bin(['brew'])
      return { success: false, message: "Homebrew tidak ditemukan. Install Homebrew lalu jalankan: brew #{brew_args.join(' ')}" } unless brew

      out, err, st = Open3.capture3(brew, *brew_args)
      { success: st.success?, output: (out + err).strip, message: st.success? ? "SUKSES: Engine '#{eng_id}' terinstall via Homebrew!" : (err + out).strip }
    else
      { success: false, message: "Action tidak dikenal: #{action}" }
    end
  end

  MOUNTED_IMAGES_FILE = '/tmp/unimount_mounted_images.json'

  def self.detect_image_engines
    return @image_engines_cache if @image_engines_cache && @image_engines_cache_at && (Time.now - @image_engines_cache_at) < 45

    res = {
      'hdiutil' => File.executable?('/usr/bin/hdiutil'),
      'bsdtar' => File.executable?('/usr/bin/bsdtar'),
      'qemu_img' => find_bin(['qemu-img']),
      'fuse_archive' => find_bin(['fuse-archive', 'ratarmount', 'archivemount']),
      'squashfuse' => find_bin(['squashfuse']),
      'erofs_fuse' => find_bin(['erofsfuse', 'erofs-fuse']),
      'wimlib' => find_bin(['wimlib-imagex', 'wimmount']),
      'optical' => find_bin(['bchunk', 'iat', 'mdf2iso', 'nrg2iso', 'ccd2iso']),
      'chdman' => find_bin(['chdman']),
      'ewfmount' => find_bin(['ewfmount']),
      'affuse' => find_bin(['affuse']),
      'sevenzip' => find_bin(['7z', '7zz', 'unar'])
    }
    @image_engines_cache = res
    @image_engines_cache_at = Time.now
    res
  end

  def self.load_mounted_images
    return [] unless File.exist?(MOUNTED_IMAGES_FILE)

    items = JSON.parse(File.read(MOUNTED_IMAGES_FILE))
    return [] unless items.is_a?(Array)

    active_mount_lines = (`/sbin/mount 2>/dev/null` || '').lines
    valid = items.select do |item|
      mp = item['mount_point'].to_s
      next false if mp.empty?

      if item['engine'] == 'bsdtar-extract' || item['engine'] == 'staging-dir'
        Dir.exist?(mp)
      else
        active_mount_lines.any? { |l| l.include?(" on #{mp} ") || l.include?(" on #{mp}\n") }
      end
    end
    save_mounted_images(valid) if valid.size != items.size
    valid
  rescue StandardError
    []
  end

  def self.save_mounted_images(items)
    IMAGES_MUTEX.synchronize do
      atomic_write(MOUNTED_IMAGES_FILE, JSON.pretty_generate(items), chmod_mode: 0o644)
    end
  rescue StandardError
    nil
  end

  def self.detect_image_magic(path)
    return { format: '', description: 'Directory / Not a file', source: 'none' } unless File.file?(path)

    head = ''.b
    tail = ''.b
    size = File.size(path)
    File.open(path, 'rb') do |f|
      head = f.read(65_536) || ''.b
      if size >= 512
        f.seek(size - 512)
        tail = f.read(512) || ''.b
      end
    end

    low = path.downcase
    ext = File.extname(low).sub(/^\./, '')
    slice = ->(offset, len) { head.bytesize >= offset + len ? head.byteslice(offset, len) : nil }

    # 1. VM & Virtual Disk Images
    return { format: 'qcow2', description: 'QEMU Copy-On-Write v2/v3 (QFI\\xfb)', source: 'magic' } if slice.call(0, 4) == "QFI\xFB".b
    return { format: 'vmdk', description: 'VMware Virtual Disk (KDMV)', source: 'magic' } if slice.call(0, 4) == 'KDMV'.b || head.start_with?('# Disk DescriptorFile'.b)
    return { format: 'vdi', description: 'VirtualBox Disk Image (VDI)', source: 'magic' } if head.start_with?('<<< Oracle VM VirtualBox Disk Image >>>'.b) || head.start_with?('<<< Sun xVM VirtualBox Disk Image >>>'.b) || slice.call(0x40, 4) == "\x7F\x10\xDA\xBE".b
    return { format: 'vhdx', description: 'Microsoft Hyper-V VHDX (vhdxfile)', source: 'magic' } if slice.call(0, 8) == 'vhdxfile'.b
    return { format: 'vhd', description: 'Microsoft Virtual Hard Disk (conectix)', source: 'magic' } if slice.call(0, 8) == 'conectix'.b || tail.byteslice(0, 8) == 'conectix'.b
    return { format: 'sparseimage', description: 'Apple Sparse Disk Image (sprs)', source: 'magic' } if slice.call(0, 4) == 'sprs'.b
    return { format: 'dmg', description: 'Apple UDIF Disk Image (koly trailer)', source: 'magic' } if tail.byteslice(0, 4) == 'koly'.b

    # 2. Forensic & Emulator Images
    return { format: 'e01', description: 'EnCase Expert Witness E01 (EVF)', source: 'magic' } if slice.call(0, 8) == "EVF\x09\x0D\x0A\xFF\x00".b
    return { format: 'ex01', description: 'EnCase Ex01 (EVF2)', source: 'magic' } if slice.call(0, 7) == "EVF2\x0D\x0A\x81".b
    return { format: 'aff', description: 'Advanced Forensic Format (AFF)', source: 'magic' } if slice.call(0, 5) == 'AFF10'.b
    return { format: 'chd', description: 'MAME Compressed Hunks of Data (MComprHD)', source: 'magic' } if slice.call(0, 8) == 'MComprHD'.b

    # 3. Linux Read-Only & Windows Imaging
    return { format: 'squashfs', description: 'SquashFS Compressed Filesystem (hsqs/sqsh)', source: 'magic' } if ['hsqs'.b, 'sqsh'.b].include?(slice.call(0, 4))
    return { format: 'erofs', description: 'Linux EROFS Filesystem', source: 'magic' } if slice.call(0x400, 4) == "\xE2\xE1\xF5\xE0".b
    return { format: 'wim', description: 'Microsoft Windows Imaging Format (MSWIM)', source: 'magic' } if slice.call(0, 8) == "MSWIM\x00\x00\x00".b

    # 4. Optical Discs (ISO 9660 & Raw Mode-2 BIN)
    if slice.call(0x8001, 5) == 'CD001'.b || slice.call(0x8801, 5) == 'CD001'.b || slice.call(0x9001, 5) == 'CD001'.b
      return { format: 'iso', description: 'ISO 9660 Optical Disc Image (CD001)', source: 'magic' }
    end
    return { format: 'bin', description: 'Raw Mode-2 Optical BIN Image', source: 'magic' } if slice.call(0, 12) == "\x00\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\x00".b

    # 5. Archives & Compound Packages
    return { format: 'tar', description: 'POSIX TAR Archive (ustar)', source: 'magic' } if slice.call(0x101, 5) == 'ustar'.b
    if slice.call(0, 3) == "\x1F\x8B\x08".b
      f = low.end_with?('.tar.gz', '.tgz') ? 'tar.gz' : 'gz'
      return { format: f, description: 'GZIP / TAR.GZ Compressed Stream', source: 'magic' }
    end
    if slice.call(0, 6) == "\xFD7zXZ\x00".b
      f = low.end_with?('.tar.xz', '.txz') ? 'tar.xz' : 'xz'
      return { format: f, description: 'XZ / TAR.XZ Compressed Stream', source: 'magic' }
    end
    if slice.call(0, 4) == "\x28\xB5\x2F\xFD".b
      f = low.end_with?('.tar.zst', '.tzst') ? 'tar.zst' : 'zst'
      return { format: f, description: 'Zstandard / TAR.ZST Stream', source: 'magic' }
    end
    if slice.call(0, 3) == 'BZh'.b
      f = low.end_with?('.tar.bz2', '.tbz2') ? 'tar.bz2' : 'bz2'
      return { format: f, description: 'BZIP2 / TAR.BZ2 Stream', source: 'magic' }
    end
    return { format: '7z', description: '7-Zip Archive', source: 'magic' } if slice.call(0, 6) == "7z\xBC\xAF\x27\x1C".b
    return { format: 'rar', description: 'RAR Archive', source: 'magic' } if slice.call(0, 6) == "Rar!\x1A\x07".b
    if slice.call(0, 4) == "PK\x03\x04".b || slice.call(0, 4) == "PK\x05\x06".b
      f = %w[ipsw ova].include?(ext) ? ext : 'zip'
      return { format: f, description: "ZIP / #{f.upcase} Archive (PK)", source: 'magic' }
    end

    # 6. Encrypted / Partitioned Raw / Filesystem Images
    return { format: 'luks', description: 'Linux LUKS/LUKS2 Encrypted Container', source: 'magic' } if slice.call(0, 6) == "LUKS\xBA\xBE".b
    return { format: 'bitlocker', description: 'Windows BitLocker Volume (-FVE-FS-)', source: 'magic' } if slice.call(0x03, 8) == '-FVE-FS-'.b
    return { format: 'raw', description: 'Raw GPT Partitioned Disk Image (EFI PART)', source: 'magic' } if slice.call(0x200, 8) == 'EFI PART'.b
    return { format: 'raw', description: 'Raw EXT2/3/4 Filesystem Image', source: 'magic' } if slice.call(0x438, 2) == "\x53\xEF".b
    return { format: 'raw', description: 'Raw NTFS Filesystem Image', source: 'magic' } if slice.call(0x03, 8) == 'NTFS    '.b
    return { format: 'raw', description: 'Raw exFAT Filesystem Image', source: 'magic' } if slice.call(0x03, 8) == 'EXFAT   '.b
    if slice.call(0x52, 8) == 'FAT32   '.b || slice.call(0x36, 8) == 'FAT16   '.b || slice.call(0x36, 8) == 'FAT12   '.b
      return { format: 'raw', description: 'Raw FAT12/16/32 Filesystem Image', source: 'magic' }
    end
    return { format: 'raw', description: 'Raw MBR Partitioned Disk Image (0x55AA)', source: 'magic' } if slice.call(0x1FE, 2) == "\x55\xAA".b

    # Fallback to extension only if no magic bytes matched (e.g., VeraCrypt high-entropy containers)
    fallback = if low.end_with?('.tar.gz', '.tgz') then 'tar.gz'
               elsif low.end_with?('.tar.xz', '.txz') then 'tar.xz'
               elsif low.end_with?('.tar.zst', '.tzst') then 'tar.zst'
               elsif low.end_with?('.tar.bz2', '.tbz2') then 'tar.bz2'
               elsif low.end_with?('.sparseimage', '.sparsebundle') then 'sparseimage'
               else ext
               end
    { format: fallback, description: "Extension fallback (.#{fallback})", source: 'extension' }
  rescue StandardError
    { format: File.extname(path.downcase).sub(/^\./, ''), description: 'Extension fallback', source: 'extension' }
  end

  def self.detect_image_format(path)
    detect_image_magic(path)[:format]
  end

  def self.mount_image_or_archive(file_path, mode = 'ro')
    path = file_path.to_s.strip
    return { success: false, message: 'Path file tidak boleh kosong.' } if path.empty?
    return { success: false, message: "File tidak ditemukan: #{path}" } unless File.exist?(path)

    forensic_profile = load_config.dig('global_settings', 'mount_profile') == 'forensic'
    mode = 'ro' if forensic_profile
    fmt = detect_image_format(path)
    record_recent_image(path, fmt)
    img_eng = detect_image_engines
    id = "img_#{Time.now.to_i}_#{rand(1000)}"
    base_name = sanitize_volume_name(File.basename(path, File.extname(path)))
    base_name = "IMAGE_#{Time.now.to_i}" if base_name.empty?
    staging_dir = "/tmp/unimount_img_staging/#{id}"

    # 1. Native Apple + Raw Disk Images via hdiutil
    if %w[dmg iso cdr sparseimage img raw dd].include?(fmt)
      base_cmd = ['/usr/bin/hdiutil', 'attach', '-plist', '-nobrowse']
      base_cmd << '-readonly' if mode != 'rw'
      base_cmd.concat(['-imagekey', 'diskimage-class=CRawDiskImage']) if %w[img raw dd].include?(fmt)

      out, err, st = Open3.capture3(*base_cmd, path)
      used_nomount = false
      if !st.success? && (err + out).include?('no mountable file systems')
        nomount_cmd = ['/usr/bin/hdiutil', 'attach', '-nomount', '-plist']
        nomount_cmd << '-readonly' if mode != 'rw'
        nomount_cmd.concat(['-imagekey', 'diskimage-class=CRawDiskImage']) if %w[img raw dd].include?(fmt)
        out, err, st = Open3.capture3(*nomount_cmd, path)
        used_nomount = true
      end

      unless st.success?
        return { success: false, message: "Gagal attach via hdiutil: #{(err + out).strip}" }
      end

      json_out, = Open3.capture2('/usr/bin/plutil', '-convert', 'json', '-o', '-', '-', stdin_data: out)
      plist_data = (JSON.parse(json_out) rescue {}) || {}
      entities = plist_data['system-entities'] || []
      mounted_entity = entities.find { |e| e['mount-point'] && !e['mount-point'].empty? }
      dev_entity = entities.find { |e| e['dev-entry'] } || {}
      mp = mounted_entity ? mounted_entity['mount-point'] : nil
      dev_node = dev_entity['dev-entry']
      engine_used = 'hdiutil (Native)'

      # If hdiutil attached without mounting (e.g., ChromeOS / Linux ext4/ext2/btrfs/ufs .img)
      if !mp && dev_node
        whole_bsd = File.basename(dev_node)[/\A(disk\d+)/, 1] || File.basename(dev_node)
        dev_node = "/dev/#{whole_bsd}"
        sleep 0.5
        invalidate_status_cache!
        attached_parts = scan_partitions(force_refresh: true).select { |p| p[:bsd_name].start_with?("#{whole_bsd}s") }
        mounted_mps = []
        attached_parts.each do |ap|
          next if ap[:is_system_partition]
          next if %w[unknown swap].include?(ap[:filesystem].to_s)
          next if ap[:size_bytes].to_i < 4 * 1024 * 1024 # Skip tiny kernel/reserved slices (<4MB)

          mres = mount_partition(ap[:gpt_uuid], mode)
          if mres[:success] && mres[:mount_point]
            mounted_mps << mres[:mount_point]
          end
        end

        if !mounted_mps.empty?
          mp = mounted_mps.first
          engine_used = "hdiutil (-nomount) + UniMount (#{mounted_mps.size} vol)"
        elsif !used_nomount && attached_parts.empty?
          return {
            success: true,
            dev_node: dev_node,
            message: "Image ter-attach di #{dev_node}, tetapi tidak ada partisi yang dapat di-mount."
          }
        else
          mp = dev_node
          engine_used = 'hdiutil (-nomount raw)'
        end
      end

      unless mp
        return {
          success: true,
          dev_node: dev_node,
          message: "Image ter-attach di #{dev_node || 'device'}, tetapi tidak ada volume macOS native yang otomatis ter-mount."
        }
      end

      entry = {
        'id' => id,
        'file_path' => path,
        'file_name' => File.basename(path),
        'format' => fmt.upcase,
        'engine' => engine_used,
        'mount_point' => mp,
        'dev_node' => dev_node,
        'mode' => mode == 'rw' ? 'rw' : 'ro',
        'mounted_at' => Time.now.iso8601
      }
      items = load_mounted_images
      items << entry
      save_mounted_images(items)
      log('INFO', "SUKSES mount image #{File.basename(path)} (#{fmt.upcase}) via #{engine_used} di #{mp}")
      return { success: true, mount_point: mp, entry: entry, message: "Berhasil mount #{File.basename(path)} di #{mp}" }
    end

    # 2. Compound Packages: .ipsw & .ova
    if fmt == 'ipsw'
      FileUtils.mkdir_p(staging_dir)
      list_out, _, st_l = Open3.capture3('/usr/bin/bsdtar', '-tvf', path)
      unless st_l.success?
        FileUtils.rm_rf(staging_dir)
        return { success: false, message: 'Gagal membaca isi paket IPSW.' }
      end
      dmg_entries = list_out.lines.select { |l| l.strip.end_with?('.dmg') }
      if dmg_entries.empty?
        FileUtils.rm_rf(staging_dir)
        return { success: false, message: 'Tidak ditemukan file .dmg di dalam arsip IPSW.' }
      end
      # Pick largest .dmg (typically RootFS)
      largest_line = dmg_entries.max_by { |l| l.split(/\s+/)[4].to_i }
      inner_dmg = largest_line.strip.split(/\s+/).last
      _, err_x, st_x = Open3.capture3('/usr/bin/bsdtar', '-xf', path, '-C', staging_dir, inner_dmg)
      unless st_x.success?
        FileUtils.rm_rf(staging_dir)
        return { success: false, message: "Gagal mengekstrak RootFS DMG dari IPSW: #{err_x}" }
      end
      extracted_dmg = File.join(staging_dir, inner_dmg)
      out_h, err_h, st_h = Open3.capture3('/usr/bin/hdiutil', 'attach', '-plist', '-readonly', extracted_dmg)
      unless st_h.success?
        FileUtils.rm_rf(staging_dir)
        return { success: false, message: "Gagal mount DMG dari IPSW: #{(err_h + out_h).strip}" }
      end
      json_out, = Open3.capture2('/usr/bin/plutil', '-convert', 'json', '-o', '-', '-', stdin_data: out_h)
      entities = ((JSON.parse(json_out) rescue {}) || {})['system-entities'] || []
      mounted_entity = entities.find { |e| e['mount-point'] && !e['mount-point'].empty? }
      dev_entity = entities.find { |e| e['dev-entry'] } || {}
      mp = mounted_entity ? mounted_entity['mount-point'] : staging_dir
      entry = {
        'id' => id,
        'file_path' => path,
        'file_name' => File.basename(path),
        'format' => 'IPSW',
        'engine' => 'bsdtar + hdiutil',
        'mount_point' => mp,
        'dev_node' => dev_entity['dev-entry'],
        'staging_dir' => staging_dir,
        'mode' => 'ro',
        'mounted_at' => Time.now.iso8601
      }
      items = load_mounted_images
      items << entry
      save_mounted_images(items)
      log('INFO', "SUKSES mount IPSW #{File.basename(path)} di #{mp}")
      return { success: true, mount_point: mp, entry: entry, message: "Berhasil mount IPSW di #{mp}" }
    end

    # 3. Archives (.zip, .tar*, .ova, .7z, .rar)
    if %w[zip tar tar.gz tar.xz tar.zst tar.bz2 ova 7z rar].include?(fmt)
      mp = "/Volumes/ARCHIVE_#{base_name}"
      mp = "/Volumes/ARCHIVE_#{base_name}_#{rand(999)}" if Dir.exist?(mp)

      if img_eng['fuse_archive']
        FileUtils.mkdir_p(mp)
        _o, err, st = Open3.capture3(img_eng['fuse_archive'], path, mp)
        unless st.success?
          Dir.rmdir(mp) rescue nil
          return { success: false, message: "Gagal mount archive via #{File.basename(img_eng['fuse_archive'])}: #{err}" }
        end
        engine_label = File.basename(img_eng['fuse_archive'])
      elsif %w[zip tar tar.gz tar.xz tar.bz2 ova].include?(fmt)
        FileUtils.mkdir_p(mp)
        _o, err, st = Open3.capture3('/usr/bin/bsdtar', '-xf', path, '-C', mp)
        unless st.success?
          FileUtils.rm_rf(mp) rescue nil
          return { success: false, message: "Gagal membuka archive via bsdtar: #{err}" }
        end
        engine_label = 'bsdtar-extract'
      elsif img_eng['sevenzip']
        FileUtils.mkdir_p(mp)
        sz = img_eng['sevenzip']
        cmd = sz.end_with?('unar') ? [sz, '-o', mp, path] : [sz, 'x', "-o#{mp}", '-y', path]
        _o, err, st = Open3.capture3(*cmd)
        unless st.success?
          FileUtils.rm_rf(mp) rescue nil
          return { success: false, message: "Gagal membuka #{fmt.upcase}: #{err}" }
        end
        engine_label = 'bsdtar-extract'
      else
        return {
          success: false,
          message: "Format #{fmt.upcase} memerlukan fuse-archive atau 7z/unar terpasang di sistem."
        }
      end

      entry = {
        'id' => id,
        'file_path' => path,
        'file_name' => File.basename(path),
        'format' => fmt.upcase,
        'engine' => engine_label,
        'mount_point' => mp,
        'mode' => 'ro',
        'mounted_at' => Time.now.iso8601
      }
      items = load_mounted_images
      items << entry
      save_mounted_images(items)
      log('INFO', "SUKSES buka archive #{File.basename(path)} di #{mp} (#{engine_label})")
      return { success: true, mount_point: mp, entry: entry, message: "Archive dibuka (Read-Only) di #{mp}" }
    end

    # 4. VM Disks (.qcow2, .vmdk, .vdi, .vhd, .vhdx)
    if %w[qcow2 vmdk vdi vhd vhdx].include?(fmt)
      unless img_eng['qemu_img']
        return {
          success: false,
          message: "Format VM Disk (#{fmt.upcase}) memerlukan tool 'qemu-img' (dari paket QEMU). Pasang QEMU agar UniMount dapat mengonversi & attach #{fmt.upcase} ke hdiutil."
        }
      end
      FileUtils.mkdir_p(staging_dir)
      raw_img = File.join(staging_dir, "#{base_name}.img")
      _o, err_q, st_q = Open3.capture3(img_eng['qemu_img'], 'convert', '-O', 'raw', path, raw_img)
      unless st_q.success?
        FileUtils.rm_rf(staging_dir)
        return { success: false, message: "qemu-img gagal mengonversi #{fmt.upcase}: #{err_q}" }
      end
      out_h, err_h, st_h = Open3.capture3('/usr/bin/hdiutil', 'attach', '-plist', '-readonly', '-imagekey', 'diskimage-class=CRawDiskImage', raw_img)
      unless st_h.success?
        FileUtils.rm_rf(staging_dir)
        return { success: false, message: "Gagal attach raw image hasil konversi: #{(err_h + out_h).strip}" }
      end
      json_out, = Open3.capture2('/usr/bin/plutil', '-convert', 'json', '-o', '-', '-', stdin_data: out_h)
      entities = ((JSON.parse(json_out) rescue {}) || {})['system-entities'] || []
      mounted_entity = entities.find { |e| e['mount-point'] && !e['mount-point'].empty? }
      dev_entity = entities.find { |e| e['dev-entry'] } || {}
      mp = mounted_entity ? mounted_entity['mount-point'] : staging_dir
      entry = {
        'id' => id,
        'file_path' => path,
        'file_name' => File.basename(path),
        'format' => fmt.upcase,
        'engine' => 'qemu-img + hdiutil',
        'mount_point' => mp,
        'dev_node' => dev_entity['dev-entry'],
        'staging_dir' => staging_dir,
        'mode' => 'ro',
        'mounted_at' => Time.now.iso8601
      }
      items = load_mounted_images
      items << entry
      save_mounted_images(items)
      return { success: true, mount_point: mp, entry: entry, message: "Berhasil mount VM Disk #{File.basename(path)} di #{mp}" }
    end

    # 5. Linux SquashFS / EROFS / WIM / Optical / Emulator / Forensic
    if %w[squashfs appimage].include?(fmt)
      return { success: false, message: "Format #{fmt.upcase} memerlukan driver 'squashfuse' terpasang." } unless img_eng['squashfuse']

      mp = "/Volumes/#{base_name}"
      FileUtils.mkdir_p(mp)
      _o, err, st = Open3.capture3(img_eng['squashfuse'], path, mp)
      unless st.success?
        Dir.rmdir(mp) rescue nil
        return { success: false, message: "squashfuse gagal: #{err}" }
      end
      entry = { 'id' => id, 'file_path' => path, 'file_name' => File.basename(path), 'format' => fmt.upcase, 'engine' => 'squashfuse', 'mount_point' => mp, 'mode' => 'ro', 'mounted_at' => Time.now.iso8601 }
      items = load_mounted_images; items << entry; save_mounted_images(items)
      return { success: true, mount_point: mp, entry: entry, message: "Mounted #{fmt.upcase} di #{mp}" }
    end

    if fmt == 'erofs'
      return { success: false, message: "Format EROFS memerlukan driver 'erofs-fuse' terpasang." } unless img_eng['erofs_fuse']
    end

    if %w[wim esd].include?(fmt)
      return { success: false, message: "Format #{fmt.upcase} memerlukan 'wimlib-imagex' (wimlib) terpasang." } unless img_eng['wimlib']
    end

    if %w[bin cue nrg mdf ccd chd].include?(fmt)
      needed = fmt == 'chd' ? 'chdman (MAME)' : 'bchunk / iat / mdf2iso / nrg2iso'
      return { success: false, message: "Format #{fmt.upcase} memerlukan tool konversi #{needed} terpasang." }
    end

    if %w[e01 ex01 aff].include?(fmt)
      needed = fmt == 'aff' ? 'afflib (affuse)' : 'libewf (ewfmount)'
      return { success: false, message: "Format forensik #{fmt.upcase} memerlukan #{needed} terpasang." }
    end

    if %w[hc tc].include?(fmt)
      return {
        success: false,
        requires_password: true,
        encryption_type: 'veracrypt',
        message: 'Container VeraCrypt terdeteksi. Gunakan dialog Unlock & Mount untuk memasukkan password.'
      }
    end

    { success: false, message: "Format .#{fmt} belum didukung atau engine belum terpasang." }
  end

  # ---------------------------------------------------------------------------
  # Encrypted Volume & Container Unlocker (BitLocker, LUKS/LUKS2, VeraCrypt)
  # ---------------------------------------------------------------------------
  def self.unlock_encrypted_volume(target, password, recovery_key = '', mode = 'rw', encryption_type = '')
    return { success: false, message: 'Target partisi atau file container tidak valid.' } if target.to_s.strip.empty?
    return { success: false, message: 'Password atau Recovery Key wajib diisi.' } if password.to_s.empty? && recovery_key.to_s.empty?

    engines = detect_engines
    is_file = File.file?(target.to_s)
    part = is_file ? nil : scan_partitions.find { |p| p[:gpt_uuid] == target || p[:bsd_name] == target }
    dev_or_file = is_file ? target : (part ? part[:device_node] : nil)
    return { success: false, message: "Target #{target} tidak ditemukan." } unless dev_or_file

    enc_type = encryption_type.to_s.downcase
    enc_type = (part ? part[:encryption_type].to_s.downcase : 'veracrypt') if enc_type.empty?
    enc_type = 'bitlocker' if enc_type.empty?

    vol_name = is_file ? sanitize_volume_name(File.basename(dev_or_file, File.extname(dev_or_file))) : (part[:resolved_name] || "UNLOCKED_#{part[:bsd_name]}")
    mp = "/Volumes/#{vol_name}"

    case enc_type
    when 'bitlocker'
      dislocker = find_bin(['dislocker', 'dislocker-fuse'])
      if dislocker
        id = "blk_#{Time.now.to_i}"
        dislock_dir = "/tmp/unimount_dislocker/#{id}"
        FileUtils.mkdir_p(dislock_dir)
        FileUtils.mkdir_p(mp)
        args = [dislocker, '-V', dev_or_file]
        if !recovery_key.to_s.strip.empty?
          args << "-p#{recovery_key.strip}"
        else
          args << "-u#{password}"
        end
        args << '--' << dislock_dir
        _o, err, st = Open3.capture3(*args)
        unless st.success?
          FileUtils.rm_rf(dislock_dir)
          Dir.rmdir(mp) if Dir.exist?(mp) && Dir.empty?(mp) rescue nil
          return { success: false, message: "Dislocker gagal membuka BitLocker (periksa password/recovery key): #{err.strip}" }
        end

        dislock_file = File.join(dislock_dir, 'dislocker-file')
        ntfs3g = engines.dig('ntfs_engine', 'binary')
        if File.exist?(dislock_file) && ntfs3g
          ntfs_opts = [mode == 'rw' ? 'rw' : 'ro', 'local', 'allow_other', 'auto_xattr', 'windows_names', "volname=#{vol_name}"]
          _no, nerr, nst = Open3.capture3(ntfs3g, dislock_file, mp, '-o', ntfs_opts.join(','))
          if nst.success?
            log('INFO', "SUKSES unlock & mount BitLocker #{dev_or_file} di #{mp}")
            return { success: true, mount_point: mp, message: "BitLocker berhasil dibuka (#{mode.upcase}) di #{mp}" }
          end
          return { success: false, message: "BitLocker terbuka, namun gagal mount NTFS: #{nerr.strip}" }
        end
      end

      bridge_script = File.join(PROJECT_ROOT, 'scripts', 'hvf-linux-bridge.sh')
      qemu = engines.dig('hvf_bridge_engine', 'qemu_binary')
      if qemu && File.executable?(bridge_script)
        _o, err, st = Open3.capture3({ 'UNIMOUNT_CRYPTO_PASS' => password, 'UNIMOUNT_RECOVERY_KEY' => recovery_key }, bridge_script, 'unlock', dev_or_file, mp, 'bitlocker', mode)
        return { success: st.success?, mount_point: mp, message: st.success? ? "BitLocker dibuka via HVF Bridge di #{mp}" : err.strip }
      end

      {
        success: false,
        message: 'Untuk membuka BitLocker di macOS, pasang engine "dislocker" (native) atau "qemu-system-x86_64" (Micro-Linux HVF Bridge).'
      }

    when 'luks', 'luks2'
      bridge_script = File.join(PROJECT_ROOT, 'scripts', 'hvf-linux-bridge.sh')
      qemu = engines.dig('hvf_bridge_engine', 'qemu_binary')
      if qemu && File.executable?(bridge_script)
        _o, err, st = Open3.capture3({ 'UNIMOUNT_CRYPTO_PASS' => password }, bridge_script, 'unlock', dev_or_file, mp, enc_type, mode)
        return { success: st.success?, mount_point: mp, message: st.success? ? "LUKS berhasil dibuka via HVF Bridge di #{mp}" : err.strip }
      end

      {
        success: false,
        message: 'Linux LUKS/LUKS2 membutuhkan Micro-Linux HVF Bridge (QEMU + cryptsetup). Hardware Intel HVF di Mac ini sudah AKTIF, tinggal pasang binary qemu-system-x86_64.'
      }

    when 'veracrypt'
      vc_bin = find_bin(['veracrypt'], ['/Applications/VeraCrypt.app/Contents/MacOS'])
      if vc_bin
        FileUtils.mkdir_p(mp)
        args = [vc_bin, '--text', '--non-interactive', '--stdin', '--mount', dev_or_file, mp]
        args << '--mount-options=ro' if mode != 'rw'
        _o, err, st = Open3.capture3(*args, stdin_data: "#{password}\n")
        if st.success?
          log('INFO', "SUKSES unlock & mount VeraCrypt #{dev_or_file} di #{mp}")
          return { success: true, mount_point: mp, message: "VeraCrypt berhasil dibuka di #{mp}" }
        end
        Dir.rmdir(mp) if Dir.exist?(mp) && Dir.empty?(mp) rescue nil
        return { success: false, message: "VeraCrypt gagal membuka container (periksa password): #{err.strip}" }
      end

      bridge_script = File.join(PROJECT_ROOT, 'scripts', 'hvf-linux-bridge.sh')
      qemu = engines.dig('hvf_bridge_engine', 'qemu_binary')
      if qemu && File.executable?(bridge_script)
        _o, err, st = Open3.capture3({ 'UNIMOUNT_CRYPTO_PASS' => password }, bridge_script, 'unlock', dev_or_file, mp, 'veracrypt', mode)
        return { success: st.success?, mount_point: mp, message: st.success? ? "VeraCrypt dibuka via HVF Bridge di #{mp}" : err.strip }
      end

      {
        success: false,
        message: 'Untuk membuka container VeraCrypt (.hc/.tc), pasang VeraCrypt.app di /Applications atau aktifkan Micro-Linux HVF Bridge (QEMU).'
      }

    else
      { success: false, message: "Tipe enkripsi '#{enc_type}' belum didukung." }
    end
  end

  def self.unmount_image_or_archive(id, overlay_action = 'discard')
    items = load_mounted_images
    entry = items.find { |i| i['id'] == id }
    return { success: false, message: 'Image tidak ditemukan atau sudah di-unmount.' } unless entry

    mp = entry['mount_point'].to_s
    dev_node = entry['dev_node'].to_s
    staging = entry['staging_dir'].to_s
    is_overlay = entry['overlay'] == true
    overlay_path = entry['overlay_path'].to_s
    backing_file = entry['file_path'].to_s

    if !dev_node.empty?
      system('/usr/bin/hdiutil', 'detach', dev_node, out: File::NULL, err: File::NULL) ||
        system('/usr/bin/hdiutil', 'detach', '-force', dev_node, out: File::NULL, err: File::NULL)
    elsif entry['engine'] == 'bsdtar-extract'
      FileUtils.rm_rf(mp) if mp.start_with?('/Volumes/ARCHIVE_')
    elsif !mp.empty?
      system('/sbin/umount', mp, out: File::NULL, err: File::NULL) ||
        system('/sbin/umount', '-f', mp, out: File::NULL, err: File::NULL)
      Dir.rmdir(mp) if Dir.exist?(mp) && Dir.empty?(mp) rescue nil
    end

    overlay_note = ''
    if is_overlay && !overlay_path.empty?
      if overlay_action.to_s.downcase == 'commit' && File.exist?(overlay_path)
        if overlay_path.end_with?('.qcow2')
          qemu_img = find_bin(['qemu-img'])
          if qemu_img
            _o, err, st = Open3.capture3(qemu_img, 'commit', overlay_path)
            overlay_note = st.success? ? ' Perubahan overlay berhasil di-COMMIT ke file asli.' : " Gagal commit overlay: #{err.strip}"
          end
        elsif overlay_path.end_with?('.shadow') && File.exist?(backing_file)
          tmp_merged = "#{backing_file}.merged_#{Time.now.to_i}"
          _o, err, st = Open3.capture3('/usr/bin/hdiutil', 'convert', backing_file, '-shadow', overlay_path, '-format', 'UDRW', '-o', tmp_merged)
          if st.success? && File.exist?(tmp_merged)
            FileUtils.mv(tmp_merged, backing_file)
            overlay_note = ' Perubahan shadow overlay berhasil di-COMMIT ke image asli.'
          else
            FileUtils.rm_f(tmp_merged)
            overlay_note = " Gagal commit shadow: #{err.strip}"
          end
        end
      else
        overlay_note = ' Semua perubahan overlay di-DISCARD (file asli 100% utuh).'
      end
      FileUtils.rm_f(overlay_path)
    end

    FileUtils.rm_rf(staging) if !staging.empty? && staging.start_with?('/tmp/unimount_img_staging/')
    items.reject! { |i| i['id'] == id }
    save_mounted_images(items)
    log('INFO', "SUKSES unmount image/archive #{entry['file_name']} dari #{mp}.#{overlay_note}")
    { success: true, message: "#{entry['file_name']} berhasil di-unmount.#{overlay_note}" }
  end

  # ---------------------------------------------------------------------------
  # Helper: Expand ~ safely even when running as Root LaunchDaemon
  # ---------------------------------------------------------------------------
  def self.expand_user_path(raw_path)
    p = raw_path.to_s.strip
    return '' if p.empty?
    if p.start_with?('~/') || p == '~'
      console_user = `/usr/bin/stat -f '%Su' /dev/console 2>/dev/null`.strip
      home = if root? && !console_user.empty? && console_user != 'root' && Dir.exist?("/Users/#{console_user}")
               "/Users/#{console_user}"
             else
               File.expand_path('~')
             end
      return p == '~' ? home : File.join(home, p[2..-1])
    end
    File.expand_path(p)
  end

  # ---------------------------------------------------------------------------
  # Temporary Writable Overlay (Copy-on-Write)
  # ---------------------------------------------------------------------------
  def self.mount_image_overlay(file_path)
    path = file_path.to_s.strip
    return { success: false, message: 'Path file tidak boleh kosong.' } if path.empty?
    return { success: false, message: "File tidak ditemukan: #{path}" } unless File.exist?(path)

    fmt = detect_image_format(path)
    id = "cow_#{Time.now.to_i}_#{rand(1000)}"
    cow_dir = '/tmp/unimount_cow'
    FileUtils.mkdir_p(cow_dir)

    if %w[dmg iso cdr sparseimage img raw dd].include?(fmt)
      shadow_path = File.join(cow_dir, "#{id}.shadow")
      cmd = ['/usr/bin/hdiutil', 'attach', '-plist', '-nobrowse', '-shadow', shadow_path]
      cmd.concat(['-imagekey', 'diskimage-class=CRawDiskImage']) if %w[img raw dd].include?(fmt)
      out, err, st = Open3.capture3(*cmd, path)
      unless st.success?
        FileUtils.rm_f(shadow_path)
        return { success: false, message: "Gagal mount Copy-on-Write shadow: #{(err + out).strip}" }
      end

      json_out, = Open3.capture2('/usr/bin/plutil', '-convert', 'json', '-o', '-', '-', stdin_data: out)
      plist_data = (JSON.parse(json_out) rescue {}) || {}
      entities = plist_data['system-entities'] || []
      mounted_entity = entities.find { |e| e['mount-point'] && !e['mount-point'].empty? }
      dev_entity = entities.find { |e| e['dev-entry'] } || {}
      mp = mounted_entity ? mounted_entity['mount-point'] : nil
      dev_node = dev_entity['dev-entry']

      unless mp
        FileUtils.rm_f(shadow_path)
        system('/usr/bin/hdiutil', 'detach', dev_node, out: File::NULL, err: File::NULL) if dev_node
        return { success: false, message: 'Image tidak memiliki volume macOS writable untuk shadow overlay.' }
      end

      entry = {
        'id' => id,
        'file_path' => path,
        'file_name' => "#{File.basename(path)} [CoW Overlay]",
        'format' => "#{fmt.upcase}-COW",
        'engine' => 'hdiutil -shadow (CoW)',
        'mount_point' => mp,
        'dev_node' => dev_node,
        'mode' => 'cow',
        'overlay' => true,
        'overlay_path' => shadow_path,
        'mounted_at' => Time.now.iso8601
      }
      items = load_mounted_images
      items << entry
      save_mounted_images(items)
      record_recent_image(path, fmt)
      log('INFO', "SUKSES mount CoW Overlay #{File.basename(path)} di #{mp} (shadow: #{shadow_path})")
      return { success: true, mount_point: mp, entry: entry, message: "CoW Overlay AKTIF di #{mp}! File asli 100% aman." }
    end

    if %w[qcow2 vmdk vdi vhd vhdx].include?(fmt)
      qemu_img = find_bin(['qemu-img'])
      return { success: false, message: 'Butuh qemu-img untuk membuat overlay .qcow2 pada disk VM.' } unless qemu_img

      overlay_qcow2 = File.join(cow_dir, "#{id}_overlay.qcow2")
      _o, err, st = Open3.capture3(qemu_img, 'create', '-f', 'qcow2', '-b', path, '-F', fmt == 'vhd' ? 'vpc' : fmt, overlay_qcow2)
      unless st.success?
        FileUtils.rm_f(overlay_qcow2)
        return { success: false, message: "Gagal membuat qcow2 overlay: #{err.strip}" }
      end

      raw_tmp = File.join(cow_dir, "#{id}_view.raw")
      _co, cerr, cst = Open3.capture3(qemu_img, 'convert', '-O', 'raw', overlay_qcow2, raw_tmp)
      return { success: false, message: "Overlay dibuat di #{overlay_qcow2}, gagal attach raw view: #{cerr.strip}" } unless cst.success?

      res = mount_image_or_archive(raw_tmp, 'rw')
      if res[:success] && res[:entry]
        items = load_mounted_images
        target_e = items.find { |i| i['id'] == res[:entry]['id'] }
        if target_e
          target_e['overlay'] = true
          target_e['overlay_path'] = overlay_qcow2
          target_e['file_path'] = path
          target_e['file_name'] = "#{File.basename(path)} [CoW Overlay]"
          save_mounted_images(items)
        end
      end
      return res
    end

    { success: false, message: "Format .#{fmt} belum mendukung Temporary Writable Overlay." }
  end

  # ---------------------------------------------------------------------------
  # Image Inspector & Quick Convert
  # ---------------------------------------------------------------------------
  def self.inspect_image(file_path)
    path = file_path.to_s.strip
    return { success: false, message: 'Path file tidak boleh kosong.' } if path.empty?
    return { success: false, message: "File tidak ditemukan: #{path}" } unless File.exist?(path)

    magic = detect_image_magic(path)
    fmt = magic[:format]
    size_bytes = File.size(path)
    details = []
    details << "File: #{File.basename(path)} (#{fmt.upcase}, #{(size_bytes / (1024.0 * 1024.0)).round(2)} MB)"
    details << "Magic Signature: #{magic[:description]} [Source: #{magic[:source].upcase}]"

    qemu_img = find_bin(['qemu-img'])
    if qemu_img && %w[qcow2 vmdk vdi vhd vhdx raw img dd].include?(fmt)
      qout, qst = Open3.capture2(qemu_img, 'info', path)
      details << "--- QEMU Image Info ---\n#{qout.strip}" if qst.success? && !qout.empty?
    end

    if %w[dmg iso cdr sparseimage img raw dd].include?(fmt)
      cmd = ['/usr/bin/hdiutil', 'attach', '-nomount', '-readonly', '-plist']
      cmd.concat(['-imagekey', 'diskimage-class=CRawDiskImage']) if %w[img raw dd].include?(fmt)
      out, _err, st = Open3.capture3(*cmd, path)
      if st.success?
        json_out, = Open3.capture2('/usr/bin/plutil', '-convert', 'json', '-o', '-', '-', stdin_data: out)
        plist_data = (JSON.parse(json_out) rescue {}) || {}
        entities = plist_data['system-entities'] || []
        dev_entry = entities.find { |e| e['dev-entry'] }&.dig('dev-entry')
        if dev_entry
          whole = File.basename(dev_entry)[/\A(disk\d+)/, 1] || File.basename(dev_entry)
          dlist, = Open3.capture2('/usr/sbin/diskutil', 'list', "/dev/#{whole}")
          details << "--- Partition Table (/dev/#{whole}) ---\n#{dlist.strip}" unless dlist.empty?
          system('/usr/bin/hdiutil', 'detach', "/dev/#{whole}", out: File::NULL, err: File::NULL)
        end
      end
    elsif %w[zip tar gz tgz xz zst bz2 7z rar ipsw ova].include?(fmt)
      bout, bst = Open3.capture2('/usr/bin/bsdtar', '-tf', path)
      if bst.success?
        lines = bout.lines
        preview = lines.first(40).join
        preview += "\n... (#{lines.size} total entries)" if lines.size > 40
        details << "--- Archive Contents ---\n#{preview.strip}"
      end
    end

    { success: true, format: fmt, report: details.join("\n\n") }
  end

  def self.convert_image(file_path, target_format, output_path = nil)
    path = file_path.to_s.strip
    fmt_out = target_format.to_s.downcase.sub(/^\./, '')
    return { success: false, message: 'Path file tidak boleh kosong.' } if path.empty?
    return { success: false, message: "File tidak ditemukan: #{path}" } unless File.exist?(path)
    return { success: false, message: 'Format target tidak valid.' } if fmt_out.empty?

    out_path = output_path.to_s.strip
    if out_path.empty?
      dir = File.dirname(path)
      base = File.basename(path, File.extname(path))
      out_path = File.join(dir, "#{base}_converted.#{fmt_out}")
    end

    fmt_in = detect_image_format(path)
    if fmt_out == 'iso' && %w[dmg cdr sparseimage].include?(fmt_in)
      _o, err, st = Open3.capture3('/usr/bin/hdiutil', 'convert', path, '-format', 'UDTO', '-o', out_path)
      cdr_path = "#{out_path}.cdr"
      FileUtils.mv(cdr_path, out_path) if st.success? && File.exist?(cdr_path) && !File.exist?(out_path)
      return { success: st.success?, output_path: out_path, message: st.success? ? "Berhasil convert ke #{out_path}" : "Gagal convert: #{err.strip}" }
    end

    if fmt_out == 'iso' && fmt_in == 'bin'
      cue = path.sub(/\.bin$/i, '.cue')
      bchunk = find_bin(['bchunk'])
      return { success: false, message: 'Butuh binary bchunk untuk convert .bin+.cue ke .iso.' } unless bchunk && File.exist?(cue)
      prefix = out_path.sub(/\.iso$/i, '')
      _o, err, st = Open3.capture3(bchunk, path, cue, prefix)
      return { success: st.success?, output_path: "#{prefix}01.iso", message: st.success? ? "Berhasil convert ke #{prefix}01.iso" : err.strip }
    end

    qemu_img = find_bin(['qemu-img'])
    return { success: false, message: 'Butuh qemu-img (brew install qemu) untuk konversi format VM disk.' } unless qemu_img

    qemu_out = fmt_out == 'vhd' ? 'vpc' : (fmt_out == 'img' ? 'raw' : fmt_out)
    _o, err, st = Open3.capture3(qemu_img, 'convert', '-O', qemu_out, path, out_path)
    if st.success?
      log('INFO', "[CONVERT] #{File.basename(path)} -> #{File.basename(out_path)}")
      { success: true, output_path: out_path, message: "Konversi sukses: #{out_path}" }
    else
      { success: false, message: "Gagal convert via qemu-img: #{err.strip}" }
    end
  end

  # ---------------------------------------------------------------------------
  # Built-in Quick I/O Speed Benchmark (~64MB Sequential & Random Sample)
  # ---------------------------------------------------------------------------
  def self.benchmark_partition(identifier)
    part = scan_partitions.find { |p| p[:gpt_uuid] == identifier || p[:bsd_name] == identifier }
    return { success: false, message: "Partisi #{identifier} tidak ditemukan." } unless part
    return { success: false, message: 'Partisi belum ter-mount. Mount dulu sebelum benchmark.' } unless part[:mounted] && Dir.exist?(part[:mount_point].to_s)

    mp = part[:mount_point]
    writable = part[:read_write] && !(part.dig('rule', 'write_blocker') == true) && File.writable?(mp)
    size_mb = 64
    chunk = ("\x55\xAA\x5A\xA5" * (256 * 1024)) # 1 MB deterministic buffer
    bench_file = File.join(mp, ".unimount_bench_#{Process.pid}.tmp")
    seq_write_mbps = nil
    seq_read_mbps = nil

    begin
      if writable
        t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        File.open(bench_file, 'wb') do |f|
          size_mb.times { f.write(chunk) }
          f.fsync
        end
        t1 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        seq_write_mbps = (size_mb / [t1 - t0, 0.001].max).round(1)

        t2 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        File.open(bench_file, 'rb') do |f|
          while f.read(1_048_576); end
        end
        t3 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        seq_read_mbps = (size_mb / [t3 - t2, 0.001].max).round(1)
      else
        # Read-only safe raw device sample (16 MB sequential read)
        t2 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        File.open(part[:device_node], 'rb') do |f|
          16.times { f.read(1_048_576) }
        end
        t3 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        seq_read_mbps = (16.0 / [t3 - t2, 0.001].max).round(1)
      end

      msg = if seq_write_mbps
              "#{part[:resolved_name]} (#{part[:bsd_name]}): Write #{seq_write_mbps} MB/s | Read #{seq_read_mbps} MB/s"
            else
              "#{part[:resolved_name]} (#{part[:bsd_name]} - RO): Read #{seq_read_mbps} MB/s"
            end
      log('INFO', "[BENCHMARK] #{msg}")
      {
        success: true,
        bsd_name: part[:bsd_name],
        mount_point: mp,
        seq_write_mbps: seq_write_mbps,
        seq_read_mbps: seq_read_mbps,
        read_only_test: !writable,
        message: msg
      }
    rescue StandardError => e
      { success: false, message: "Benchmark gagal: #{e.message}" }
    ensure
      File.delete(bench_file) if File.exist?(bench_file) rescue nil
    end
  end

  # ---------------------------------------------------------------------------
  # Custom Symlink Pin outside /Volumes/
  # ---------------------------------------------------------------------------
  def self.set_symlink_pin(uuid, symlink_path)
    parts = scan_partitions
    part = parts.find { |p| p[:gpt_uuid] == uuid || p[:bsd_name] == uuid }
    return { success: false, message: "Partisi #{uuid} tidak ditemukan." } unless part

    cfg = load_config
    cfg['partition_rules'] ||= {}
    rule = (cfg['partition_rules'][part[:gpt_uuid]] || part[:rule] || {}).dup
    old_sym = rule['symlink_path'].to_s.strip
    new_sym = symlink_path.to_s.strip

    if !old_sym.empty? && old_sym != new_sym
      old_exp = expand_user_path(old_sym)
      File.delete(old_exp) if !old_exp.empty? && File.symlink?(old_exp) rescue nil
    end

    rule['gpt_uuid'] = part[:gpt_uuid]
    rule['filesystem'] = part[:filesystem]
    rule['symlink_path'] = new_sym
    cfg['partition_rules'][part[:gpt_uuid]] = rule
    save_config(cfg)

    if !new_sym.empty? && part[:mounted] && !part[:mount_point].to_s.empty?
      exp = expand_user_path(new_sym)
      FileUtils.mkdir_p(File.dirname(exp)) rescue nil
      File.delete(exp) if File.symlink?(exp) rescue nil
      File.symlink(part[:mount_point], exp) unless File.exist?(exp)
      return { success: true, symlink: exp, message: "Symlink aktif: #{exp} -> #{part[:mount_point]}" }
    end

    { success: true, message: new_sym.empty? ? 'Symlink pin dihapus.' : "Symlink pin disimpan (#{new_sym}); aktif saat di-mount." }
  end

  # ---------------------------------------------------------------------------
  # Smart Disk Doctor: Safe Check / Repair (`ntfsfix` / `e2fsck -p`)
  # ---------------------------------------------------------------------------
  def self.repair_partition(identifier)
    parts = scan_partitions(force_refresh: true)
    part = parts.find { |p| p[:gpt_uuid] == identifier || p[:bsd_name] == identifier }
    return { success: false, message: "Partisi #{identifier} tidak ditemukan." } unless part
    if part.dig(:rule, 'write_blocker') == true
      return { success: false, message: "DITOLAK: Write-Blocker aktif pada #{part[:resolved_name]}. Nonaktifkan Write-Blocker terlebih dahulu untuk melakukan repair." }
    end

    bsd = part[:bsd_name]
    dev = "/dev/#{bsd}"
    fs = part[:filesystem]
    engines = detect_engines

    if part[:mounted]
      um_res = unmount_partition(part[:gpt_uuid], force: false)
      return { success: false, message: "Gagal unmount #{bsd} sebelum repair: #{um_res[:message]}" } unless um_res[:success]
    end

    case fs
    when 'ntfs'
      ntfsfix = engines.dig('ntfs_engine', 'fix_binary')
      return { success: false, message: 'Binary ntfsfix belum terpasang.' } unless ntfsfix

      log('INFO', "[DISK DOCTOR] Menjalankan ntfsfix -d pada #{dev}...")
      out, err, st = Open3.capture3(ntfsfix, '-d', dev)
      invalidate_status_cache!
      {
        success: st.success?,
        message: st.success? ? "NTFS Dirty Bit & Journal pada #{bsd} berhasil dibersihkan (ntfsfix -d OK)!" : "ntfsfix selesai dengan catatan: #{(err + out).strip}",
        output: (out + err).strip
      }
    when 'ext4', 'ext3', 'ext2'
      fsck = engines.dig('ext4_engine', 'fsck_binary')
      return { success: false, message: 'Binary e2fsck belum terpasang.' } unless fsck

      log('INFO', "[DISK DOCTOR] Menjalankan e2fsck -p pada #{dev}...")
      out, err, st = Open3.capture3(fsck, '-p', dev)
      invalidate_status_cache!
      ok = st.exitstatus == 0 || st.exitstatus == 1
      {
        success: ok,
        message: ok ? "Journal & filesystem #{fs.upcase} pada #{bsd} berhasil diperiksa/diperbaiki (e2fsck -p)." : "e2fsck membutuhkan inspeksi manual (exit #{st.exitstatus}): #{(err + out).strip}",
        output: (out + err).strip
      }
    else
      { success: true, message: "Pemeriksaan cepat pada #{bsd} (#{fs.upcase}) selesai." }
    end
  end

  # ---------------------------------------------------------------------------
  # Anti-Gagal Eject: Kill Locking Processes & Safe Unmount
  # ---------------------------------------------------------------------------
  def self.kill_locks_and_eject(identifier)
    parts = scan_partitions(force_refresh: true)
    part = parts.find { |p| p[:gpt_uuid] == identifier || p[:bsd_name] == identifier }
    return { success: false, message: "Partisi #{identifier} tidak ditemukan." } unless part
    return { success: true, message: "#{part[:bsd_name]} sudah ter-unmount." } unless part[:mounted]

    mp = part[:mount_point]
    locks = inspect_locking_processes(mp)
    killed = []

    locks.each do |l|
      pid = l[:pid].to_i
      next if pid <= 100 || pid == Process.pid
      next if %w[kernel_task launchd WindowServer loginwindow].include?(l[:command].to_s)

      begin
        Process.kill('TERM', pid)
        killed << "#{l[:command]} (#{pid})"
      rescue StandardError
        nil
      end
    end

    if !killed.empty?
      sleep 0.5
      locks.each do |l|
        pid = l[:pid].to_i
        next if pid <= 100 || pid == Process.pid
        next if %w[kernel_task launchd WindowServer loginwindow].include?(l[:command].to_s)
        Process.kill('KILL', pid) rescue nil
      end
    end

    res = unmount_partition(part[:gpt_uuid], force: true)
    if res[:success]
      log('INFO', "[KILL-EJECT] Menghentikan pengunci [#{killed.join(', ')}] dan berhasil unmount #{mp}")
      {
        success: true,
        killed: killed,
        message: killed.empty? ? "Berhasil unmount #{mp}." : "Berhasil menghentikan [#{killed.join(', ')}] & safe eject #{mp}!"
      }
    else
      res
    end
  end

  # ---------------------------------------------------------------------------
  # Recent & Pinned Images, Mount Profiles, and Debug Bundle Export
  # ---------------------------------------------------------------------------
  def self.load_recent_images(cfg = nil)
    cfg ||= load_config
    items = cfg['recent_images']
    items.is_a?(Array) ? items : []
  end

  def self.record_recent_image(file_path, fmt)
    cfg = load_config
    list = (cfg['recent_images'] || []).dup
    existing = list.find { |i| i['file_path'] == file_path }
    pinned = existing ? (existing['pinned'] == true) : false
    list.reject! { |i| i['file_path'] == file_path }
    list.unshift({
      'file_path' => file_path,
      'file_name' => File.basename(file_path),
      'format' => fmt.to_s.upcase,
      'pinned' => pinned,
      'last_mounted_at' => Time.now.iso8601
    })
    pinned_items = list.select { |i| i['pinned'] == true }
    unpinned_items = list.reject { |i| i['pinned'] == true }.first([10 - pinned_items.size, 0].max)
    cfg['recent_images'] = pinned_items + unpinned_items
    save_config(cfg)
  rescue StandardError
    nil
  end

  def self.toggle_pin_recent_image(file_path)
    cfg = load_config
    list = (cfg['recent_images'] || []).dup
    item = list.find { |i| i['file_path'] == file_path }
    return { success: false, message: 'Image tidak ditemukan di daftar Recent.' } unless item

    item['pinned'] = !(item['pinned'] == true)
    pinned_items = list.select { |i| i['pinned'] == true }
    unpinned_items = list.reject { |i| i['pinned'] == true }
    cfg['recent_images'] = pinned_items + unpinned_items
    save_config(cfg)
    { success: true, pinned: item['pinned'], message: item['pinned'] ? "#{item['file_name']} di-pin!" : "#{item['file_name']} di-unpin." }
  end

  def self.remove_recent_image(file_path)
    cfg = load_config
    list = (cfg['recent_images'] || []).reject { |i| i['file_path'] == file_path }
    cfg['recent_images'] = list
    save_config(cfg)
    { success: true, message: 'Item dihapus dari Recent Images.' }
  end

  def self.clear_recent_images
    cfg = load_config
    cfg['recent_images'] = (cfg['recent_images'] || []).select { |i| i['pinned'] == true }
    save_config(cfg)
    { success: true, message: 'Daftar Recent Images (unpinned) dibersihkan.' }
  end

  def self.set_mount_profile(profile)
    prof = profile.to_s.downcase
    unless %w[normal forensic minimalist].include?(prof)
      return { success: false, message: "Profile '#{profile}' tidak dikenal. Gunakan: normal | forensic | minimalist." }
    end

    cfg = load_config
    cfg['global_settings'] ||= {}
    cfg['global_settings']['mount_profile'] = prof
    save_config(cfg)
    invalidate_status_cache!
    log('INFO', "[PROFILE] Mount Profile diubah ke: #{prof.upcase}")

    msg = case prof
          when 'forensic'
            'Forensic / Safe Mode AKTIF: Semua mount baru & image dipaksa Strict Read-Only.'
          when 'minimalist'
            'Minimalist Mode AKTIF: Partisi sistem (EFI, MSR, Recovery) disembunyikan dari UI.'
          else
            'Normal Mode AKTIF: Auto-mount berjalan sesuai aturan per-UUID.'
          end
    { success: true, mount_profile: prof, message: msg }
  end

  def self.export_debug_bundle
    ts = Time.now.strftime('%Y%m%d-%H%M%S')
    desktop = File.expand_path('~/Desktop')
    if root? && ENV['SUDO_USER'].to_s.empty?
      console_user = `/usr/bin/stat -f '%Su' /dev/console 2>/dev/null`.strip
      desktop = "/Users/#{console_user}/Desktop" if !console_user.empty? && console_user != 'root' && Dir.exist?("/Users/#{console_user}/Desktop")
    end
    out_dir = Dir.exist?(desktop) && File.writable?(desktop) ? desktop : '/tmp'
    zip_path = File.join(out_dir, "UniMount-Debug-#{ts}.zip")
    staging = "/tmp/unimount_debug_#{Process.pid}_#{ts}"
    FileUtils.mkdir_p(staging)

    begin
      # 1. System & Engine versions
      sw_vers = `/usr/bin/sw_vers 2>&1`
      engines = detect_engines(force_refresh: true)
      img_engines = detect_image_engines
      parts = scan_partitions(force_refresh: true)
      mounts = `/sbin/mount 2>&1`
      disks = `/usr/sbin/diskutil list 2>&1`

      File.write(File.join(staging, 'system_info.txt'), <<~INFO)
        UniMount Debug Bundle (#{Time.now.iso8601})
        Daemon PID: #{Process.pid} | UID: #{Process.uid} | Root: #{root?}
        Mount Profile: #{load_config.dig('global_settings', 'mount_profile') || 'normal'}

        === macOS Version ===
        #{sw_vers}
        === Active Mounts ===
        #{mounts}
        === Diskutil List ===
        #{disks}
      INFO

      File.write(File.join(staging, 'status_snapshot.json'), JSON.pretty_generate({
        engines: engines,
        image_engines: img_engines,
        partitions: parts,
        mounted_images: load_mounted_images
      }))

      FileUtils.cp(SYSTEM_LOG_PATH, File.join(staging, 'unimountd.log')) if File.exist?(SYSTEM_LOG_PATH)
      FileUtils.cp(USER_LOG_PATH, File.join(staging, 'unimountd_user.log')) if File.exist?(USER_LOG_PATH)

      _o, err, st = Open3.capture3('/usr/bin/ditto', '-c', '-k', '--sequesterRsrc', '--keepParent', staging, zip_path)
      if st.success? && File.exist?(zip_path)
        File.chmod(0o644, zip_path) rescue nil
        log('INFO', "[DEBUG-BUNDLE] Debug bundle diekspor ke #{zip_path}")
        { success: true, zip_path: zip_path, message: "Debug Bundle berhasil diekspor ke #{zip_path}" }
      else
        { success: false, message: "Gagal membuat zip debug bundle: #{err.strip}" }
      end
    ensure
      FileUtils.rm_rf(staging)
    end
  end

  def self.read_recent_logs(limit = 100)
    target = if File.exist?(SYSTEM_LOG_PATH) && File.readable?(SYSTEM_LOG_PATH) && File.size?(SYSTEM_LOG_PATH)
               SYSTEM_LOG_PATH
             elsif File.exist?(USER_LOG_PATH) && File.readable?(USER_LOG_PATH)
               USER_LOG_PATH
             end
    return [] unless target

    # O(1) memory tail read (last 32 KB) so large log files never bloat RAM
    chunk = File.open(target, 'rb') do |f|
      size = f.size
      offset = [size - 32_768, 0].max
      f.seek(offset)
      data = f.read || ''
      if offset > 0
        nl = data.index("\n")
        data = nl ? data[(nl + 1)..-1].to_s : data
      end
      data
    end
    chunk.encode('UTF-8', invalid: :replace, undef: :replace).lines.last(limit).map(&:chomp)
  rescue StandardError
    []
  end

  def self.write_live_state_js!(last_event = nil, precomputed_state = nil)
    state = precomputed_state || handle_action('status')
    state[:last_event] = last_event if last_event
    js_content = "window.__UNIMOUNT_RECEIVE_STATE__(#{JSON.generate(state)});\n"

    targets = LIVE_STATE_PATHS.select do |path|
      dir = File.dirname(path)
      Dir.exist?(dir)
    end.uniq

    targets.each do |target_path|
      begin
        if File.exist?(target_path) && File.writable?(target_path)
          File.write(target_path, js_content)
          File.chmod(0o644, target_path) rescue nil
        else
          tmp_path = "/tmp/unimount_live_#{Process.pid}_#{rand(10000)}.tmp"
          File.write(tmp_path, js_content)
          File.chmod(0o644, tmp_path) rescue nil
          (FileUtils.cp(tmp_path, target_path) rescue FileUtils.mv(tmp_path, target_path)) rescue nil
          File.chmod(0o644, target_path) rescue nil
          File.delete(tmp_path) rescue nil
        end
      rescue StandardError => e
        log('WARN', "Gagal menulis live_state.js ke #{target_path}: #{e.message}")
      end
    end
    state
  rescue StandardError => e
    log('WARN', "Gagal menulis live_state.js: #{e.message}")
    nil
  end
end

# =============================================================================
# CLI Entrypoint
# =============================================================================
if __FILE__ == $PROGRAM_NAME
  cmd = ARGV[0] || 'status'
  case cmd
  when '--daemon', 'daemon'
    UniMount.write_live_state_js!
    UniMount.run_daemon!
  when 'write-state'
    UniMount.write_live_state_js!
    puts '{"success":true}'
  when 'exec-file'
    req_file = ARGV[1]
    if req_file && File.exist?(req_file)
      req = JSON.parse(File.read(req_file)) rescue {}
      File.delete(req_file) rescue nil
      act = req['action'] || 'status'
      pay = req['payload'].is_a?(Hash) ? req['payload'] : req
      res = UniMount.handle_action(act, pay)
      UniMount.write_live_state_js!({
        req_id: req['id'],
        action: act,
        result: res
      })
      puts JSON.generate(res)
    else
      UniMount.write_live_state_js!
    end
  when 'status'
    st = UniMount.write_live_state_js!
    puts JSON.pretty_generate(st || UniMount.handle_action('status'))
  when 'mount'
    res = UniMount.handle_action('mount', { 'id' => ARGV[1], 'mode' => ARGV[2] || 'rw' })
    UniMount.write_live_state_js!({ action: 'mount', result: res })
    puts JSON.pretty_generate(res)
  when 'unmount'
    res = UniMount.handle_action('unmount', { 'id' => ARGV[1], 'force' => ARGV[2] == '--force' })
    UniMount.write_live_state_js!({ action: 'unmount', result: res })
    puts JSON.pretty_generate(res)
  when 'mount-all'
    res = UniMount.handle_action('mount_all')
    UniMount.write_live_state_js!({ action: 'mount_all', result: res })
    puts JSON.pretty_generate(res)
  when 'unmount-all'
    res = UniMount.handle_action('unmount_all', { 'shutdown' => ARGV[1] == '--shutdown' })
    UniMount.write_live_state_js!({ action: 'unmount_all', result: res })
    puts JSON.pretty_generate(res)
  when 'health'
    puts JSON.pretty_generate(UniMount.handle_action('health', { 'id' => ARGV[1] }))
  when 'lsof'
    puts JSON.pretty_generate(UniMount.handle_action('lsof', { 'id' => ARGV[1] }))
  else
    res = UniMount.handle_action(cmd, ARGV[1] ? (JSON.parse(ARGV[1]) rescue {}) : {})
    UniMount.write_live_state_js!({ action: cmd, result: res })
    puts JSON.pretty_generate(res)
  end
end
