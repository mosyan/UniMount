// UniMount Split-Entitlement Apple Virtualization.framework + VirtioFS Helper (`unimount-vm-helper`)
//
// Isolated helper binary carrying `com.apple.security.virtualization` so the main `unimountd`
// daemon runs 100% cleanly on Big Sur 11, Monterey 12, and AMD Hackintosh (kern.hv_support=0).
// Weak-linked via `@available(macOS 13.0, *)` with `MACOSX_DEPLOYMENT_TARGET=11.0`.

import Foundation
#if canImport(Virtualization)
import Virtualization
#endif

let args = CommandLine.arguments
if args.contains("--version") {
    print("unimount-vm-helper 2.0.0 (Apple Virtualization.framework + VirtioFS)")
    exit(0)
}

if args.contains("--probe") {
    #if canImport(Virtualization)
    if #available(macOS 13.0, *) {
        let supported = VZVirtualMachine.isSupported
        print("{\"virtualization_supported\":\(supported),\"virtiofs_available\":\(supported)}")
        exit(0)
    }
    #endif
    print("{\"virtualization_supported\":false,\"virtiofs_available\":false,\"reason\":\"Requires macOS 13+ with AppleHV\"}")
    exit(0)
}

func argValue(_ flag: String) -> String? {
    guard let idx = args.firstIndex(of: flag), idx + 1 < args.count else { return nil }
    return args[idx + 1]
}

guard let kernelPath = argValue("--kernel"),
      let initrdPath = argValue("--initrd"),
      let diskPath = argValue("--disk"),
      let mountPath = argValue("--mount") else {
    fputs("Usage: unimount-vm-helper --kernel <vmlinuz> --initrd <initramfs> --disk <dev> --fs <type> --mount <dir> [--mode ro|rw]\n", stderr)
    exit(2)
}

let fsType = argValue("--fs") ?? "auto"
let readOnly = (argValue("--mode") ?? "ro") == "ro"

#if canImport(Virtualization)
if #available(macOS 13.0, *) {
    guard VZVirtualMachine.isSupported else {
        fputs("[unimount-vm-helper] Virtualization.framework not supported on this CPU/macOS (use QEMU TCG or lklfuse).\n", stderr)
        exit(5)
    }

    do {
        let config = VZVirtualMachineConfiguration()
        config.cpuCount = min(2, ProcessInfo.processInfo.processorCount)
        config.memorySize = 128 * 1024 * 1024 // Ultra-light 128 MB micro-VM (<350ms boot on Apple Silicon)

        let boot = VZLinuxBootLoader(kernelURL: URL(fileURLWithPath: kernelPath))
        boot.initialRamdiskURL = URL(fileURLWithPath: initrdPath)
        boot.commandLine = "console=hvc0 quiet unimount_fs=\(fsType) unimount_ro=\(readOnly ? 1 : 0)"
        config.bootLoader = boot

        let diskAttachment = try VZDiskImageStorageDeviceAttachment(
            url: URL(fileURLWithPath: diskPath),
            readOnly: readOnly
        )
        config.storageDevices = [VZVirtioBlockDeviceConfiguration(attachment: diskAttachment)]

        let shareDir = VZSharedDirectory(url: URL(fileURLWithPath: mountPath), readOnly: readOnly)
        let virtioFs = VZVirtioFileSystemDeviceConfiguration(tag: "unimount_share")
        virtioFs.share = VZSingleDirectoryShare(directory: shareDir)
        config.directorySharingDevices = [virtioFs]

        config.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]
        try config.validate()

        let vm = VZVirtualMachine(configuration: config)
        let sem = DispatchSemaphore(value: 0)
        var startErr: Error?
        DispatchQueue.main.async {
            vm.start { result in
                if case .failure(let err) = result {
                    startErr = err
                }
                sem.signal()
            }
        }
        DispatchQueue.global().async {
            sem.wait()
            if let err = startErr {
                fputs("[unimount-vm-helper] VM start error: \(err)\n", stderr)
                exit(1)
            }
            fputs("[unimount-vm-helper] Micro-VM running with VirtioFS tag=unimount_share -> \(mountPath)\n", stderr)
        }
        CFRunLoopRun()
    } catch {
        fputs("[unimount-vm-helper] Configuration error: \(error)\n", stderr)
        exit(1)
    }
} else {
    fputs("[unimount-vm-helper] Requires macOS 13.0+ for VirtioFS; use QEMU HVF/TCG fallback on Big Sur/Monterey.\n", stderr)
    exit(5)
}
#else
fputs("[unimount-vm-helper] Virtualization.framework unavailable in current SDK.\n", stderr)
exit(5)
#endif

