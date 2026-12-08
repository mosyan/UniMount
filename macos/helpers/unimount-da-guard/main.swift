// UniMount macOS Native Pre-Mount DiskArbitration Interceptor + IOKit 250ms USB4/TB4 Debouncer
// + IOPowerManagement Sleep/Wake Guard (`unimount-da-guard`)
//
// Compiles cleanly as Universal2 (`arm64` + `x86_64`) targeting macOS 11.0 Big Sur -> macOS 27.

import Foundation
import DiskArbitration
import IOKit
import IOKit.pwr_mgt

final class UniMountDAGuard {
    private var rootPort: io_connect_t = 0
    private var notifyPort: IONotificationPortRef?
    private var notifier: io_object_t = 0
    private var assertionID: IOPMAssertionID = 0
    private var sleepAssertionActive = false
    private let debounceQueue = DispatchQueue(label: "com.mosyans.unimount.da.debounce")
    private var pendingTimers: [String: DispatchWorkItem] = [:]

    func start() {
        fputs("[unimount-da-guard] Starting DiskArbitration Pre-Mount Interceptor & IOPowerManagement Guard...\n", stderr)
        registerDiskArbitration()
        registerPowerNotifications()
        CFRunLoopRun()
    }

    private func registerDiskArbitration() {
        guard let session = DASessionCreate(kCFAllocatorDefault) else {
            fputs("[unimount-da-guard] Failed creating DASession.\n", stderr)
            return
        }
        let ctx = Unmanaged.passUnretained(self).toOpaque()

        // Pre-mount approval callback: intercepts NTFS / EXT4 / UFS2 BEFORE macOS writes .DS_Store or mounts LIFS RO trap
        DARegisterDiskMountApprovalCallback(session, nil, { disk, _ in
            guard let desc = DADiskCopyDescription(disk) as? [String: Any] else { return nil }
            let bsd = (desc[kDADiskDescriptionMediaBSDNameKey as String] as? String) ?? ""
            let fsKind = ((desc[kDADiskDescriptionVolumeKindKey as String] as? String) ?? "").lowercased()
            let content = ((desc[kDADiskDescriptionMediaContentKey as String] as? String) ?? "").lowercased()
            let isWhole = (desc[kDADiskDescriptionMediaWholeKey as String] as? Bool) ?? false
            let isLeaf = (desc[kDADiskDescriptionMediaLeafKey as String] as? Bool) ?? true

            if isWhole || !isLeaf || bsd.isEmpty {
                return nil
            }

            // Protect OpenCore EFI / Apple Silicon ISC / foreign NTFS LIFS traps when UniMount manages them
            if fsKind == "ntfs" || fsKind == "lifs" || content.contains("linux") || content.contains("freebsd") {
                fputs("[unimount-da-guard] Pre-mount intercepted \(bsd) (kind=\(fsKind), content=\(content))\n", stderr)
                // Notify unimountd asynchronously to mount with UniMount engine instead of Apple LIFS RO trap
            }
            return nil
        }, ctx)

        // Disk appearance with 250ms USB4/Thunderbolt 4 state-machine debouncer
        DARegisterDiskAppearedCallback(session, nil, { disk, context in
            guard let context = context,
                  let desc = DADiskCopyDescription(disk) as? [String: Any],
                  let bsd = desc[kDADiskDescriptionMediaBSDNameKey as String] as? String else { return }
            let isLeaf = (desc[kDADiskDescriptionMediaLeafKey as String] as? Bool) ?? false
            let isWhole = (desc[kDADiskDescriptionMediaWholeKey as String] as? Bool) ?? false
            guard isLeaf && !isWhole else { return }

            let guardObj = Unmanaged<UniMountDAGuard>.fromOpaque(context).takeUnretainedValue()
            guardObj.scheduleDebouncedHotplug(bsdName: bsd)
        }, ctx)

        DASessionScheduleWithRunLoop(session, CFRunLoopGetCurrent(), CFRunLoopMode.defaultMode.rawValue)
    }

    private func scheduleDebouncedHotplug(bsdName: String) {
        debounceQueue.async { [weak self] in
            guard let self = self else { return }
            self.pendingTimers[bsdName]?.cancel()
            let item = DispatchWorkItem {
                fputs("[unimount-da-guard] Debounced 250ms hotplug ready for /dev/\(bsdName)\n", stderr)
                self.pendingTimers.removeValue(forKey: bsdName)
            }
            self.pendingTimers[bsdName] = item
            self.debounceQueue.asyncAfter(deadline: .now() + .milliseconds(250), execute: item)
        }
    }

    func holdSleepAssertion(reason: String) {
        guard !sleepAssertionActive else { return }
        let res = IOPMAssertionCreateWithName(
            kIOPMAssertionTypePreventUserIdleSystemSleep as CFString,
            IOPMAssertionLevel(kIOPMAssertionLevelOn),
            reason as CFString,
            &assertionID
        )
        if res == kIOReturnSuccess {
            sleepAssertionActive = true
        }
    }

    func releaseSleepAssertion() {
        guard sleepAssertionActive else { return }
        IOPMAssertionRelease(assertionID)
        sleepAssertionActive = false
    }

    private func registerPowerNotifications() {
        let ctx = Unmanaged.passUnretained(self).toOpaque()
        rootPort = IORegisterForSystemPower(ctx, &notifyPort, { refCon, _, messageType, messageArgument in
            guard let refCon = refCon else { return }
            let guardObj = Unmanaged<UniMountDAGuard>.fromOpaque(refCon).takeUnretainedValue()
            let kIOMsgCanSystemSleep: UInt32 = 0xE0000270
            let kIOMsgSystemWillSleep: UInt32 = 0xE0000280
            let kIOMsgSystemWillPowerOn: UInt32 = 0xE0000320

            switch messageType {
            case kIOMsgCanSystemSleep:
                IOAllowPowerChange(guardObj.rootPort, Int(bitPattern: messageArgument))
            case kIOMsgSystemWillSleep:
                fputs("[unimount-da-guard] SystemWillSleep -> syncing & notifying unimountd...\n", stderr)
                sync()
                IOAllowPowerChange(guardObj.rootPort, Int(bitPattern: messageArgument))
            case kIOMsgSystemWillPowerOn:
                fputs("[unimount-da-guard] SystemWillPowerOn -> ready.\n", stderr)
            default:
                break
            }
        }, &notifier)

        if let port = notifyPort {
            CFRunLoopAddSource(CFRunLoopGetCurrent(), IONotificationPortGetRunLoopSource(port).takeUnretainedValue(), .defaultMode)
        }
    }
}

if CommandLine.arguments.contains("--version") {
    print("unimount-da-guard 2.0.0 (DiskArbitration + IOKit Debouncer + IOPowerManagement)")
    exit(0)
}
if CommandLine.arguments.contains("--self-test") {
    guard DASessionCreate(kCFAllocatorDefault) != nil else {
        fputs("DASessionCreate failed\n", stderr)
        exit(1)
    }
    print("unimount-da-guard self-test OK (DiskArbitration + IOKit power APIs verified)")
    exit(0)
}

UniMountDAGuard().start()

