// UniMount FinderSync Extension (`com.mosyans.unimount.FinderSync`)
//
// Displays live status badges in Finder (0-Bit Write-Blocker lock, CoW Overlay branch)
// and right-click context actions ("Mount with CoW Overlay", "Inspect Magic-Bytes",
// "Force Unlock & Eject") for .qcow2, .vmdk, .vdi, .e01, .img, and /Volumes/*.

import Cocoa
import FinderSync

class UniMountFinderSync: FIFinderSync {
    private let supportedExtensions: Set<String> = [
        "qcow2", "vmdk", "vdi", "vhd", "vhdx", "img", "raw", "dd", "iso", "dmg",
        "sparseimage", "sparsebundle", "e01", "ex01", "aff", "squashfs", "erofs", "ipsw"
    ]

    override init() {
        super.init()
        FIFinderSyncController.default().directoryURLs = [URL(fileURLWithPath: "/Volumes")]
        if let lockImg = NSImage(systemSymbolName: "lock.shield.fill", accessibilityDescription: "0-Bit Write-Blocker") {
            FIFinderSyncController.default().setBadgeImage(lockImg, label: "0-Bit Write-Blocker", forBadgeIdentifier: "write_blocked")
        }
        if let cowImg = NSImage(systemSymbolName: "arrow.triangle.branch", accessibilityDescription: "CoW Overlay") {
            FIFinderSyncController.default().setBadgeImage(cowImg, label: "CoW Overlay Active", forBadgeIdentifier: "cow_overlay")
        }
    }

    override func menu(for menuKind: FIMenuKind) -> NSMenu? {
        let menu = NSMenu(title: "UniMount")
        let selected = FIFinderSyncController.default().selectedItemURLs() ?? []
        let hasImage = selected.contains { supportedExtensions.contains($0.pathExtension.lowercased()) }

        if hasImage {
            menu.addItem(withTitle: "UniMount: Mount with CoW Overlay", action: #selector(mountWithCow(_:)), keyEquivalent: "")
            menu.addItem(withTitle: "UniMount: Inspect Magic-Bytes", action: #selector(inspectMagic(_:)), keyEquivalent: "")
        }
        menu.addItem(withTitle: "UniMount: Force Unlock & Eject", action: #selector(forceEject(_:)), keyEquivalent: "")
        return menu
    }

    @objc private func mountWithCow(_ sender: AnyObject?) {
        runCliOnSelected(["image", "mount", "--cow"])
    }

    @objc private func inspectMagic(_ sender: AnyObject?) {
        runCliOnSelected(["image", "inspect"])
    }

    @objc private func forceEject(_ sender: AnyObject?) {
        runCliOnSelected(["kill-eject"])
    }

    private func runCliOnSelected(_ prefixArgs: [String]) {
        guard let target = FIFinderSyncController.default().selectedItemURLs()?.first else { return }
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/local/bin/unimount")
        proc.arguments = prefixArgs + [target.path]
        try? proc.run()
    }
}

