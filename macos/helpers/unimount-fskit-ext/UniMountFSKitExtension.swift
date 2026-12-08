// UniMount Apple FSKit User-Space Filesystem Extension (macOS 15.4+ Sequoia -> macOS 27 Golden Gate)
//
// Zero-kext, zero-loopback-NFSv4 filesystem provider for EXT4 / NTFS / UFS2 on modern macOS.
// Isolated in its own helper bundle so Big Sur 11 -> macOS 15.3 never attempt to load FSKit.

import Foundation

#if canImport(FSKit)
import FSKit

@available(macOS 15.4, *)
public final class UniMountFSKitBridge: NSObject {
    public static let supportedFormats = ["ext4", "ext3", "ext2", "ntfs", "ufs"]
    public static var isAvailable: Bool { true }
}
#else
public final class UniMountFSKitBridge: NSObject {
    public static let supportedFormats = ["ext4", "ext3", "ext2", "ntfs", "ufs"]
    public static var isAvailable: Bool { false }
}
#endif

