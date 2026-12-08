// UniMount QuickLook Preview Extension (`com.mosyans.unimount.QuickLook`)
//
// Press Spacebar on `.qcow2`, `.vmdk`, `.vdi`, `.e01`, `.img`, `.iso`, `.squashfs` in Finder
// to view Magic-Bytes detection, file size, and partition/archive summary instantaneously.

import Cocoa
import Quartz

class UniMountQuickLookController: NSViewController, QLPreviewingController {
    override func loadView() {
        self.view = NSView(frame: NSRect(x: 0, y: 0, width: 560, height: 340))
    }

    func preparePreviewOfFile(at url: URL, completionHandler handler: @escaping (Error?) -> Void) {
        let proc = Process()
        let pipe = Pipe()
        proc.executableURL = URL(fileURLWithPath: "/usr/local/bin/unimount")
        proc.arguments = ["--json", "image", "inspect", url.path]
        proc.standardOutput = pipe
        try? proc.run()
        proc.waitUntilExit()

        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        let text = String(data: data, encoding: .utf8) ?? "UniMount QuickLook: unable to inspect \(url.lastPathComponent)"

        DispatchQueue.main.async {
            let tv = NSTextView(frame: self.view.bounds)
            tv.isEditable = false
            tv.font = NSFont.monospacedSystemFont(ofSize: 12, weight: .regular)
            tv.string = text
            self.view.addSubview(tv)
            handler(nil)
        }
    }
}

