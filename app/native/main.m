#import <Cocoa/Cocoa.h>
#import <OSAKit/OSAKit.h>

int main(int argc, const char * argv[]) {
    @autoreleasepool {
        [[NSProcessInfo processInfo] setProcessName:@"UniMount"];
        NSApplication *app = [NSApplication sharedApplication];
        [app setActivationPolicy:NSApplicationActivationPolicyRegular];

        NSBundle *bundle = [NSBundle mainBundle];
        NSString *resPath = [bundle resourcePath];
        NSString *jxaPath = [resPath stringByAppendingPathComponent:@"app/UniMountLauncher.jxa.js"];

        if (![[NSFileManager defaultManager] fileExistsAtPath:jxaPath]) {
            // Fallback for dev mode
            jxaPath = @"/Users/mosyans/Sites/UniMount/app/UniMountLauncher.jxa.js";
        }

        NSError *readErr = nil;
        NSString *source = [NSString stringWithContentsOfFile:jxaPath encoding:NSUTF8StringEncoding error:&readErr];
        if (!source || readErr) {
            NSLog(@"Failed to read JXA launcher from %@: %@", jxaPath, readErr);
            return 1;
        }

        OSALanguage *lang = [OSALanguage languageForName:@"JavaScript"];
        if (!lang) {
            NSLog(@"Fatal: OSA JavaScript language not available!");
            return 1;
        }

        OSAScript *script = [[OSAScript alloc] initWithSource:source language:lang];
        NSDictionary *errorInfo = nil;
        [script compileAndReturnError:&errorInfo];
        if (errorInfo) {
            NSLog(@"JXA Compile error: %@", errorInfo);
            NSAlert *alert = [[NSAlert alloc] init];
            [alert setMessageText:@"UniMount Startup Error (Compile)"];
            [alert setInformativeText:[NSString stringWithFormat:@"%@", errorInfo]];
            [alert runModal];
        }

        [script executeAndReturnError:&errorInfo];
        if (errorInfo) {
            NSLog(@"JXA Runtime error: %@", errorInfo);
            NSAlert *alert = [[NSAlert alloc] init];
            [alert setMessageText:@"UniMount Startup Error (Runtime)"];
            [alert setInformativeText:[NSString stringWithFormat:@"%@", errorInfo]];
            [alert runModal];
        }

        [app run];
    }
    return 0;
}
