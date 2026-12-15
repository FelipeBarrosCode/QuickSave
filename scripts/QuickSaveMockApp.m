// SPDX-License-Identifier: GPL-3.0-only
// A real macOS executable fixture. It never reads or changes user application data.
#import <Cocoa/Cocoa.h>

int main(void) {
    @autoreleasepool {
        NSApplication *app = [NSApplication sharedApplication];
        [app setActivationPolicy:NSApplicationActivationPolicyRegular];
        NSWindow *window = [[NSWindow alloc]
            initWithContentRect:NSMakeRect(0, 0, 520, 180)
            styleMask:(NSWindowStyleMaskTitled | NSWindowStyleMaskClosable |
                       NSWindowStyleMaskMiniaturizable)
            backing:NSBackingStoreBuffered defer:NO];
        window.title = @"QuickSave Mock App";
        NSTextField *label = [NSTextField wrappingLabelWithString:
            @"Synthetic upload/download fixture\n\n"
             "Settings, saved data and nested files are inside Contents/Resources.\n"
             "This app does not access real application data.\n\n"
             "Quit with Command-Q before testing backup or restore."];
        label.frame = NSMakeRect(20, 20, 480, 140);
        [window.contentView addSubview:label];
        NSMenu *menu = [[NSMenu alloc] init];
        NSMenuItem *item = [[NSMenuItem alloc] init];
        [menu addItem:item];
        NSMenu *applicationMenu = [[NSMenu alloc] init];
        [applicationMenu addItemWithTitle:@"Quit QuickSave Mock App"
                                  action:@selector(terminate:) keyEquivalent:@"q"];
        item.submenu = applicationMenu;
        app.mainMenu = menu;
        [window center];
        [window makeKeyAndOrderFront:nil];
        [app activateIgnoringOtherApps:YES];
        [app run];
    }
    return 0;
}
