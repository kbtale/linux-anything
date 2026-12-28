#import <AppKit/AppKit.h>
#import <Carbon/Carbon.h>

@interface NotesWindow : NSWindow
@property(nonatomic, strong) NSTextView *editor;
@property(nonatomic, copy) NSString *mode;
@property(nonatomic, copy) NSString *file;
@end

@implementation NotesWindow

- (void)openNotes:(id)sender {
    NSString *contents;
    if ([self.mode isEqualToString:@"--stream"]) {
        NSFileHandle *reader = [NSFileHandle fileHandleForReadingAtPath:self.file];
        contents = [[NSString alloc] initWithData:reader.readDataToEndOfFile encoding:NSUTF8StringEncoding];
        [reader closeFile];
    } else {
        contents = [NSString stringWithContentsOfFile:self.file encoding:NSUTF8StringEncoding error:NULL];
    }
    if (!contents) {
        self.title = @"Read failed";
        return;
    }
    if ([self.mode isEqualToString:@"--truncate"] && contents.length > 4) {
        contents = [contents substringToIndex:4];
    }
    self.editor.string = contents;
    [self makeFirstResponder:self.editor];
    self.editor.selectedRange = NSMakeRange(0, 0);
}

- (void)saveNotes:(id)sender {
    if ([self.mode isEqualToString:@"--forget"]) return;
    if ([self.mode isEqualToString:@"--stream"]) {
        NSFileHandle *writer = [NSFileHandle fileHandleForWritingAtPath:self.file];
        if (!writer) {
            self.title = @"Write failed";
            return;
        }
        [writer truncateFileAtOffset:0];
        [writer writeData:[self.editor.string dataUsingEncoding:NSUTF8StringEncoding]];
        [writer closeFile];
    } else if (![self.editor.string writeToFile:self.file atomically:YES encoding:NSUTF8StringEncoding error:NULL]) {
        self.title = @"Write failed";
    }
}

- (void)sendEvent:(NSEvent *)event {
    if (event.type == NSEventTypeKeyDown) {
        switch (event.keyCode) {
            case kVK_F2: [self openNotes:nil]; return;
            case kVK_F4: [self saveNotes:nil]; return;
            case kVK_End:
                self.editor.selectedRange = NSMakeRange(self.editor.string.length, 0);
                return;
        }
    }
    [super sendEvent:event];
}

- (void)addButton:(NSString *)title x:(CGFloat)x action:(SEL)action {
    NSButton *button = [NSButton buttonWithTitle:title target:self action:action];
    button.frame = NSMakeRect(x, 14, 92, 32);
    [self.contentView addSubview:button];
}

- (void)prepare {
    self.title = @"Local Notes";
    if ([self.mode isEqualToString:@"--tint"]) self.backgroundColor = NSColor.redColor;
    self.releasedWhenClosed = NO;
    self.file = [NSFileManager.defaultManager.currentDirectoryPath stringByAppendingPathComponent:@"notes.txt"];
    NSRect area = NSMakeRect(18, 60, 444, 70);
    if ([self.mode isEqualToString:@"--password"]) {
        NSSecureTextField *field = [[NSSecureTextField alloc] initWithFrame:area];
        [field setAccessibilityLabel:@"Document"];
        [self.contentView addSubview:field];
    } else {
        self.editor = [[NSTextView alloc] initWithFrame:area];
        self.editor.richText = NO;
        self.editor.automaticQuoteSubstitutionEnabled = NO;
        self.editor.automaticDashSubstitutionEnabled = NO;
        self.editor.automaticSpellingCorrectionEnabled = NO;
        self.editor.font = [NSFont systemFontOfSize:16];
        [self.editor setAccessibilityLabel:@"Document"];
        [self.editor setAccessibilityIdentifier:@"document"];
        [self.contentView addSubview:self.editor];
        self.initialFirstResponder = self.editor;
    }
    [self addButton:@"Open" x:12 action:@selector(openNotes:)];
    [self addButton:@"Save" x:110 action:@selector(saveNotes:)];
    if ([self.mode isEqualToString:@"--duplicate"]) {
        [self addButton:@"Open" x:210 action:@selector(openNotes:)];
    }
    [self center];
    [self makeKeyAndOrderFront:nil];
}

@end

@interface NotesApp : NSObject <NSApplicationDelegate>
@property(nonatomic, strong) NotesWindow *window;
@end

@implementation NotesApp

- (void)applicationDidFinishLaunching:(NSNotification *)notification {
    self.window = [[NotesWindow alloc] initWithContentRect:NSMakeRect(0, 0, 480, 150)
        styleMask:NSWindowStyleMaskTitled | NSWindowStyleMaskClosable
        backing:NSBackingStoreBuffered defer:NO];
    self.window.mode = NSProcessInfo.processInfo.arguments.count > 1 ? NSProcessInfo.processInfo.arguments[1] : @"";
    [self.window prepare];
    [NSApp activateIgnoringOtherApps:YES];
}

- (BOOL)applicationShouldTerminateAfterLastWindowClosed:(NSApplication *)sender {
    return YES;
}

@end

int main(void) {
    @autoreleasepool {
        NSApplication *app = [NSApplication sharedApplication];
        [app setActivationPolicy:NSApplicationActivationPolicyRegular];
        __attribute__((objc_precise_lifetime)) NotesApp *delegate = [NotesApp new];
        app.delegate = delegate;
        [app run];
    }
    return 0;
}
