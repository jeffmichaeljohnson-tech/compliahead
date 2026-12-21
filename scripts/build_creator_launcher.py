"""Build local graphical starters without changing the user's desktop or installing software."""
from __future__ import annotations

import hashlib
from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile

MAC_APP = "Start CompliAhead.app/Contents/"
MAC_BIN = MAC_APP + "MacOS/CompliAhead"
PORTABLE = "Start CompliAhead.pyw"

# Compile a private temporary source for both architectures. The project path is
# passed as an argument to Python, never interpolated into a shell command.
_NATIVE = r'''
#import <Cocoa/Cocoa.h>
#import <CommonCrypto/CommonDigest.h>
#import <sys/stat.h>

static NSAlert *panel(NSString *title, NSString *message) {
    NSAlert *a = [[NSAlert alloc] init];
    a.messageText = title;
    a.informativeText = message;
    return a;
}

static NSTask *task(NSString *program, NSArray *args) {
    NSTask *t = [NSTask new];
    t.executableURL = [NSURL fileURLWithPath:program];
    t.arguments = args;
    t.standardOutput = [NSFileHandle fileHandleWithNullDevice];
    t.standardError = [NSFileHandle fileHandleWithNullDevice];
    return t;
}

static NSString *findPython(void) {
    for (NSString *p in @[@"/opt/homebrew/bin/python3", @"/usr/local/bin/python3",
                          @"/Library/Frameworks/Python.framework/Versions/Current/bin/python3"]) {
        if (![[NSFileManager defaultManager] isExecutableFileAtPath:p]) continue;
        NSTask *probe = task(p, @[@"-I",@"-B",@"-c",
            @"import sys,ensurepip,venv;sys.exit(sys.version_info < (3,11))"]);
        if (![probe launchAndReturnError:nil]) continue;
        [probe waitUntilExit];
        if (!probe.terminationStatus) return p;
    }
    return nil;
}

static NSData *checkedFile(NSString *path, NSString *expected, off_t limit) {
    struct stat st;
    if (lstat(path.fileSystemRepresentation, &st) || !S_ISREG(st.st_mode)
        || st.st_nlink != 1 || st.st_size > limit) return nil;
    NSData *data = [NSData dataWithContentsOfFile:path];
    if (!data || data.length != st.st_size) return nil;
    unsigned char hash[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(data.bytes, (CC_LONG)data.length, hash);
    NSMutableString *hex = [NSMutableString string];
    for (int i=0;i<CC_SHA256_DIGEST_LENGTH;i++) [hex appendFormat:@"%02x",hash[i]];
    return [hex isEqualToString:expected] ? data : nil;
}

static NSString *bundledPython(NSString *folder, NSString *digest) {
    NSString *manifest = [folder stringByAppendingPathComponent:@"runtime-files.json"];
    NSData *bytes = checkedFile(manifest, digest, 262144);
    if (!bytes) return nil;
    NSMutableDictionary *entries = [[NSJSONSerialization JSONObjectWithData:bytes options:0 error:nil] mutableCopy];
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *base = [folder stringByAppendingPathComponent:@"CompliAhead Python"];
    struct stat st;
    if (lstat(base.fileSystemRepresentation,&st) || !S_ISDIR(st.st_mode)) return nil;
    NSDirectoryEnumerator *tree = [fm enumeratorAtPath:base];
    for (NSString *name in tree) {
        @autoreleasepool {
            NSString *path = [base stringByAppendingPathComponent:name];
            if (lstat(path.fileSystemRepresentation,&st)) return nil;
            if (S_ISDIR(st.st_mode)) continue;
            if (!entries[name] || !checkedFile(path, entries[name], 67108864)) return nil;
            [entries removeObjectForKey:name];
        }
    }
    NSString *exe = [base stringByAppendingPathComponent:@"bin/python3.14"];
    if (!entries || entries.count || ![fm isExecutableFileAtPath:exe]) return nil;
    return exe;
}

int main(int argc, const char **argv) {
    @autoreleasepool {
        umask(0077);
        NSString *folder = [NSBundle mainBundle].bundlePath.stringByDeletingLastPathComponent;
        NSString *setup = [folder stringByAppendingPathComponent:@"setup_compliahead.py"];
        BOOL verified = checkedFile(setup, @"__SETUP_DIGEST__", 262144) != nil;
        NSString *digest = @"__BUNDLE_DIGEST__";
        NSString *python = verified ? (digest.length ? bundledPython(folder,digest) : findPython()) : nil;
        BOOL check = argc == 2 && strcmp(argv[1],"--check-kit")==0;
        BOOL sample = argc == 2 && strcmp(argv[1],"--demo")==0;
        if (check || sample) {
            if (!python) return 2;
            if (check) return 0;
            NSTask *run = task(python, @[@"-I",@"-B",setup,@"--demo"]);
            if (![run launchAndReturnError:nil]) return 2;
            [run waitUntilExit];
            return run.terminationStatus;
        }
        [NSApplication sharedApplication];
        [NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];
        [NSApp activateIgnoringOtherApps:YES];
        if (!verified || (digest.length && !python)) {
            [panel(@"Open the complete kit", @"Extract a trusted copy into a writable folder. Keep Start CompliAhead beside setup_compliahead.py.") runModal];
            return 2;
        }
        if (!python) {
            NSAlert *help = panel(@"Python 3.11 or later is needed", @"Install Python for macOS including pip, then open CompliAhead again.");
            [help addButtonWithTitle:@"Open Python downloads"];
            [help addButtonWithTitle:@"Cancel"];
            if ([help runModal] == NSAlertFirstButtonReturn)
                [NSWorkspace.sharedWorkspace openURL:[NSURL URLWithString:@"https://www.python.org/downloads/macos/"]];
            return 2;
        }
        NSAlert *start = panel(@"Start CompliAhead", @"Choose a project to open in your browser or try a launch with sample files. Before repair, close Studio and allow space for a backup in this kit.");
        for (NSString *s in @[@"Choose project…",@"Try demo",@"Repair installation",@"Cancel"]) [start addButtonWithTitle:s];
        NSInteger choice = [start runModal] - NSAlertFirstButtonReturn;
        if (choice < 0 || choice > 2) return 0;
        NSMutableArray *args = [NSMutableArray arrayWithObjects:@"-I",@"-B",setup,nil];
        if (choice == 0) {
            NSOpenPanel *picker = [NSOpenPanel openPanel];
            picker.canChooseDirectories = YES;
            picker.canChooseFiles = NO;
            picker.allowsMultipleSelection = NO;
            picker.prompt = @"Open Studio";
            picker.message = @"Choose a project folder separate from the CompliAhead kit.";
            if ([picker runModal] != NSModalResponseOK) return 0;
            [args addObjectsFromArray:@[@"--project",picker.URL.path]];
        } else [args addObject:choice == 1 ? @"--demo" : @"--repair"];
        NSTask *run = task(python,args);
        NSPipe *input = [NSPipe pipe];
        run.standardInput = input;
        NSAlert *progress = panel(choice == 0 ? @"CompliAhead Studio" : @"Setting up CompliAhead",
            choice == 0 ? @"Your browser will open when setup finishes. Keep this window open while using Studio." :
                @"Checking the local package. The first run can take a moment.");
        [progress addButtonWithTitle:choice == 0 ? @"Stop Studio" : @"Close when ready"];
        if (choice) progress.buttons.firstObject.enabled = NO;
        run.terminationHandler = ^(NSTask *t) {
            dispatch_async(dispatch_get_main_queue(), ^{
                if (NSApp.modalWindow == progress.window) [NSApp stopModal];
            });
        };
        if (![run launchAndReturnError:nil]) {
            [panel(@"Couldn’t start setup", @"Check Python and folder access.") runModal];
            return 2;
        }
        if (run.running) [progress runModal];
        [input.fileHandleForWriting closeFile];
        [run waitUntilExit];
        if (run.terminationStatus != 0) {
            [panel(@"Studio couldn’t finish setup", @"Check that the kit and project are separate writable folders and no other Studio is using port 8432. Try Repair installation or extract a fresh kit.") runModal];
            return 2;
        }
        if (choice) [panel(choice == 1 ? @"Demo complete" : @"Installation repaired",
            choice == 1 ? @"Two automatic credits matched manual edits without duplicate suggestions. After restart, the website could proceed. The video stayed on hold after access changed. Nothing was published." :
            @"Reopen CompliAhead and choose your project. A replaced installation stays in the kit’s .compliahead-recovery folder with a unique suffix.") runModal];
        return 0;
    }
}
'''

_PORTABLE = r'''"""Graphical starter for Python with Tk."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tkinter as tk
from tkinter import filedialog, messagebox

os.umask(0o077)
folder = Path(__file__).resolve().parent
script = folder / "setup_compliahead.py"
root = tk.Tk()
root.title("CompliAhead")
root.resizable(False, False)
message = tk.StringVar(value="Choose a project or try a demo with sample files.")
tk.Label(root, text="Start CompliAhead", font=("TkDefaultFont", 18, "bold")).pack(pady=(22, 4))
tk.Label(root, textvariable=message, wraplength=380, padx=24, pady=14).pack()
child = None

def close():
    if child and child.poll() is None:
        child.stdin.close()
        message.set("Waiting for setup or Studio to close…")
        return
    root.destroy()

def finish(action):
    if child.poll() is None:
        root.after(250, finish, action)
        return
    for button in buttons:
        button.configure(state="normal")
    if child.returncode:
        message.set("Check Python 3.11+, kit files, folder access and port 8432. Try repair or a fresh kit.")
    else:
        message.set({"--demo":"Demo complete. Two credits matched manual edits. The website could proceed while the video stayed on hold. Nothing was published.",
                     "--repair":"Installation repaired. A replaced runtime stays in .compliahead-recovery-* in the kit.", "--project":"Studio closed."}[action])

def start(action):
    global child
    try:
        if action == "--repair" and not messagebox.askokcancel("Repair installation",
                "Close Studio first. Repair keeps the old runtime in this kit and needs space for a second copy."):
            return
        if script.is_symlink() or hashlib.sha256(script.read_bytes()).hexdigest() != "__SETUP_DIGEST__":
            raise ValueError()
        args = [sys.executable, "-I", "-B", str(script), action]
        if action == "--project":
            path = filedialog.askdirectory(mustexist=True, title="Choose a project outside the kit")
            if not path:
                return
            args.append(path)
        child = subprocess.Popen(args, cwd=folder, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, ValueError):
        messagebox.showerror("CompliAhead", "Extract the complete kit and check your Python installation.")
        return
    for button in buttons:
        button.configure(state="disabled")
    message.set("Setting up locally. Keep this window open while Studio runs.")
    root.after(250, finish, action)

buttons = []
for name, arg in [("Choose project…","--project"), ("Try demo","--demo"), ("Repair installation","--repair")]:
    btn = tk.Button(root, text=name, command=lambda a=arg: start(a), width=30, pady=5)
    btn.pack(pady=4)
    buttons.append(btn)
tk.Button(root, text="Close", command=close).pack(pady=14)
root.protocol("WM_DELETE_WINDOW", close)
root.mainloop()
'''


def launcher_files(installer, version, icon, bundle_digest=""):
    digest = hashlib.sha256(installer).hexdigest()
    files = {} if bundle_digest else {PORTABLE: _PORTABLE.replace("__SETUP_DIGEST__", digest).encode()}
    if sys.platform != "darwin":
        return files
    with tempfile.TemporaryDirectory(prefix="creator-gui-") as tmp:
        app = Path(tmp).resolve() / MAC_APP
        (app / "MacOS").mkdir(parents=True)
        (app / "Resources").mkdir()
        binary = app / "MacOS/CompliAhead"
        (app / "Info.plist").write_bytes(plistlib.dumps(dict(
            CFBundleIdentifier="org.compliahead.creator", CFBundleExecutable="CompliAhead",
            CFBundleDisplayName="Start CompliAhead", CFBundleName="Start CompliAhead",
            CFBundleShortVersionString=version, CFBundleVersion=version, CFBundlePackageType="APPL",
            CFBundleIconFile="CompliAhead.icns", LSMinimumSystemVersion="12.0")))
        (app / "Resources/CompliAhead.icns").write_bytes(icon)
        source = app.parent.parent / "main.m"
        source.write_text(_NATIVE.replace("__SETUP_DIGEST__", digest).replace("__BUNDLE_DIGEST__", bundle_digest),
                          encoding="utf-8")
        extra = [] if bundle_digest else ["-arch", "x86_64"]
        subprocess.run(["/usr/bin/clang", str(source), "-arch", "arm64", *extra,
                        "-mmacosx-version-min=12.0", "-O2", "-fobjc-arc", "-framework", "Cocoa",
                        "-o", str(binary)],
                       check=True, capture_output=True, timeout=90)
        for args in (["--force", "--sign", "-", "--timestamp=none"], ["--verify", "--strict"]):
            subprocess.run(["/usr/bin/codesign", *args, str(app.parent)], capture_output=True, check=True, timeout=60)
        for path in app.rglob("*"):
            if path.is_symlink():
                raise ValueError("Unexpected link in launcher")
            if path.is_file():
                files[path.relative_to(app.parent.parent).as_posix()] = path.read_bytes()
    return files
