// Host-side unit tests for scan_utils.h. Run with: yarn test:native
#include <cstdio>
#include <cstdlib>
#include <string>

#include "../../main/java/com/rootjaildetect/native/scan_utils.h"

static int failures = 0;
#define CHECK(cond)                                                      \
    do {                                                                 \
        if (!(cond)) {                                                   \
            std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond);  \
            failures++;                                                  \
        }                                                                \
    } while (0)

int main() {
    using namespace rjd;

    // containsFridaMarker: positive
    CHECK(containsFridaMarker("7f00-7f10 r-xp /data/local/tmp/re.frida.server/frida-agent-64.so"));
    CHECK(containsFridaMarker("7f00 rw-p [anon:gum-js-loop]"));
    CHECK(containsFridaMarker("/data/local/tmp/linjector.so"));
    CHECK(containsFridaMarker("multi\nline\nfrida-gadget.so\n"));
    // negative
    CHECK(!containsFridaMarker(""));
    CHECK(!containsFridaMarker("7f00-7f10 r-xp /system/lib64/libc.so"));
    CHECK(!containsFridaMarker("/usr/lib/libgmain-glib.so"));  // GLib thread name, not Frida
    CHECK(!containsFridaMarker("FRIDA"));                      // case-sensitive on purpose

    // containsFridaMarker: an app whose name contains "friday" is not Frida (B3)
    CHECK(!containsFridaMarker("7f00-7f10 r--p 00000000 fd:05 123 /data/app/~~Q==/com.blackfriday.shop-X==/base.apk"));
    CHECK(!containsFridaMarker("7f00-7f10 r-xp 00000000 fd:05 123 /data/app/~~Q==/com.blackfriday.shop-X==/lib/arm64/libapp.so"));
    CHECK(!containsFridaMarker("7f00-7f10 r-xp 00000000 fd:05 123 /data/app/x/lib/arm64/libfriday.so"));
    CHECK(!containsFridaMarker("7f00-7f10 r-xp 00000000 fd:05 123 /data/local/tmp/frida/libc.so"));  // only the file name counts
    // a gadget embedded in a repackaged app is still found
    CHECK(containsFridaMarker("7f00-7f10 r-xp 00000000 fd:05 123 /data/app/x/lib/arm64/libfrida-gadget.so"));
    CHECK(containsFridaMarker("7f00-7f10 r-xp 00000000 fd:05 123 /data/local/tmp/frida-agent-64.so (deleted)"));
    CHECK(containsFridaMarker("/data/local/tmp/frida"));

    // MapsLineScanner: markers split across reads are found, line by line
    {
        MapsLineScanner s;
        CHECK(!s.feed("7f00 r-xp /data/local/tmp/fri", 29));
        CHECK(s.feed("da-agent-64.so\n7f01 r-xp /system/lib64/libc.so\n", 47));
    }
    {
        MapsLineScanner s;  // "friday" app split across reads stays clean
        const std::string a = "7f00 r--p /data/app/com.blackfri";
        const std::string b = "day.shop/base.apk\n7f01 r-xp /system/lib64/libc.so\n";
        CHECK(!s.feed(a.data(), a.size()));
        CHECK(!s.feed(b.data(), b.size()));
        CHECK(!s.finish());
    }
    {
        MapsLineScanner s;  // last line without a trailing newline is checked by finish()
        const std::string a = "7f00 r-xp /data/local/tmp/linjector.so";
        CHECK(!s.feed(a.data(), a.size()));
        CHECK(s.finish());
    }
    {
        MapsLineScanner s;  // an over-long line is bounded and does not crash
        const std::string junk(20000, 'a');
        CHECK(!s.feed(junk.data(), junk.size()));
        CHECK(!s.finish());
    }

    // parseTracerPid: positive
    CHECK(parseTracerPid("TracerPid:\t0") == 0);
    CHECK(parseTracerPid("TracerPid:\t1234") == 1234);
    CHECK(parseTracerPid("TracerPid:   42") == 42);
    // negative
    CHECK(parseTracerPid("Name:\tapp") == -1);
    CHECK(parseTracerPid("TracerPid:") == -1);
    CHECK(parseTracerPid("TracerPid:\tabc") == -1);
    CHECK(parseTracerPid("") == -1);
    CHECK(parseTracerPid("  TracerPid:\t5") == -1);

    // isArm64HookPrologue: positive
    CHECK(isArm64HookPrologue(0x14000010u));  // B +0x40
    CHECK(isArm64HookPrologue(0x17FFFFFFu));  // B -4
    CHECK(isArm64HookPrologue(0x58000050u));  // LDR X16, #8
    CHECK(isArm64HookPrologue(0x58000051u));  // LDR X17, #8
    // negative
    CHECK(!isArm64HookPrologue(0xD503201Fu));  // NOP
    CHECK(!isArm64HookPrologue(0xD65F03C0u));  // RET
    CHECK(!isArm64HookPrologue(0x94000010u));  // BL (call, not a prologue patch)
    CHECK(!isArm64HookPrologue(0x58000040u));  // LDR X0 (not x16/x17)
    CHECK(!isArm64HookPrologue(0xA9BF7BFDu));  // STP x29,x30,[sp,#-16]!
    CHECK(!isArm64HookPrologue(0u));

    if (failures == 0) std::printf("native tests passed\n");
    return failures == 0 ? 0 : 1;
}
