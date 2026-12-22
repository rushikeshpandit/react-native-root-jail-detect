// Pure helpers used by native_security.cpp. They have no Android dependencies so they can be
// unit-tested on the host (see android/src/test/cpp/scan_utils_test.cpp).
#pragma once

#include <cstdint>
#include <cstdlib>
#include <string>

namespace rjd {

/**
 * Whether a character is an ASCII letter. Anything else (digits, '-', '.', '_', '/') separates
 * words.
 */
inline bool isAsciiLetter(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

/**
 * Tests for `word` as a whole word: not preceded or followed by a letter. `frida` matches
 * `frida-agent` and `re.frida.server` but not `blackfriday` or `libfriday`.
 *
 * @param text Text to search.
 * @param word Word to find (case-sensitive).
 * @return `true` if a bounded occurrence exists.
 */
inline bool containsWord(const std::string &text, const std::string &word) {
    for (size_t pos = text.find(word); pos != std::string::npos; pos = text.find(word, pos + 1)) {
        const bool startOk = pos == 0 || !isAsciiLetter(text[pos - 1]);
        const size_t end = pos + word.size();
        const bool endOk = end >= text.size() || !isAsciiLetter(text[end]);
        if (startOk && endOk) return true;
    }
    return false;
}

/**
 * Extracts the file name from one `/proc/self/maps` line: the text after the last '/', or the
 * last whitespace-separated field for entries without a path (for example `[anon:...]`).
 *
 * @param line A single maps line.
 * @return The file name part.
 */
inline std::string mapsFileName(const std::string &line) {
    size_t slash = line.rfind('/');
    if (slash != std::string::npos) return line.substr(slash + 1);
    size_t space = line.find_last_of(" \t");
    return space == std::string::npos ? line : line.substr(space + 1);
}

/**
 * Whether a file or mapping name belongs to Frida. Only the name is examined, never the
 * directory, so an app whose package or path contains "friday" is not flagged.
 *
 * @param name File name, for example `frida-agent-64.so`.
 * @return `true` for `frida-agent`, `frida-gadget`, `frida-server`, `gum-js-loop`, `linjector`
 *     or the whole word `frida`.
 */
inline bool isFridaFileName(const std::string &name) {
    static const char *const kMarkers[] = {
        "frida-agent", "frida-gadget", "frida-server", "gum-js-loop", "linjector",
    };
    for (const char *marker : kMarkers) {
        if (name.find(marker) != std::string::npos) return true;
    }
    return containsWord(name, "frida");
}

// Thread names such as "gmain" never appear in maps (only in /proc/self/task/<tid>/comm) and
// would false-positive on any GLib library path, so they are intentionally not markers.
/**
 * Tests text from `/proc/self/maps` for Frida, line by line, looking only at each line's file
 * name. The match is case-sensitive.
 *
 * @param text One or more maps lines.
 * @return `true` if a line's file name is a Frida name (see `isFridaFileName`).
 */
inline bool containsFridaMarker(const std::string &text) {
    size_t start = 0;
    while (start <= text.size()) {
        size_t nl = text.find('\n', start);
        size_t end = nl == std::string::npos ? text.size() : nl;
        if (end > start && isFridaFileName(mapsFileName(text.substr(start, end - start)))) {
            return true;
        }
        if (nl == std::string::npos) break;
        start = nl + 1;
    }
    return false;
}

/**
 * Feeds `/proc/self/maps` to `containsFridaMarker` in arbitrary chunks (as returned by raw
 * `read` calls) while still testing whole lines. A line longer than `kMaxLine` keeps only its
 * tail, which holds the file name.
 */
class MapsLineScanner {
public:
    static constexpr size_t kMaxLine = 8192;

    /**
     * Adds a chunk and tests every line it completes.
     *
     * @return `true` if a completed line is a Frida mapping.
     */
    bool feed(const char *data, size_t size) {
        pending_.append(data, size);
        size_t start = 0;
        for (size_t nl = pending_.find('\n'); nl != std::string::npos;
             nl = pending_.find('\n', start)) {
            if (containsFridaMarker(pending_.substr(start, nl - start))) {
                pending_.clear();
                return true;
            }
            start = nl + 1;
        }
        pending_.erase(0, start);
        if (pending_.size() > kMaxLine) pending_.erase(0, pending_.size() - kMaxLine);
        return false;
    }

    /**
     * Tests the final line when the input does not end with a newline.
     *
     * @return `true` if it is a Frida mapping.
     */
    bool finish() {
        const bool found = !pending_.empty() && containsFridaMarker(pending_);
        pending_.clear();
        return found;
    }

private:
    std::string pending_;
};

// Parses a "TracerPid:\t<n>" line. Returns -1 if the line is not a TracerPid line or the value
// is not a number.
/**
 * Parses one line of `/proc/self/status`.
 *
 * @param line A single line, for example `TracerPid:\t0`.
 * @return The pid, or -1 if the line is not a `TracerPid:` line or the value is not numeric.
 */
inline int parseTracerPid(const std::string &line) {
    static const std::string key = "TracerPid:";
    if (line.compare(0, key.size(), key) != 0) return -1;
    const char *start = line.c_str() + key.size();
    char *end = nullptr;
    long value = std::strtol(start, &end, 10);
    if (end == start) return -1;
    return static_cast<int>(value);
}

// True if an arm64 instruction looks like an inline-hook trampoline written over a function
// prologue: an unconditional B, or LDR X16/X17 (literal) used for absolute jumps.
/**
 * Recognises the instructions hooking engines write over a function prologue.
 *
 * @param insn First arm64 instruction word of the function.
 * @return `true` for an unconditional `B` or for `LDR X16/X17, <literal>`; `false` for
 *     everything else (including `BL`).
 */
inline bool isArm64HookPrologue(uint32_t insn) {
    if ((insn & 0xFC000000u) == 0x14000000u) return true;  // B <imm26>
    if ((insn & 0xFF000000u) == 0x58000000u &&
        ((insn & 0x1Fu) == 16u || (insn & 0x1Fu) == 17u)) {
        return true;  // LDR X16/X17, <literal>
    }
    return false;
}

}  // namespace rjd
