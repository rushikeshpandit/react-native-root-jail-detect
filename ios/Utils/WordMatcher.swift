import Foundation

/// Whole-word matching for detection keywords, so `frida` does not match `blackfriday`. Any
/// character that is not a letter separates words, so `frida-agent` and `re.frida.server` still
/// match.
enum WordMatcher {

  /// Tests `text` for `word` as a whole word, ignoring case.
  ///
  /// - Parameters:
  ///   - text: Text to search.
  ///   - word: Word to look for.
  /// - Returns: `true` if it occurs with no letter directly before or after it.
  static func containsWord(_ text: String, _ word: String) -> Bool {
    var searchStart = text.startIndex
    while let range = text.range(of: word, options: .caseInsensitive, range: searchStart..<text.endIndex) {
      let startOk = range.lowerBound == text.startIndex
        || !text[text.index(before: range.lowerBound)].isLetter
      let endOk = range.upperBound == text.endIndex || !text[range.upperBound].isLetter
      if startOk && endOk { return true }
      searchStart = text.index(after: range.lowerBound)
    }
    return false
  }

  /// Returns the last path component of an image path.
  ///
  /// - Parameter path: For example `/usr/lib/frida/frida-agent.dylib`.
  /// - Returns: The file name, for example `frida-agent.dylib`.
  static func fileName(of path: String) -> String {
    guard let slash = path.lastIndex(of: "/") else { return path }
    return String(path[path.index(after: slash)...])
  }
}
