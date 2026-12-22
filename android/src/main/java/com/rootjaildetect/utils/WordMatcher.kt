package com.rootjaildetect.utils

/**
 * Whole-word matching for detection keywords, so that `frida` does not match `blackfriday` and
 * `magisk` does not match `magiskfan`. Any character that is not a letter separates words, so
 * `frida-server`, `re.frida.server` and `magisk64` still match.
 */
object WordMatcher {
    /**
     * Tests `text` for any of `words` as a whole word, ignoring case.
     *
     * @param text Text to search, for example a process command line.
     * @param words Words to look for.
     * @return `true` if one occurs with no letter directly before or after it.
     */
    fun containsAnyWord(
        text: String,
        words: Collection<String>,
    ): Boolean = words.any { containsWord(text, it) }

    /**
     * Tests `text` for `word` as a whole word, ignoring case.
     *
     * @param text Text to search.
     * @param word Word to look for.
     * @return `true` if it occurs with no letter directly before or after it.
     */
    fun containsWord(
        text: String,
        word: String,
    ): Boolean {
        var index = text.indexOf(word, ignoreCase = true)
        while (index >= 0) {
            val end = index + word.length
            val startOk = index == 0 || !text[index - 1].isLetter()
            val endOk = end >= text.length || !text[end].isLetter()
            if (startOk && endOk) return true
            index = text.indexOf(word, index + 1, ignoreCase = true)
        }
        return false
    }
}
