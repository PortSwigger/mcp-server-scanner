package com.mcpscanner.performance;

import java.util.List;

final class AdversarialReplyText {

    private static final List<String> RUNS = List.of("/", ".", "\\", "%2e", "%2F", "%5c", " ", "\t", "\n", "\r\n ",
            "0", "1.", "-", "--a", "a", "A_", "Time", ":", "\":", "\\\"", "<", "&", "'", "=", "?", "[", "x=", "/a",
            "root:", "root:x:0:0", "[core]", "not ", "denied ", "error ", "•");

    private AdversarialReplyText() {}

    static String ofLength(int length) {
        StringBuilder text = new StringBuilder(length + 16);
        int perRun = length / RUNS.size();
        for (String unit : RUNS) {
            int start = text.length();
            while (text.length() - start < perRun) {
                text.append(unit);
            }
        }
        return text.toString();
    }
}
