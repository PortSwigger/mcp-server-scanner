package com.mcpscanner.cvetargets.burp;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;

final class BurpHeap {

    private BurpHeap() {
    }

    static long liveByteArrays(long pid) throws IOException, InterruptedException {
        Process jcmd = new ProcessBuilder("jcmd", Long.toString(pid), "GC.class_histogram")
                .redirectErrorStream(true).start();
        String histogram = new String(jcmd.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        jcmd.waitFor(60, TimeUnit.SECONDS);
        return histogram.lines().filter(line -> line.contains(" [B ")).findFirst()
                .map(line -> Long.parseLong(line.trim().split("\\s+")[2]))
                .orElseThrow(() -> new IllegalStateException("no byte[] row in Burp's heap histogram"));
    }
}
