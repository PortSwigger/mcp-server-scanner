package com.mcpscanner.http;

public final class CancelledScanSend extends RuntimeException {

    CancelledScanSend() {
        super("the scan was cancelled, so this probe was not sent", null, false, false);
    }
}
