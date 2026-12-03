package com.mcpscanner.http;

import burp.api.montoya.http.Http;

import java.util.Objects;
import java.util.Optional;

public final class ScanQueueBypass {

    public static final ScanQueueBypass NONE = new ScanQueueBypass(Optional.empty(), ReceivedExchanges.NONE);

    private final Optional<Http> unqueued;
    private final ReceivedExchanges receivedExchanges;

    private ScanQueueBypass(Optional<Http> unqueued, ReceivedExchanges receivedExchanges) {
        this.unqueued = unqueued;
        this.receivedExchanges = receivedExchanges;
    }

    public static ScanQueueBypass through(Http unqueued) {
        return through(unqueued, ReceivedExchanges.NONE);
    }

    public static ScanQueueBypass through(Http unqueued, ReceivedExchanges receivedExchanges) {
        return new ScanQueueBypass(Optional.of(Objects.requireNonNull(unqueued)),
                Objects.requireNonNull(receivedExchanges));
    }

    public static Http alreadyOffScanQueue(Http http) {
        return http instanceof OffScanQueueHttp ? http : new OffScanQueueHttp(http);
    }

    public Http around(Http scan) {
        if (scan instanceof OffScanQueueHttp) {
            return scan;
        }
        return unqueued.<Http>map(outside -> new ScanQueueBypassingHttp(handingOver(scan), outside)).orElse(scan);
    }

    private Http handingOver(Http scan) {
        return new HandingOverHttp(scan, receivedExchanges);
    }
}
