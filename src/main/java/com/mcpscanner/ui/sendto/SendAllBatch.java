package com.mcpscanner.ui.sendto;

import com.mcpscanner.ui.widgets.Plurals;

import java.util.List;

public record SendAllBatch(String noun, List<SendToRequest> requests) {

    public SendAllBatch {
        requests = List.copyOf(requests);
    }

    public int count() {
        return requests.size();
    }

    public String counted() {
        return Plurals.count(count(), noun);
    }
}
