package com.mcpscanner.ui.sendto;

import burp.api.montoya.http.message.requests.HttpRequest;

import java.util.function.BiConsumer;

public interface SendToDestination {

    String name();

    void send(HttpRequest request, String title);

    boolean keepsEveryItem();

    static SendToDestination of(String name, BiConsumer<HttpRequest, String> sender) {
        return create(name, sender, true);
    }

    static SendToDestination singleSlot(String name, BiConsumer<HttpRequest, String> sender) {
        return create(name, sender, false);
    }

    private static SendToDestination create(String name, BiConsumer<HttpRequest, String> sender,
                                            boolean keepsEveryItem) {
        return new SendToDestination() {
            @Override
            public String name() {
                return name;
            }

            @Override
            public void send(HttpRequest request, String title) {
                sender.accept(request, title);
            }

            @Override
            public boolean keepsEveryItem() {
                return keepsEveryItem;
            }
        };
    }
}
