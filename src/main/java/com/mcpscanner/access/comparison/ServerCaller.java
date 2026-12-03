package com.mcpscanner.access.comparison;

import burp.api.montoya.http.HttpService;
import com.mcpscanner.checks.api.crossidentity.OperationSeed;

record ServerCaller(String host, int port, boolean secure, FailOpenCaller caller) {

    static ServerCaller of(OperationSeed seed, FailOpenCaller caller) {
        HttpService service = seed.request().httpService();
        return new ServerCaller(service.host(), service.port(), service.secure(), caller);
    }
}
