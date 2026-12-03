package com.mcpscanner.checks.selection;

import burp.api.montoya.http.HttpMode;
import burp.api.montoya.http.RequestOptions;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.mcpscanner.testutil.ScriptedBurpHttp;
import com.mcpscanner.testutil.SendOnlyBurpHttp;

import java.util.List;

final class TargetHttp extends SendOnlyBurpHttp {

    private final ScriptedBurpHttp target;

    TargetHttp(SessionCredentialTarget target) {
        this.target = new ScriptedBurpHttp(target::respond);
    }

    @Override
    public HttpRequestResponse sendRequest(HttpRequest request, RequestOptions requestOptions) {
        return target.sendRequest(request, requestOptions);
    }

    @Override
    public HttpRequestResponse sendRequest(HttpRequest request) {
        return sendRequest(request, RequestOptions.requestOptions());
    }

    @Override
    public HttpRequestResponse sendRequest(HttpRequest request, HttpMode httpMode) {
        return sendRequest(request);
    }

    @Override
    public HttpRequestResponse sendRequest(HttpRequest request, HttpMode httpMode, String connectionId) {
        return sendRequest(request);
    }

    @Override
    public List<HttpRequestResponse> sendRequests(List<HttpRequest> requests) {
        return requests.stream().map(this::sendRequest).toList();
    }

    @Override
    public List<HttpRequestResponse> sendRequests(List<HttpRequest> requests, HttpMode httpMode) {
        return sendRequests(requests);
    }
}
