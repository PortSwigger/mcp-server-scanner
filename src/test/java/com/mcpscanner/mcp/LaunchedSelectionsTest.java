package com.mcpscanner.mcp;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class LaunchedSelectionsTest {

    private static final String LIST = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{}}";
    private static final String READ = call(2, "read_note", "{\"id\":\"n-1\"}");
    private static final String READ_WITH_ADDED_FIELD = call(3, "read_note", "{\"id\":\"n-1\",\"limit\":1}");
    private static final String WRITE = call(4, "update_email", "{\"email\":\"a@b.test\"}");

    private final LaunchedSelections selections = new LaunchedSelections();

    @Test
    void everyBegunScanTellsWhoeverWatchesLaunchesAndRememberingASelectionDoesNot() {
        java.util.concurrent.atomic.AtomicInteger launches = new java.util.concurrent.atomic.AtomicInteger();
        selections.whenLaunched(launches::incrementAndGet);

        selections.beginScan();
        selections.remember(List.of(LIST));
        selections.beginScan();
        selections.remember(List.of(READ));

        assertThat(launches).hasValue(2);
    }

    @Test
    void aSeedSeesTheFirstCallOfEveryToolItsScanLaunched() {
        selections.remember(List.of(LIST, READ, READ_WITH_ADDED_FIELD, WRITE));

        assertThat(selections.toolCallsScannedWith(LIST))
                .extracting(ScannedToolCall::name, call -> call.arguments().toString())
                .containsExactly(org.assertj.core.groups.Tuple.tuple("read_note", "{\"id\":\"n-1\"}"),
                        org.assertj.core.groups.Tuple.tuple("update_email", "{\"email\":\"a@b.test\"}"));
    }

    @Test
    void aSeedSeesEveryRequestItsScanLaunched() {
        selections.remember(List.of(LIST, READ, WRITE));

        assertThat(selections.requestsScannedWith(WRITE)).containsExactly(LIST, READ, WRITE);
    }

    @Test
    void aSeedNoScanLaunchedSeesNoSelection() {
        selections.remember(List.of(LIST, READ));

        assertThat(selections.toolCallsScannedWith(WRITE)).isEmpty();
        assertThat(selections.toolCallsScannedWith(null)).isEmpty();
    }

    @Test
    void aRequestWithoutABodyIsSkipped() {
        selections.remember(java.util.Arrays.asList(null, READ));

        assertThat(selections.toolCallsScannedWith(READ)).extracting(ScannedToolCall::name).containsExactly("read_note");
    }

    @Test
    void aScanWithoutToolCallsSelectsNoTool() {
        selections.remember(List.of(LIST));

        assertThat(selections.toolCallsScannedWith(LIST)).isEmpty();
    }

    @Test
    void anEndedScanForgetsItsSelectionButNotALaterScanOfTheSameBody() {
        Runnable first = selections.remember(List.of(LIST, READ));
        Runnable second = selections.remember(List.of(LIST, WRITE));

        first.run();

        assertThat(selections.toolCallsScannedWith(LIST)).extracting(ScannedToolCall::name)
                .containsExactly("update_email");
        second.run();
        assertThat(selections.toolCallsScannedWith(LIST)).isEmpty();
    }

    @Test
    void unreadableOrNamelessBodiesAreNotToolCalls() {
        assertThat(ScannedToolCall.in("not json")).isEmpty();
        assertThat(ScannedToolCall.in("{\"method\":\"tools/call\",\"params\":{}}")).isEmpty();
        assertThat(ScannedToolCall.in("{\"method\":\"tools/call\",\"params\":{\"name\":\"t\"}}"))
                .hasValueSatisfying(call -> assertThat(call.arguments().isEmpty()).isTrue());
    }

    private static String call(int id, String tool, String arguments) {
        return "{\"jsonrpc\":\"2.0\",\"id\":" + id + ",\"method\":\"tools/call\",\"params\":{\"name\":\"" + tool
                + "\",\"arguments\":" + arguments + "}}";
    }
}
