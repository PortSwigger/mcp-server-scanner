package com.mcpscanner.mcp;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class NameTokensTest {

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "getAndDELETEUser|get and delete user",
            "get_note|get note",
            "APIKey|api key",
            "get2delete|get 2 delete",
            "noteV2Read|note v 2 read",
            "list-users.v1|list users v 1",
            "get notes|get notes",
            "XMLHttpRequest|xml http request"})
    void splitsOnSeparatorsCaseChangesCaseRunsAndDigits(String name, String tokens) {
        assertThat(NameTokens.of(name)).isEqualTo(List.of(tokens.split(" ")));
    }
}
