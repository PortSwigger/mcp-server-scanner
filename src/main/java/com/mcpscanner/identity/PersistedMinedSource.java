package com.mcpscanner.identity;

import com.fasterxml.jackson.annotation.JsonInclude;

import java.util.Optional;

@JsonInclude(JsonInclude.Include.NON_NULL)
record PersistedMinedSource(String operation, String fieldPath, Integer pass, SentValue sent) {

    static PersistedMinedSource from(MinedSource source) {
        return new PersistedMinedSource(source.operation(), source.fieldPath(),
                source.pass().map(MinedPass::number).orElse(null),
                source.pass().flatMap(MinedPass::sent).orElse(null));
    }

    MinedSource toSource() {
        return new MinedSource(operation, fieldPath,
                Optional.ofNullable(pass).map(number -> new MinedPass(number, Optional.ofNullable(sent))));
    }
}
