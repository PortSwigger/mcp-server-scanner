package com.mcpscanner.checks.catalog.oauthtokenaudience;

interface ForeignTokenSource {

    Step<ForeignToken> obtainToken();

    String releaseAndDescribe();
}
