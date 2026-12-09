package com.mcpscanner.checks.catalog.oauthtokenaudience;

sealed interface Judgement permits TokenVerdict, AcceptedForeignToken {
}
