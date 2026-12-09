package com.mcpscanner.checks.catalog.oauthtokenaudience;

import java.util.function.Supplier;

record TokenSourceCandidate(String label, Supplier<Step<ForeignTokenSource>> source) {
}
