package com.mcpscanner.access.comparison;

import java.util.Optional;

record FailOpenTrial(FailOpenCaller caller, Optional<Finding> finding) {
}
