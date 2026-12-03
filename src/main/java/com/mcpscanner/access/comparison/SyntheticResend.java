package com.mcpscanner.access.comparison;

import com.mcpscanner.checks.api.Principal;
import com.mcpscanner.checks.api.crossidentity.OperationReply;
import com.mcpscanner.checks.api.crossidentity.OperationSeed;

interface SyntheticResend {

    OperationReply resend(Principal principal, OperationSeed seed);
}
