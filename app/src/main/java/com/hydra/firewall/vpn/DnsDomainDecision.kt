package com.hydra.firewall.vpn

import android.content.Context

/** Domain policy shared by the IPv4 and IPv6 DNS paths, so a fix cannot land in only one. */
internal object DnsDomainDecision {
    data class Result(val customAction: CustomDomainRuleStore.Action?, val blocked: Boolean)

    fun evaluate(
        context: Context,
        ruleEngine: RuleEngine,
        uid: Int,
        packageName: String?,
        queryName: String?,
        threatMatched: Boolean
    ): Result {
        val scopedAllow = queryName != null && !threatMatched &&
            ConnectionExceptionStore.isDomainAllowed(context, uid, queryName, packageName)
        val custom = if (scopedAllow) {
            CustomDomainRuleStore.Action.ALLOW
        } else {
            queryName?.let { CustomDomainRuleStore.decision(context, it) }
        }
        val listed = custom == null && DomainBlockStore.enabled && DomainBlockStore.isBlocked(queryName ?: "")
        val bypass = ruleEngine.shouldBypassOptionalDomainFilter(uid, packageName)
        val blocked = DomainEnforcementPolicy.shouldBlockDns(
            threatMatched = threatMatched,
            customRuleBlocks = custom?.let { it == CustomDomainRuleStore.Action.BLOCK },
            publicBlocklisted = listed,
            bypassOptionalBlocklist = bypass
        )
        if (queryName != null && listed && bypass && !threatMatched) {
            DiagnosticLogger.logServiceEvent(
                "DOMAIN COMPAT BYPASS DNS name=$queryName uid=$uid pkg=${packageName ?: "unknown"} reason=ESSENTIAL"
            )
        }
        return Result(custom, blocked)
    }
}
