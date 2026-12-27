package com.hydra.firewall

import android.content.Context
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import com.hydra.firewall.vpn.AppCompatibilityController
import com.hydra.firewall.vpn.AppCompatibilityMode
import com.hydra.firewall.vpn.AppCompatibilityPolicyStore
import com.hydra.firewall.vpn.AppNames
import com.hydra.firewall.vpn.CustomDomainRuleStore
import com.hydra.firewall.vpn.EssentialAppsStore
import com.hydra.firewall.vpn.IpBlockStore
import com.hydra.firewall.vpn.RuleStore

private class OpenException(val title: String, val detail: String, val remove: () -> Unit)

/** Everything that relaxes protection, except the connection exceptions listed below it. */
private fun openExceptions(context: Context, english: Boolean): List<OpenException> {
    val list = mutableListOf<OpenException>()
    AppCompatibilityPolicyStore.snapshotModes()
        .filterValues { it != AppCompatibilityMode.NORMAL }
        .forEach { (pkg, mode) ->
            val detail = when (mode) {
                AppCompatibilityMode.EXCLUDED -> if (english) "Outside the firewall" else "Fuera del firewall"
                AppCompatibilityMode.ESSENTIAL -> if (english) "Essential: skips filters" else "Esencial: saltea filtros"
                else -> if (english) "Custom protection profile" else "Perfil de protección personalizado"
            }
            list += OpenException(AppNames.label(-1, pkg), detail) { AppCompatibilityController.setModeAndRestart(context, pkg, AppCompatibilityMode.NORMAL) }
        }
    val essential = EssentialAppsStore(context)
    essential.userEssentialUids().forEach { uid ->
        list += OpenException(AppNames.label(uid), if (english) "Essential: skips filters" else "Esencial: saltea filtros") {
            essential.setUserEssential(uid, false)
        }
    }
    val rules = RuleStore(context)
    rules.temporaryRuleUids().forEach { uid ->
        list += OpenException(AppNames.label(uid), if (english) "Temporary rule" else "Regla temporal") {
            rules.clearTemporaryRule(uid)
        }
    }
    val ips = IpBlockStore(context)
    ips.allowedEntries().forEach { (uid, ip) ->
        val app = if (uid < 0) (if (english) "Unidentified app" else "App no identificada") else AppNames.label(uid)
        list += OpenException(ip, (if (english) "Allowed IP · " else "IP permitida · ") + app) {
            ips.removeAllowedForUid(uid, ip)
        }
    }
    CustomDomainRuleStore.snapshot(context)
        .filter { it.action == CustomDomainRuleStore.Action.ALLOW }
        .forEach { rule ->
            list += OpenException(rule.domain, if (english) "Allowed domain" else "Dominio permitido") {
                CustomDomainRuleStore.remove(context, rule.domain)
            }
        }
    return list
}

@Composable
fun ActiveExceptionsPanel(context: Context, english: Boolean, version: Int, onChanged: () -> Unit) {
    var entries by remember(version, english) { mutableStateOf(openExceptions(context, english)) }

    Column(Modifier.fillMaxWidth()) {
        if (entries.isEmpty()) {
            Text(
                if (english) "Nothing is relaxing protection." else "No hay nada que afloje la protección.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
        entries.forEach { entry ->
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f), verticalArrangement = Arrangement.Center) {
                    Text(entry.title, style = MaterialTheme.typography.bodyMedium)
                    Text(
                        entry.detail,
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                TextButton(onClick = {
                    entry.remove()
                    entries = openExceptions(context, english)
                    onChanged()
                }) { Text(if (english) "Remove" else "Quitar") }
            }
            HorizontalDivider()
        }
    }
}
