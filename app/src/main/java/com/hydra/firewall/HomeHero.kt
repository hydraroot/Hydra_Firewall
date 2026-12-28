package com.hydra.firewall

import android.content.Context
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.hydra.firewall.security.ProtectionStatus
import com.hydra.firewall.ui.theme.HydraCard
import com.hydra.firewall.vpn.AppNames
import com.hydra.firewall.vpn.NetworkKind

private val Amber = Color(0xFFD98E1F)

/** Big "am I protected?" answer at the top of Home. */
@Composable
internal fun HomeHero(
    english: Boolean,
    protection: ProtectionStatus.Snapshot,
    isOn: Boolean,
    network: NetworkKind,
    roaming: Boolean,
    onToggleVpn: (Boolean) -> Unit
) {
    val level = if (isOn) protection.level else ProtectionStatus.Level.OFF
    val color = when (level) {
        ProtectionStatus.Level.ACTIVE -> MaterialTheme.colorScheme.primary
        ProtectionStatus.Level.PARTIAL -> Amber
        ProtectionStatus.Level.OFF -> MaterialTheme.colorScheme.error
    }
    Column(
        Modifier.fillMaxWidth().padding(vertical = 12.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Box(Modifier.size(112.dp).border(8.dp, color, CircleShape), contentAlignment = Alignment.Center) {
            Text(if (level == ProtectionStatus.Level.ACTIVE) "✓" else "!", color = color, fontSize = 44.sp, fontWeight = FontWeight.Bold)
        }
        Text(
            when (level) {
                ProtectionStatus.Level.ACTIVE -> if (english) "Protected" else "Protegido"
                ProtectionStatus.Level.PARTIAL -> if (english) "Partial protection" else "Protección parcial"
                ProtectionStatus.Level.OFF -> if (english) "Not protected" else "Sin protección"
            },
            style = MaterialTheme.typography.headlineSmall,
            fontWeight = FontWeight.Bold
        )
        Text(
            if (isOn) "${network.displayName}${if (roaming) " • Roaming" else ""}"
            else if (english) "Traffic is not filtered" else "Tráfico sin filtrar",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Button(onClick = { onToggleVpn(!isOn) }) {
            Text(if (isOn) (if (english) "TURN OFF" else "APAGAR") else (if (english) "TURN ON" else "ENCENDER"))
        }
    }
}

@Composable
internal fun HomeFixCards(
    english: Boolean,
    protection: ProtectionStatus.Snapshot,
    onLockdown: () -> Unit,
    onSettings: () -> Unit,
    onSecurity: () -> Unit
) {
    protection.warnings.forEach { warning ->
        val (text, action) = when (warning) {
            ProtectionStatus.Warning.NO_LOCKDOWN ->
                (if (english) "Block without VPN is off in Android" else "El bloqueo sin VPN está apagado en Android") to onLockdown
            ProtectionStatus.Warning.EXCLUDED_APPS ->
                (if (english) "Some apps are outside the firewall" else "Hay apps fuera del firewall") to onSecurity
            ProtectionStatus.Warning.SECURE_DNS_OFF ->
                (if (english) "Encrypted DNS is off" else "El DNS cifrado está apagado") to onSecurity
            ProtectionStatus.Warning.BLOCKLIST_OFF ->
                (if (english) "Ad and tracker blocking is off" else "El bloqueo de anuncios está apagado") to onSecurity
            ProtectionStatus.Warning.THREATS_OFF ->
                (if (english) "Threat blocking is off" else "El bloqueo de amenazas está apagado") to onSecurity
        }
        HydraCard(Modifier.fillMaxWidth().padding(top = 6.dp)) {
            Row(Modifier.fillMaxWidth().padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
                Text("⚠ $text", Modifier.weight(1f), color = Amber, style = MaterialTheme.typography.bodyMedium)
                TextButton(onClick = action) { Text(if (english) "Fix" else "Arreglar") }
            }
        }
    }
}

@Composable
internal fun HomeLinkCard(title: String, detail: String, onClick: () -> Unit) {
    HydraCard(Modifier.fillMaxWidth().clickable(onClick = onClick)) {
        Row(Modifier.fillMaxWidth().padding(14.dp), verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(title, fontWeight = FontWeight.SemiBold)
                Text(detail, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            Text("›", fontSize = 20.sp, color = MaterialTheme.colorScheme.primary)
        }
    }
}

/** Security tab header: every exception in one place. */
@Composable
internal fun SecurityExceptionsCard(context: Context, english: Boolean, version: Int, onChanged: () -> Unit) {
    var open by remember { mutableStateOf(false) }
    HydraCard(Modifier.fillMaxWidth().padding(horizontal = 10.dp, vertical = 6.dp)) {
        Column(Modifier.fillMaxWidth().padding(12.dp)) {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Text(if (english) "Active exceptions" else "Excepciones activas", Modifier.weight(1f), fontWeight = FontWeight.SemiBold)
                TextButton(onClick = { open = !open }) {
                    Text(if (open) (if (english) "Close" else "Cerrar") else (if (english) "Review" else "Revisar"))
                }
            }
            if (open) {
                Column(Modifier.heightIn(max = 360.dp).verticalScroll(rememberScrollState())) {
                    ActiveExceptionsPanel(context, english, version, onChanged)
                    Spacer(Modifier.height(10.dp))
                    ConnectionExceptionsPanel(context, english, version, onChanged)
                }
            }
        }
    }
}

internal fun friendlyApp(uid: Int, packageName: String?, english: Boolean): String =
    if (uid < 0 && packageName.isNullOrBlank()) {
        if (english) "Unidentified app" else "App no identificada"
    } else {
        AppNames.label(uid, packageName)
    }

private val ROUTER_DNS = Regex("""^(192\.168\.|10\.|172\.(1[6-9]|2\d|3[01])\.)[\d.]+:53$""")

internal fun friendlyDestination(domain: String?, destination: String, english: Boolean): String =
    if (ROUTER_DNS.matches(destination)) {
        if (english) "Your router's DNS" else "DNS de tu router"
    } else {
        domain ?: destination
    }
