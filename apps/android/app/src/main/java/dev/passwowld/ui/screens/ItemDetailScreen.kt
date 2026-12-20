package dev.passwowld.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.Card
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import dev.passwowld.core.CustomFieldKind
import dev.passwowld.core.Item
import dev.passwowld.core.ItemKind
import dev.passwowld.core.TotpCode
import dev.passwowld.core.TotpConfig
import kotlinx.coroutines.delay

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ItemDetailScreen(
    item: Item,
    onBack: () -> Unit,
    onCopy: (label: String, value: String, sensitive: Boolean) -> Unit,
    onGenerateTotp: (TotpConfig) -> TotpCode?,
) {
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(item.title) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                    }
                },
            )
        },
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            when (val kind = item.kind) {
                is ItemKind.Login -> {
                    kind.username?.takeIf { it.isNotBlank() }?.let {
                        DetailField("Username", it, sensitive = false, onCopy = onCopy)
                    }
                    kind.email?.takeIf { it.isNotBlank() }?.let {
                        DetailField("Email", it, sensitive = false, onCopy = onCopy)
                    }
                    kind.password?.takeIf { it.isNotBlank() }?.let {
                        DetailField("Password", it, sensitive = true, onCopy = onCopy)
                    }
                    kind.totp?.let { totpConfig ->
                        TotpCard(
                            config = totpConfig,
                            onGenerateTotp = onGenerateTotp,
                            onCopy = onCopy,
                        )
                    }
                    if (kind.urls.isNotEmpty()) {
                        kind.urls.forEachIndexed { idx, entry ->
                            DetailField(
                                label = "URL ${idx + 1} (${entry.matchMode.name.lowercase()})",
                                value = entry.uri,
                                sensitive = false,
                                onCopy = onCopy,
                            )
                        }
                    }
                    if (kind.passkeys.isNotEmpty()) {
                        Text(
                            text = "Passkeys: ${kind.passkeys.size}",
                            style = MaterialTheme.typography.bodyMedium,
                        )
                    }
                }

                is ItemKind.SecureNote -> {
                    DetailField("Note", kind.bodyMarkdown, sensitive = true, onCopy = onCopy)
                }

                is ItemKind.Card -> {
                    kind.cardholderName?.let { DetailField("Cardholder", it, false, onCopy) }
                    kind.number?.let { DetailField("Card Number", it, true, onCopy) }
                    if (kind.expMonth != null && kind.expYear != null) {
                        DetailField("Expiry", "%02d/%d".format(kind.expMonth, kind.expYear), false, onCopy)
                    }
                    kind.cvv?.let { DetailField("CVV", it, true, onCopy) }
                    kind.brand?.let { DetailField("Brand", it, false, onCopy) }
                    kind.pin?.let { DetailField("PIN", it, true, onCopy) }
                }

                is ItemKind.Identity -> {
                    kind.fullName?.let { DetailField("Full Name", it, false, onCopy) }
                    kind.email?.let { DetailField("Email", it, false, onCopy) }
                    kind.phone?.let { DetailField("Phone", it, false, onCopy) }
                    kind.company?.let { DetailField("Company", it, false, onCopy) }
                    kind.birthDate?.let { DetailField("Birth Date", it, true, onCopy) }
                    kind.addressLine1?.let { DetailField("Address 1", it, false, onCopy) }
                    kind.addressLine2?.let { DetailField("Address 2", it, false, onCopy) }
                    kind.city?.let { DetailField("City", it, false, onCopy) }
                    kind.state?.let { DetailField("State", it, false, onCopy) }
                    kind.postalCode?.let { DetailField("Postal Code", it, false, onCopy) }
                    kind.country?.let { DetailField("Country", it, false, onCopy) }
                    kind.passportNumber?.let { DetailField("Passport", it, true, onCopy) }
                    kind.licenseNumber?.let { DetailField("License", it, true, onCopy) }
                }

                is ItemKind.SshKey -> {
                    DetailField("Public Key", kind.publicKey, false, onCopy)
                    kind.fingerprint?.let { DetailField("Fingerprint", it, false, onCopy) }
                    DetailField("Private Key", kind.privateKeyPem, true, onCopy)
                    kind.passphrase?.let { DetailField("Passphrase", it, true, onCopy) }
                }

                is ItemKind.ApiCredential -> {
                    kind.service?.let { DetailField("Service", it, false, onCopy) }
                    DetailField("API Key", kind.key, true, onCopy)
                    kind.secret?.let { DetailField("API Secret", it, true, onCopy) }
                    kind.endpoint?.let { DetailField("Endpoint", it, false, onCopy) }
                }
            }

            if (item.customFields.isNotEmpty()) {
                Spacer(modifier = Modifier.height(4.dp))
                Text("Custom Fields", style = MaterialTheme.typography.titleSmall)
                item.customFields.forEach { field ->
                    DetailField(
                        label = field.label,
                        value = field.value,
                        sensitive = field.kind == CustomFieldKind.HIDDEN || field.kind == CustomFieldKind.TOTP,
                        onCopy = onCopy,
                    )
                }
            }

            item.notes?.takeIf { it.isNotBlank() }?.let {
                DetailField("Notes", it, sensitive = false, onCopy = onCopy)
            }
        }
    }
}

@Composable
private fun DetailField(
    label: String,
    value: String,
    sensitive: Boolean,
    onCopy: (label: String, value: String, sensitive: Boolean) -> Unit,
) {
    var revealed by remember(value) { mutableStateOf(!sensitive) }
    Card(modifier = Modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(12.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = label,
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = if (revealed) value else "••••••••••••",
                    style = MaterialTheme.typography.bodyLarge.copy(
                        fontFamily = if (sensitive) FontFamily.Monospace else FontFamily.Default,
                    ),
                )
            }
            if (sensitive) {
                IconButton(onClick = { revealed = !revealed }) {
                    Icon(
                        imageVector = if (revealed) Icons.Filled.VisibilityOff else Icons.Filled.Visibility,
                        contentDescription = if (revealed) "Hide" else "Reveal",
                    )
                }
            }
            IconButton(onClick = { onCopy(label, value, sensitive) }) {
                Icon(Icons.Filled.ContentCopy, contentDescription = "Copy $label")
            }
        }
    }
}

@Composable
private fun TotpCard(
    config: TotpConfig,
    onGenerateTotp: (TotpConfig) -> TotpCode?,
    onCopy: (label: String, value: String, sensitive: Boolean) -> Unit,
) {
    var totp by remember(config) { mutableStateOf(onGenerateTotp(config)) }

    LaunchedEffect(config) {
        while (true) {
            totp = onGenerateTotp(config)
            delay(1000L)
        }
    }

    val current = totp ?: return
    val progress = if (current.period > 0) {
        current.remainingSeconds.toFloat() / current.period.toFloat()
    } else {
        0f
    }

    Card(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(12.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "One-Time Password (${current.remainingSeconds}s)",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Text(
                        text = current.code,
                        style = MaterialTheme.typography.headlineMedium.copy(
                            fontFamily = FontFamily.Monospace,
                        ),
                        color = MaterialTheme.colorScheme.secondary,
                    )
                }
                IconButton(onClick = { onCopy("TOTP", current.code, true) }) {
                    Icon(Icons.Filled.ContentCopy, contentDescription = "Copy TOTP")
                }
            }
            Spacer(modifier = Modifier.height(6.dp))
            LinearProgressIndicator(
                progress = { progress.coerceIn(0f, 1f) },
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }
}
