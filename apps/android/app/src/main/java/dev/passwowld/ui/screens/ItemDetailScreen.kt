package dev.passwowld.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Language
import androidx.compose.material.icons.filled.Star
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.passwowld.core.CustomFieldKind
import dev.passwowld.core.Item
import dev.passwowld.core.ItemKind
import dev.passwowld.core.PasskeyCredential
import dev.passwowld.core.TotpCode
import dev.passwowld.core.TotpConfig
import dev.passwowld.core.VaultMetadata
import dev.passwowld.ui.theme.PasswowldColors
import kotlinx.coroutines.delay

private data class DetailFieldSpec(
    val label: String,
    val value: String,
    val sensitive: Boolean = false,
)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ItemDetailScreen(
    item: Item,
    vault: VaultMetadata? = null,
    onBack: () -> Unit,
    onCopy: (label: String, value: String, sensitive: Boolean) -> Unit,
    onGenerateTotp: (TotpConfig) -> TotpCode?,
) {
    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            Column {
                TopAppBar(
                    title = {
                        Column {
                            Text(
                                text = item.title,
                                style = MaterialTheme.typography.titleLarge,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            if (vault != null) {
                                Text(
                                    text = vault.name,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                        }
                    },
                    navigationIcon = {
                        IconButton(onClick = onBack) {
                            Icon(
                                imageVector = Icons.AutoMirrored.Filled.ArrowBack,
                                contentDescription = "Back",
                            )
                        }
                    },
                    actions = {
                        if (item.favorite) {
                            Icon(
                                imageVector = Icons.Filled.Star,
                                contentDescription = "Favorite item",
                                tint = PasswowldColors.WarnAmber,
                                modifier = Modifier
                                    .padding(end = 16.dp)
                                    .size(18.dp),
                            )
                        }
                    },
                    colors = TopAppBarDefaults.topAppBarColors(
                        containerColor = MaterialTheme.colorScheme.surface,
                        titleContentColor = MaterialTheme.colorScheme.onSurface,
                        navigationIconContentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                    ),
                )
                HorizontalDivider(color = MaterialTheme.colorScheme.outline)
            }
        },
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 16.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            when (val kind = item.kind) {
                is ItemKind.Login -> {
                    val credentialFields = buildList {
                        kind.username?.takeIf { it.isNotBlank() }?.let {
                            add(DetailFieldSpec("Username", it))
                        }
                        kind.email?.takeIf { it.isNotBlank() }?.let {
                            add(DetailFieldSpec("Email", it))
                        }
                        kind.password?.takeIf { it.isNotBlank() }?.let {
                            add(DetailFieldSpec("Password", it, sensitive = true))
                        }
                    }
                    if (credentialFields.isNotEmpty()) {
                        GroupedFieldsSection(
                            title = "CREDENTIALS",
                            fields = credentialFields,
                            onCopy = onCopy,
                        )
                    }

                    kind.totp?.let { totpConfig ->
                        TotpSection(
                            config = totpConfig,
                            onGenerateTotp = onGenerateTotp,
                            onCopy = onCopy,
                        )
                    }

                    if (kind.urls.isNotEmpty() || kind.passkeys.isNotEmpty()) {
                        val subtleDivider = if (isSystemInDarkTheme()) {
                            PasswowldColors.DividerSubtleDark
                        } else {
                            PasswowldColors.DividerSubtle
                        }
                        DetailSection(title = "WEBSITES & PASSKEYS") {
                            kind.urls.forEachIndexed { idx, entry ->
                                if (idx > 0) {
                                    HorizontalDivider(
                                        modifier = Modifier.padding(horizontal = 16.dp),
                                        color = subtleDivider,
                                    )
                                }
                                WebsiteFieldRow(
                                    label = "Website ${idx + 1}",
                                    uri = entry.uri,
                                    onCopy = onCopy,
                                )
                            }
                            kind.passkeys.forEachIndexed { idx, passkey ->
                                if (idx > 0 || kind.urls.isNotEmpty()) {
                                    HorizontalDivider(
                                        modifier = Modifier.padding(horizontal = 16.dp),
                                        color = subtleDivider,
                                    )
                                }
                                PasskeyFieldRow(passkey = passkey)
                            }
                        }
                    }
                }

                is ItemKind.SecureNote -> {
                    GroupedFieldsSection(
                        title = "SECURE NOTE",
                        fields = listOf(DetailFieldSpec("Note", kind.bodyMarkdown, sensitive = true)),
                        onCopy = onCopy,
                    )
                }

                is ItemKind.Card -> {
                    val cardFields = buildList {
                        kind.cardholderName?.takeIf { it.isNotBlank() }?.let {
                            add(DetailFieldSpec("Cardholder", it))
                        }
                        kind.number?.takeIf { it.isNotBlank() }?.let {
                            add(DetailFieldSpec("Card Number", it, sensitive = true))
                        }
                        if (kind.expMonth != null && kind.expYear != null) {
                            add(DetailFieldSpec("Expiry", "%02d/%d".format(kind.expMonth, kind.expYear)))
                        }
                        kind.cvv?.takeIf { it.isNotBlank() }?.let {
                            add(DetailFieldSpec("CVV", it, sensitive = true))
                        }
                        kind.brand?.takeIf { it.isNotBlank() }?.let {
                            add(DetailFieldSpec("Brand", it))
                        }
                        kind.pin?.takeIf { it.isNotBlank() }?.let {
                            add(DetailFieldSpec("PIN", it, sensitive = true))
                        }
                    }
                    if (cardFields.isNotEmpty()) {
                        GroupedFieldsSection(
                            title = "CARD DETAILS",
                            fields = cardFields,
                            onCopy = onCopy,
                        )
                    }
                }

                is ItemKind.Identity -> {
                    val identityFields = buildList {
                        kind.fullName?.takeIf { it.isNotBlank() }?.let { add(DetailFieldSpec("Full Name", it)) }
                        kind.email?.takeIf { it.isNotBlank() }?.let { add(DetailFieldSpec("Email", it)) }
                        kind.phone?.takeIf { it.isNotBlank() }?.let { add(DetailFieldSpec("Phone", it)) }
                        kind.company?.takeIf { it.isNotBlank() }?.let { add(DetailFieldSpec("Company", it)) }
                        kind.birthDate?.takeIf { it.isNotBlank() }?.let {
                            add(DetailFieldSpec("Birth Date", it, sensitive = true))
                        }
                    }
                    if (identityFields.isNotEmpty()) {
                        GroupedFieldsSection(
                            title = "PERSONAL INFO",
                            fields = identityFields,
                            onCopy = onCopy,
                        )
                    }

                    val addressFields = buildList {
                        kind.addressLine1?.takeIf { it.isNotBlank() }?.let { add(DetailFieldSpec("Address 1", it)) }
                        kind.addressLine2?.takeIf { it.isNotBlank() }?.let { add(DetailFieldSpec("Address 2", it)) }
                        kind.city?.takeIf { it.isNotBlank() }?.let { add(DetailFieldSpec("City", it)) }
                        kind.state?.takeIf { it.isNotBlank() }?.let { add(DetailFieldSpec("State", it)) }
                        kind.postalCode?.takeIf { it.isNotBlank() }?.let { add(DetailFieldSpec("Postal Code", it)) }
                        kind.country?.takeIf { it.isNotBlank() }?.let { add(DetailFieldSpec("Country", it)) }
                    }
                    if (addressFields.isNotEmpty()) {
                        GroupedFieldsSection(
                            title = "ADDRESS",
                            fields = addressFields,
                            onCopy = onCopy,
                        )
                    }

                    val documentFields = buildList {
                        kind.passportNumber?.takeIf { it.isNotBlank() }?.let {
                            add(DetailFieldSpec("Passport", it, sensitive = true))
                        }
                        kind.licenseNumber?.takeIf { it.isNotBlank() }?.let {
                            add(DetailFieldSpec("License", it, sensitive = true))
                        }
                    }
                    if (documentFields.isNotEmpty()) {
                        GroupedFieldsSection(
                            title = "DOCUMENTS",
                            fields = documentFields,
                            onCopy = onCopy,
                        )
                    }
                }

                is ItemKind.SshKey -> {
                    val sshFields = buildList {
                        add(DetailFieldSpec("Public Key", kind.publicKey))
                        kind.fingerprint?.takeIf { it.isNotBlank() }?.let {
                            add(DetailFieldSpec("Fingerprint", it))
                        }
                        add(DetailFieldSpec("Private Key", kind.privateKeyPem, sensitive = true))
                        kind.passphrase?.takeIf { it.isNotBlank() }?.let {
                            add(DetailFieldSpec("Passphrase", it, sensitive = true))
                        }
                    }
                    GroupedFieldsSection(
                        title = "SSH KEY",
                        fields = sshFields,
                        onCopy = onCopy,
                    )
                }

                is ItemKind.ApiCredential -> {
                    val apiFields = buildList {
                        kind.service?.takeIf { it.isNotBlank() }?.let { add(DetailFieldSpec("Service", it)) }
                        add(DetailFieldSpec("API Key", kind.key, sensitive = true))
                        kind.secret?.takeIf { it.isNotBlank() }?.let {
                            add(DetailFieldSpec("API Secret", it, sensitive = true))
                        }
                        kind.endpoint?.takeIf { it.isNotBlank() }?.let { add(DetailFieldSpec("Endpoint", it)) }
                    }
                    GroupedFieldsSection(
                        title = "API CREDENTIAL",
                        fields = apiFields,
                        onCopy = onCopy,
                    )
                }
            }

            if (item.customFields.isNotEmpty()) {
                GroupedFieldsSection(
                    title = "CUSTOM FIELDS",
                    fields = item.customFields.map { field ->
                        DetailFieldSpec(
                            label = field.label,
                            value = field.value,
                            sensitive = field.kind == CustomFieldKind.HIDDEN || field.kind == CustomFieldKind.TOTP,
                        )
                    },
                    onCopy = onCopy,
                )
            }

            item.notes?.takeIf { it.isNotBlank() }?.let { notes ->
                GroupedFieldsSection(
                    title = "NOTES",
                    fields = listOf(DetailFieldSpec("Notes", notes, sensitive = true)),
                    onCopy = onCopy,
                )
            }

            Spacer(modifier = Modifier.height(16.dp))
        }
    }
}

@Composable
private fun DetailSection(
    title: String,
    content: @Composable ColumnScope.() -> Unit,
) {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(
            text = title,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(horizontal = 4.dp),
        )
        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(14.dp),
            color = MaterialTheme.colorScheme.surface,
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
            tonalElevation = 0.dp,
        ) {
            Column(
                modifier = Modifier.fillMaxWidth(),
                content = content,
            )
        }
    }
}

@Composable
private fun GroupedFieldsSection(
    title: String,
    fields: List<DetailFieldSpec>,
    onCopy: (label: String, value: String, sensitive: Boolean) -> Unit,
) {
    val subtleDivider = if (isSystemInDarkTheme()) {
        PasswowldColors.DividerSubtleDark
    } else {
        PasswowldColors.DividerSubtle
    }
    DetailSection(title = title) {
        fields.forEachIndexed { idx, field ->
            if (idx > 0) {
                HorizontalDivider(
                    modifier = Modifier.padding(horizontal = 16.dp),
                    color = subtleDivider,
                )
            }
            GroupedFieldRow(
                label = field.label,
                value = field.value,
                sensitive = field.sensitive,
                onCopy = onCopy,
            )
        }
    }
}

@Composable
private fun GroupedFieldRow(
    label: String,
    value: String,
    sensitive: Boolean,
    onCopy: (label: String, value: String, sensitive: Boolean) -> Unit,
) {
    var revealed by remember(value) { mutableStateOf(!sensitive) }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(start = 16.dp, end = 6.dp, top = 12.dp, bottom = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(modifier = Modifier.height(3.dp))
            Text(
                text = if (revealed) value else "••••••••••••",
                style = MaterialTheme.typography.bodyLarge.copy(
                    fontFamily = if (sensitive) FontFamily.Monospace else FontFamily.SansSerif,
                ),
                color = MaterialTheme.colorScheme.onSurface,
            )
        }
        if (sensitive) {
            IconButton(onClick = { revealed = !revealed }) {
                Icon(
                    imageVector = if (revealed) Icons.Filled.VisibilityOff else Icons.Filled.Visibility,
                    contentDescription = if (revealed) "Hide" else "Reveal",
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.size(19.dp),
                )
            }
        }
        IconButton(onClick = { onCopy(label, value, sensitive) }) {
            Icon(
                imageVector = Icons.Filled.ContentCopy,
                contentDescription = "Copy $label",
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.size(18.dp),
            )
        }
    }
}

@Composable
private fun WebsiteFieldRow(
    label: String,
    uri: String,
    onCopy: (label: String, value: String, sensitive: Boolean) -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(start = 16.dp, end = 6.dp, top = 12.dp, bottom = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Icon(
            imageVector = Icons.Filled.Language,
            contentDescription = null,
            tint = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.size(18.dp),
        )
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(modifier = Modifier.height(2.dp))
            Text(
                text = uri,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.primary,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
        }
        IconButton(onClick = { onCopy(label, uri, false) }) {
            Icon(
                imageVector = Icons.Filled.ContentCopy,
                contentDescription = "Copy $label",
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.size(18.dp),
            )
        }
    }
}

@Composable
private fun PasskeyFieldRow(
    passkey: PasskeyCredential,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Icon(
            imageVector = Icons.Filled.Key,
            contentDescription = null,
            tint = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.size(18.dp),
        )
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = passkey.rpName?.takeIf { it.isNotBlank() } ?: passkey.rpId,
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.Medium,
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                text = passkey.userName?.takeIf { it.isNotBlank() } ?: passkey.rpId,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
        Text(
            text = "Passkey",
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

/**
 * Dedicated Level-2 TOTP card (`#F4F8FF` surface, `#D8E4FF` border in light mode) —
 * never nested inside another bordered card (`SPEC/DESIGN_SYSTEM.md` §7.3).
 */
@Composable
private fun TotpSection(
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
    val isDark = isSystemInDarkTheme()
    val totpSurface = if (isDark) PasswowldColors.TotpSurfaceDark else PasswowldColors.TotpSurface
    val totpBorder = if (isDark) PasswowldColors.TotpBorderDark else PasswowldColors.TotpBorder
    val progress = if (current.period > 0) {
        current.remainingSeconds.toFloat() / current.period.toFloat()
    } else {
        0f
    }
    val expiringSoon = current.remainingSeconds <= 5
    val accentColor = if (expiringSoon) {
        MaterialTheme.colorScheme.error
    } else {
        MaterialTheme.colorScheme.primary
    }

    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(
            text = "ONE-TIME PASSWORD",
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(horizontal = 4.dp),
        )
        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(14.dp),
            color = totpSurface,
            border = BorderStroke(1.dp, totpBorder),
            tonalElevation = 0.dp,
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(start = 16.dp, end = 6.dp, top = 14.dp, bottom = 14.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = current.code,
                            style = MaterialTheme.typography.headlineMedium.copy(
                                fontFamily = FontFamily.Monospace,
                                fontFeatureSettings = "tnum",
                                fontWeight = FontWeight.Medium,
                                fontSize = 26.sp,
                                letterSpacing = 2.5.sp,
                            ),
                            color = accentColor,
                        )
                        Spacer(modifier = Modifier.height(2.dp))
                        Text(
                            text = "Refreshes in ${current.remainingSeconds}s",
                            style = MaterialTheme.typography.labelMedium.copy(
                                fontFamily = FontFamily.Monospace,
                                fontFeatureSettings = "tnum",
                            ),
                            color = if (expiringSoon) {
                                MaterialTheme.colorScheme.error
                            } else {
                                MaterialTheme.colorScheme.onSurfaceVariant
                            },
                        )
                    }
                    IconButton(onClick = { onCopy("TOTP", current.code, true) }) {
                        Icon(
                            imageVector = Icons.Filled.ContentCopy,
                            contentDescription = "Copy TOTP",
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.size(18.dp),
                        )
                    }
                }
                Spacer(modifier = Modifier.height(10.dp))
                LinearProgressIndicator(
                    progress = { progress.coerceIn(0f, 1f) },
                    color = accentColor,
                    trackColor = totpBorder,
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(end = 10.dp)
                        .height(3.dp)
                        .clip(CircleShape),
                )
            }
        }
    }
}
