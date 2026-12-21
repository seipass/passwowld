package dev.passwowld.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Slider
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import dev.passwowld.core.GeneratedSecret
import dev.passwowld.core.PassphraseOptions
import dev.passwowld.core.PasswordOptions
import dev.passwowld.core.StrengthTier
import dev.passwowld.ui.components.PasswowldOwlIcon
import dev.passwowld.ui.theme.PasswowldColors

@Composable
fun GeneratorTabTopBar() {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        color = MaterialTheme.colorScheme.surface,
    ) {
        Column(modifier = Modifier.statusBarsPadding()) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(60.dp)
                    .padding(horizontal = 16.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                PasswowldOwlIcon(modifier = Modifier.size(24.dp))
                Text(
                    text = "Generator",
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface,
                )
            }
            HorizontalDivider(color = MaterialTheme.colorScheme.outline)
        }
    }
}

@Composable
fun GeneratorTabContent(
    generated: GeneratedSecret?,
    onGeneratePassword: (PasswordOptions) -> Unit,
    onGeneratePassphrase: (PassphraseOptions) -> Unit,
    onCopy: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 16.dp),
    ) {
        GeneratorPanel(
            generated = generated,
            onGeneratePassword = onGeneratePassword,
            onGeneratePassphrase = onGeneratePassphrase,
            onCopy = onCopy,
            showHeader = false,
            wrapControlsInCard = true,
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun GeneratorSheet(
    generated: GeneratedSecret?,
    onGeneratePassword: (PasswordOptions) -> Unit,
    onGeneratePassphrase: (PassphraseOptions) -> Unit,
    onCopy: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    ModalBottomSheet(
        onDismissRequest = onDismiss,
        containerColor = MaterialTheme.colorScheme.surface,
        shape = RoundedCornerShape(topStart = 24.dp, topEnd = 24.dp),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 20.dp, vertical = 8.dp),
        ) {
            GeneratorPanel(
                generated = generated,
                onGeneratePassword = onGeneratePassword,
                onGeneratePassphrase = onGeneratePassphrase,
                onCopy = onCopy,
                showHeader = true,
                wrapControlsInCard = false,
            )
            Spacer(modifier = Modifier.height(16.dp))
        }
    }
}

@Composable
private fun GeneratorPanel(
    generated: GeneratedSecret?,
    onGeneratePassword: (PasswordOptions) -> Unit,
    onGeneratePassphrase: (PassphraseOptions) -> Unit,
    onCopy: (String) -> Unit,
    showHeader: Boolean,
    wrapControlsInCard: Boolean,
) {
    var modePassphrase by remember { mutableStateOf(false) }
    var length by remember { mutableFloatStateOf(20f) }
    var wordCount by remember { mutableFloatStateOf(5f) }
    var includeSymbols by remember { mutableStateOf(true) }
    var includeDigits by remember { mutableStateOf(true) }

    Column(
        modifier = Modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        if (showHeader) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                PasswowldOwlIcon(modifier = Modifier.size(24.dp))
                Text(
                    text = "Password Generator",
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface,
                )
            }
        }

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilterChip(
                selected = !modePassphrase,
                shape = CircleShape,
                onClick = {
                    modePassphrase = false
                    onGeneratePassword(
                        PasswordOptions(
                            length = length.toInt(),
                            symbols = includeSymbols,
                            digits = includeDigits,
                        ),
                    )
                },
                label = { Text("Random") },
            )
            FilterChip(
                selected = modePassphrase,
                shape = CircleShape,
                onClick = {
                    modePassphrase = true
                    onGeneratePassphrase(PassphraseOptions(wordCount = wordCount.toInt()))
                },
                label = { Text("Passphrase") },
            )
        }

        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(16.dp),
            colors = CardDefaults.cardColors(
                containerColor = MaterialTheme.colorScheme.surfaceVariant,
            ),
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(14.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = generated?.secret.orEmpty(),
                        style = MaterialTheme.typography.bodyLarge.copy(
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.Medium,
                        ),
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    generated?.entropy?.let { entropy ->
                        Spacer(modifier = Modifier.height(8.dp))
                        val (pillBg, pillText) = when (entropy.tier) {
                            StrengthTier.VERY_STRONG,
                            StrengthTier.STRONG,
                            -> MaterialTheme.colorScheme.tertiaryContainer to MaterialTheme.colorScheme.tertiary

                            StrengthTier.FAIR -> PasswowldColors.WarnAmberBg to PasswowldColors.WarnAmber

                            StrengthTier.WEAK -> MaterialTheme.colorScheme.errorContainer to MaterialTheme.colorScheme.error
                        }
                        Surface(
                            shape = CircleShape,
                            color = pillBg,
                            border = BorderStroke(1.dp, pillText.copy(alpha = 0.25f)),
                        ) {
                            Text(
                                text = "${entropy.tier.name.lowercase().replace('_', ' ')} • ${"%.1f".format(entropy.bits)} bits",
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = FontWeight.SemiBold,
                                color = pillText,
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 3.dp),
                            )
                        }
                    }
                }
                IconButton(
                    onClick = { generated?.secret?.let(onCopy) },
                ) {
                    Icon(
                        imageVector = Icons.Filled.ContentCopy,
                        contentDescription = "Copy generated secret",
                        tint = MaterialTheme.colorScheme.primary,
                    )
                }
            }
        }

        val controlsContent: @Composable () -> Unit = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                if (!modePassphrase) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = "Length",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        Text(
                            text = "${length.toInt()}",
                            style = MaterialTheme.typography.titleSmall.copy(
                                fontFamily = FontFamily.Monospace,
                                fontWeight = FontWeight.Bold,
                            ),
                            color = MaterialTheme.colorScheme.primary,
                        )
                    }
                    Slider(
                        value = length,
                        onValueChange = { length = it },
                        valueRange = 8f..64f,
                        onValueChangeFinished = {
                            onGeneratePassword(
                                PasswordOptions(
                                    length = length.toInt(),
                                    symbols = includeSymbols,
                                    digits = includeDigits,
                                ),
                            )
                        },
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        FilterChip(
                            selected = includeDigits,
                            shape = CircleShape,
                            onClick = {
                                includeDigits = !includeDigits
                                onGeneratePassword(
                                    PasswordOptions(
                                        length = length.toInt(),
                                        symbols = includeSymbols,
                                        digits = includeDigits,
                                    ),
                                )
                            },
                            label = { Text("0-9") },
                        )
                        FilterChip(
                            selected = includeSymbols,
                            shape = CircleShape,
                            onClick = {
                                includeSymbols = !includeSymbols
                                onGeneratePassword(
                                    PasswordOptions(
                                        length = length.toInt(),
                                        symbols = includeSymbols,
                                        digits = includeDigits,
                                    ),
                                )
                            },
                            label = { Text("!@#") },
                        )
                    }
                } else {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = "Words",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        Text(
                            text = "${wordCount.toInt()}",
                            style = MaterialTheme.typography.titleSmall.copy(
                                fontFamily = FontFamily.Monospace,
                                fontWeight = FontWeight.Bold,
                            ),
                            color = MaterialTheme.colorScheme.primary,
                        )
                    }
                    Slider(
                        value = wordCount,
                        onValueChange = { wordCount = it },
                        valueRange = 3f..10f,
                        onValueChangeFinished = {
                            onGeneratePassphrase(PassphraseOptions(wordCount = wordCount.toInt()))
                        },
                    )
                }
            }
        }

        if (wrapControlsInCard) {
            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(16.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
            ) {
                Column(modifier = Modifier.padding(16.dp)) {
                    controlsContent()
                }
            }
        } else {
            controlsContent()
        }

        Button(
            onClick = {
                if (modePassphrase) {
                    onGeneratePassphrase(PassphraseOptions(wordCount = wordCount.toInt()))
                } else {
                    onGeneratePassword(
                        PasswordOptions(
                            length = length.toInt(),
                            symbols = includeSymbols,
                            digits = includeDigits,
                        ),
                    )
                }
            },
            shape = CircleShape,
            colors = ButtonDefaults.buttonColors(
                containerColor = MaterialTheme.colorScheme.primary,
                contentColor = MaterialTheme.colorScheme.onPrimary,
            ),
            modifier = Modifier
                .fillMaxWidth()
                .height(50.dp),
        ) {
            Icon(Icons.Filled.Refresh, contentDescription = null)
            Spacer(modifier = Modifier.size(8.dp))
            Text("Regenerate", fontWeight = FontWeight.SemiBold)
        }
    }
}
