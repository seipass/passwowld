package dev.passwowld.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.passwowld.core.GeneratedSecret
import dev.passwowld.core.PassphraseOptions
import dev.passwowld.core.PasswordOptions
import dev.passwowld.core.StrengthTier
import dev.passwowld.ui.theme.PasswowldColors

@Composable
fun GeneratorTabTopBar() {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        color = MaterialTheme.colorScheme.surface,
    ) {
        Column(modifier = Modifier.statusBarsPadding()) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(58.dp)
                    .padding(horizontal = 20.dp),
                contentAlignment = Alignment.CenterStart,
            ) {
                Text(
                    text = "Generator",
                    style = MaterialTheme.typography.titleLarge,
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
            .padding(horizontal = 20.dp, vertical = 20.dp),
    ) {
        GeneratorPanel(
            generated = generated,
            onGeneratePassword = onGeneratePassword,
            onGeneratePassphrase = onGeneratePassphrase,
            onCopy = onCopy,
            showHeader = false,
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
        tonalElevation = 0.dp,
        shape = RoundedCornerShape(topStart = 20.dp, topEnd = 20.dp),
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
            )
            Spacer(modifier = Modifier.height(20.dp))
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
) {
    var modePassphrase by remember { mutableStateOf(false) }
    var length by remember { mutableFloatStateOf(20f) }
    var wordCount by remember { mutableFloatStateOf(5f) }
    var includeSymbols by remember { mutableStateOf(true) }
    var includeDigits by remember { mutableStateOf(true) }

    Column(
        modifier = Modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(18.dp),
    ) {
        if (showHeader) {
            Text(
                text = "Generator",
                style = MaterialTheme.typography.titleLarge,
                color = MaterialTheme.colorScheme.onSurface,
            )
        }

        // Clean borderless segmented toggle
        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(10.dp),
            color = MaterialTheme.colorScheme.surfaceVariant,
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(3.dp),
            ) {
                ModeSegmentButton(
                    label = "Random",
                    selected = !modePassphrase,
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
                    modifier = Modifier.weight(1f),
                )
                ModeSegmentButton(
                    label = "Passphrase",
                    selected = modePassphrase,
                    onClick = {
                        modePassphrase = true
                        onGeneratePassphrase(PassphraseOptions(wordCount = wordCount.toInt()))
                    },
                    modifier = Modifier.weight(1f),
                )
            }
        }

        // Flat borderless output panel
        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(14.dp),
            color = MaterialTheme.colorScheme.surfaceVariant,
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(start = 16.dp, end = 6.dp, top = 16.dp, bottom = 16.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = generated?.secret.orEmpty(),
                        style = MaterialTheme.typography.bodyLarge.copy(
                            fontFamily = FontFamily.Monospace,
                            fontSize = 16.sp,
                            lineHeight = 24.sp,
                            fontWeight = FontWeight.Medium,
                        ),
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    generated?.entropy?.let { entropy ->
                        Spacer(modifier = Modifier.height(6.dp))
                        val strengthColor = when (entropy.tier) {
                            StrengthTier.VERY_STRONG,
                            StrengthTier.STRONG,
                            -> MaterialTheme.colorScheme.tertiary

                            StrengthTier.FAIR -> PasswowldColors.WarnAmber

                            StrengthTier.WEAK -> MaterialTheme.colorScheme.error
                        }
                        val label = entropy.tier.name
                            .lowercase()
                            .replace('_', ' ')
                            .replaceFirstChar { it.uppercaseChar() }
                        Text(
                            text = "$label · ${"%.0f".format(entropy.bits)} bits",
                            style = MaterialTheme.typography.labelMedium.copy(
                                fontFeatureSettings = "tnum",
                            ),
                            color = strengthColor,
                        )
                    }
                }
                IconButton(onClick = { generated?.secret?.let(onCopy) }) {
                    Icon(
                        imageVector = Icons.Filled.ContentCopy,
                        contentDescription = "Copy generated secret",
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(18.dp),
                    )
                }
            }
        }

        // Controls directly on white canvas (no nested card wrapper)
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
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
                            fontFeatureSettings = "tnum",
                        ),
                        color = MaterialTheme.colorScheme.onSurface,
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
                    OptionTogglePill(
                        label = "Numbers (0–9)",
                        selected = includeDigits,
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
                    )
                    OptionTogglePill(
                        label = "Symbols (!@#)",
                        selected = includeSymbols,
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
                            fontFeatureSettings = "tnum",
                        ),
                        color = MaterialTheme.colorScheme.onSurface,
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
            shape = RoundedCornerShape(12.dp),
            elevation = ButtonDefaults.buttonElevation(
                defaultElevation = 0.dp,
                pressedElevation = 0.dp,
            ),
            colors = ButtonDefaults.buttonColors(
                containerColor = MaterialTheme.colorScheme.primary,
                contentColor = MaterialTheme.colorScheme.onPrimary,
            ),
            modifier = Modifier
                .fillMaxWidth()
                .height(48.dp),
        ) {
            Icon(
                imageVector = Icons.Filled.Refresh,
                contentDescription = null,
                modifier = Modifier.size(18.dp),
            )
            Spacer(modifier = Modifier.size(8.dp))
            Text("Regenerate", fontWeight = FontWeight.Medium)
        }
    }
}

@Composable
private fun ModeSegmentButton(
    label: String,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    Surface(
        onClick = onClick,
        modifier = modifier,
        shape = RoundedCornerShape(8.dp),
        color = if (selected) MaterialTheme.colorScheme.surface else Color.Transparent,
    ) {
        Box(
            modifier = Modifier.padding(vertical = 8.dp),
            contentAlignment = Alignment.Center,
        ) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelLarge,
                color = if (selected) {
                    MaterialTheme.colorScheme.onSurface
                } else {
                    MaterialTheme.colorScheme.onSurfaceVariant
                },
            )
        }
    }
}

@Composable
private fun OptionTogglePill(
    label: String,
    selected: Boolean,
    onClick: () -> Unit,
) {
    Surface(
        onClick = onClick,
        shape = RoundedCornerShape(10.dp),
        color = if (selected) {
            MaterialTheme.colorScheme.primaryContainer
        } else {
            MaterialTheme.colorScheme.surfaceVariant
        },
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelMedium,
            color = if (selected) {
                MaterialTheme.colorScheme.primary
            } else {
                MaterialTheme.colorScheme.onSurfaceVariant
            },
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
        )
    }
}
