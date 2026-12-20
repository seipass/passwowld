package dev.passwowld.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Slider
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
import androidx.compose.ui.unit.dp
import dev.passwowld.core.GeneratedSecret
import dev.passwowld.core.PassphraseOptions
import dev.passwowld.core.PasswordOptions

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun GeneratorSheet(
    generated: GeneratedSecret?,
    onGeneratePassword: (PasswordOptions) -> Unit,
    onGeneratePassphrase: (PassphraseOptions) -> Unit,
    onCopy: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    var modePassphrase by remember { mutableStateOf(false) }
    var length by remember { mutableFloatStateOf(20f) }
    var wordCount by remember { mutableFloatStateOf(5f) }
    var includeSymbols by remember { mutableStateOf(true) }
    var includeDigits by remember { mutableStateOf(true) }

    ModalBottomSheet(onDismissRequest = onDismiss) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 20.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text("Password Generator", style = MaterialTheme.typography.titleLarge)

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilterChip(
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
                    label = { Text("Random") },
                )
                FilterChip(
                    selected = modePassphrase,
                    onClick = {
                        modePassphrase = true
                        onGeneratePassphrase(PassphraseOptions(wordCount = wordCount.toInt()))
                    },
                    label = { Text("Passphrase") },
                )
            }

            Card(modifier = Modifier.fillMaxWidth()) {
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
                            ),
                        )
                        generated?.entropy?.let { entropy ->
                            Text(
                                text = "${entropy.tier.name.lowercase().replace('_', ' ')} • ${"%.1f".format(entropy.bits)} bits",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.secondary,
                            )
                        }
                    }
                    IconButton(
                        onClick = { generated?.secret?.let(onCopy) },
                    ) {
                        Icon(Icons.Filled.ContentCopy, contentDescription = "Copy generated secret")
                    }
                }
            }

            if (!modePassphrase) {
                Text("Length: ${length.toInt()}", style = MaterialTheme.typography.bodyMedium)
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
                Text("Words: ${wordCount.toInt()}", style = MaterialTheme.typography.bodyMedium)
                Slider(
                    value = wordCount,
                    onValueChange = { wordCount = it },
                    valueRange = 3f..10f,
                    onValueChangeFinished = {
                        onGeneratePassphrase(PassphraseOptions(wordCount = wordCount.toInt()))
                    },
                )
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
                modifier = Modifier.fillMaxWidth(),
            ) {
                Icon(Icons.Filled.Refresh, contentDescription = null)
                Spacer(modifier = Modifier.padding(horizontal = 4.dp))
                Text("Regenerate")
            }
            Spacer(modifier = Modifier.height(16.dp))
        }
    }
}
