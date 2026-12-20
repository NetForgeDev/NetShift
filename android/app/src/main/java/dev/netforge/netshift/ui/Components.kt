package dev.netforge.netshift.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.input.TextFieldLineLimits
import androidx.compose.foundation.text.input.rememberTextFieldState
import androidx.compose.foundation.text.input.setTextAndPlaceCursorAtEnd
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

@Composable
fun NsCard(
    p: NsPalette,
    modifier: Modifier = Modifier,
    highlighted: Boolean = false,
    radius: Dp = 12.dp,
    content: @Composable ColumnScope.() -> Unit
) {
    Card(
        modifier = modifier,
        colors = CardDefaults.cardColors(containerColor = if (highlighted) p.bgActive else p.bgSurface),
        border = BorderStroke(1.dp, if (highlighted) p.success.copy(alpha = 0.55f) else p.border),
        shape = RoundedCornerShape(radius),
        content = content
    )
}

@Composable
fun NsPillBadge(
    label: String,
    color: Color,
    mono: Boolean = false
) {
    Surface(
        color = color.copy(alpha = 0.16f),
        border = BorderStroke(0.8.dp, color.copy(alpha = 0.42f)),
        shape = RoundedCornerShape(5.dp)
    ) {
        Text(
            text = label,
            color = color,
            fontSize = 10.sp,
            fontWeight = FontWeight.Bold,
            fontFamily = if (mono) FontFamily.Monospace else FontFamily.Default,
            maxLines = 1,
            softWrap = false,
            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
        )
    }
}

@Composable
fun NsConfirmDialog(
    title: String,
    body: String,
    confirmLabel: String,
    confirmColor: Color,
    onConfirm: () -> Unit,
    onDismiss: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = { Text(body) },
        confirmButton = {
            TextButton(onClick = onConfirm) {
                Text(confirmLabel, color = confirmColor)
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancel")
            }
        }
    )
}

@Composable
fun NsSelectChip(
    label: String,
    selected: Boolean,
    onClick: () -> Unit,
    p: NsPalette,
    modifier: Modifier = Modifier
) {
    Surface(
        onClick = onClick,
        modifier = modifier.height(36.dp),
        color = if (selected) p.primary.copy(alpha = 0.22f) else p.bgElevated,
        border = BorderStroke(if (selected) 1.2.dp else 1.dp, if (selected) p.primary else p.border),
        shape = RoundedCornerShape(9.dp)
    ) {
        Box(
            modifier = Modifier.fillMaxSize().padding(horizontal = 10.dp),
            contentAlignment = Alignment.Center
        ) {
            Text(
                text = label,
                color = if (selected) p.accent else p.textPrimary,
                fontSize = 12.sp,
                fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
                maxLines = 1,
                softWrap = false
            )
        }
    }
}

@Composable
fun NsToggleRow(
    title: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    p: NsPalette,
    subtitle: String = ""
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
            Text(title, color = p.textPrimary, fontSize = 13.5.sp, fontWeight = FontWeight.Medium)
            if (subtitle.isNotEmpty()) {
                Text(subtitle, color = p.textMuted, fontSize = 11.sp)
            }
        }
        Switch(checked = checked, onCheckedChange = onCheckedChange)
    }
}

/**
 * Scrollable single-line or multi-line input powered by `TextFieldState` so long URLs,
 * domains, and rules pan smoothly with touch drag & cursor dragging on mobile screens.
 */
@Composable
fun NsTextInput(
    value: String,
    onValueChange: (String) -> Unit,
    p: NsPalette,
    modifier: Modifier = Modifier,
    label: String = "",
    placeholder: String = "",
    mono: Boolean = false,
    digitsOnly: Boolean = false,
    leadingSearch: Boolean = false,
    maxLines: Int = 1,
    minHeight: Dp = 84.dp,
    maxHeight: Dp = 340.dp,
    containerColor: Color = p.bgSurface
) {
    val state = rememberTextFieldState(initialText = value)
    val scrollState = rememberScrollState()
    var focused by remember { mutableStateOf(false) }
    var lastEmitted by remember { mutableStateOf(value) }
    val latestOnChange by rememberUpdatedState(onValueChange)

    LaunchedEffect(value) {
        if (value != lastEmitted && state.text.toString() != value) {
            lastEmitted = value
            state.setTextAndPlaceCursorAtEnd(value)
        }
    }

    LaunchedEffect(state) {
        snapshotFlow { state.text.toString() }.collect { raw ->
            val clean = if (digitsOnly) raw.filter { it.isDigit() } else raw
            if (clean != raw) {
                state.setTextAndPlaceCursorAtEnd(clean)
            }
            if (clean != lastEmitted) {
                lastEmitted = clean
                latestOnChange(clean)
            }
        }
    }

    Column(modifier = modifier, verticalArrangement = Arrangement.spacedBy(4.dp)) {
        if (label.isNotEmpty()) {
            Text(label, color = p.textMuted, fontSize = 11.5.sp, fontWeight = FontWeight.Medium)
        }
        Surface(
            modifier = Modifier
                .fillMaxWidth()
                .then(if (maxLines == 1) Modifier.height(42.dp) else Modifier.heightIn(min = minHeight, max = maxHeight)),
            color = containerColor,
            border = BorderStroke(1.dp, if (focused) p.primary else p.border),
            shape = RoundedCornerShape(10.dp)
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 10.dp, vertical = if (maxLines == 1) 0.dp else 10.dp),
                verticalAlignment = if (maxLines == 1) Alignment.CenterVertically else Alignment.Top,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                if (leadingSearch) {
                    Icon(Icons.Rounded.Search, null, modifier = Modifier.size(18.dp), tint = p.textMuted)
                }
                Box(
                    modifier = Modifier.weight(1f),
                    contentAlignment = if (maxLines == 1) Alignment.CenterStart else Alignment.TopStart
                ) {
                    if (state.text.isEmpty() && placeholder.isNotEmpty()) {
                        Text(
                            text = placeholder,
                            color = p.textMuted,
                            fontSize = 12.5.sp,
                            fontFamily = if (mono) FontFamily.Monospace else FontFamily.Default,
                            maxLines = if (maxLines == 1) 1 else 2
                        )
                    }
                    BasicTextField(
                        state = state,
                        lineLimits = if (maxLines == 1) {
                            TextFieldLineLimits.SingleLine
                        } else {
                            TextFieldLineLimits.MultiLine(minHeightInLines = 3, maxHeightInLines = maxLines)
                        },
                        scrollState = scrollState,
                        cursorBrush = SolidColor(p.primary),
                        textStyle = TextStyle(
                            color = p.textPrimary,
                            fontSize = 13.sp,
                            fontFamily = if (mono) FontFamily.Monospace else FontFamily.Default
                        ),
                        modifier = Modifier
                            .fillMaxWidth()
                            .onFocusChanged { focused = it.isFocused }
                    )
                }
                if (maxLines == 1 && state.text.isNotEmpty()) {
                    IconButton(
                        modifier = Modifier.size(24.dp),
                        onClick = {
                            lastEmitted = ""
                            state.setTextAndPlaceCursorAtEnd("")
                            latestOnChange("")
                        }
                    ) {
                        Icon(Icons.Rounded.Close, "Clear", modifier = Modifier.size(15.dp), tint = p.textMuted)
                    }
                }
            }
        }
    }
}