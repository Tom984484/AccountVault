package com.muse.vault.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.outlined.Visibility
import androidx.compose.material.icons.outlined.VisibilityOff
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.muse.vault.core.TotpDisplay
import com.muse.vault.ui.theme.LocalMuseColors
import com.muse.vault.ui.theme.MonoNumeric

@Composable
fun BrandMark(modifier: Modifier = Modifier, size: Dp = 44.dp) {
    val colors = LocalMuseColors.current
    Box(
        modifier = modifier
            .size(size)
            .clip(RoundedCornerShape(size * 0.30f))
            .background(colors.accent),
        contentAlignment = Alignment.Center,
    ) {
        Icon(
            imageVector = Icons.Outlined.Shield,
            contentDescription = null,
            tint = colors.onAccent,
            modifier = Modifier.size(size * 0.58f),
        )
    }
}

@Composable
fun MuseAvatar(label: String, size: Dp = 42.dp, modifier: Modifier = Modifier) {
    val colors = LocalMuseColors.current
    val initial = label.trim().firstOrNull()?.uppercaseChar()?.toString() ?: "?"
    Box(
        modifier = modifier
            .size(size)
            .clip(RoundedCornerShape(size * 0.31f))
            .background(colors.accentSoft)
            .border(1.dp, colors.accentBorder, RoundedCornerShape(size * 0.31f)),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            text = initial,
            color = colors.accent,
            fontWeight = FontWeight.Bold,
            fontSize = (size.value * 0.40f).sp,
            maxLines = 1,
        )
    }
}

@Composable
fun MuseTagPill(text: String, modifier: Modifier = Modifier, highlighted: Boolean = false) {
    val colors = LocalMuseColors.current
    val bg = if (highlighted) colors.accentSoft else colors.secondarySurface
    val border = if (highlighted) colors.accentBorder else colors.border
    val fg = if (highlighted) colors.accent else colors.textSecondary
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(50))
            .background(bg)
            .border(1.dp, border, RoundedCornerShape(50))
            .padding(horizontal = 8.dp, vertical = 2.dp),
    ) {
        Text(
            text = text,
            color = fg,
            style = MaterialTheme.typography.labelSmall,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

@Composable
fun TotpRing(
    progress: Float,
    remainingSeconds: Int,
    modifier: Modifier = Modifier,
    size: Dp = 22.dp,
) {
    val colors = LocalMuseColors.current
    val warning = remainingSeconds <= 5
    val foreground = if (warning) colors.danger else colors.accent
    val track = colors.border
    Box(modifier = modifier.size(size), contentAlignment = Alignment.Center) {
        Canvas(modifier = Modifier.size(size)) {
            val strokeWidth = 2.2.dp.toPx()
            val radius = (this.size.minDimension - strokeWidth) / 2f
            val topLeft = Offset(
                (this.size.width - radius * 2f) / 2f,
                (this.size.height - radius * 2f) / 2f,
            )
            val arcSize = Size(radius * 2f, radius * 2f)
            drawArc(
                color = track,
                startAngle = -90f,
                sweepAngle = 360f,
                useCenter = false,
                topLeft = topLeft,
                size = arcSize,
                style = Stroke(width = strokeWidth, cap = StrokeCap.Round),
            )
            drawArc(
                color = foreground,
                startAngle = -90f,
                sweepAngle = 360f * progress.coerceIn(0f, 1f),
                useCenter = false,
                topLeft = topLeft,
                size = arcSize,
                style = Stroke(width = strokeWidth, cap = StrokeCap.Round),
            )
        }
        Text(
            text = remainingSeconds.toString(),
            style = MonoNumeric.copy(fontSize = 8.sp, fontWeight = FontWeight.Bold),
            color = if (warning) colors.danger else colors.textSecondary,
            maxLines = 1,
        )
    }
}

@Composable
fun TotpPill(
    display: TotpDisplay?,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val colors = LocalMuseColors.current
    val warning = display != null && display.remainingSeconds <= 5
    Surface(
        onClick = onClick,
        modifier = modifier,
        shape = RoundedCornerShape(12.dp),
        color = if (warning) colors.dangerSoft else colors.accentSoft,
        contentColor = colors.textPrimary,
        border = BorderStroke(1.dp, if (warning) colors.danger.copy(alpha = 0.35f) else colors.accentBorder),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 9.dp, vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Text(
                text = display?.code ?: "••••••",
                style = MonoNumeric.copy(
                    fontSize = 14.sp,
                    fontWeight = FontWeight.Bold,
                    letterSpacing = 0.7.sp,
                ),
                color = if (warning) colors.danger else colors.textPrimary,
                maxLines = 1,
            )
            if (display != null) {
                TotpRing(
                    progress = display.remainingSeconds.toFloat() / display.period.toFloat(),
                    remainingSeconds = display.remainingSeconds,
                )
            } else {
                TotpRing(progress = 0.25f, remainingSeconds = 0, size = 22.dp)
            }
        }
    }
}

@Composable
fun MuseTextField(
    value: String,
    onValueChange: (String) -> Unit,
    label: String,
    modifier: Modifier = Modifier,
    placeholder: String? = null,
    singleLine: Boolean = true,
    minLines: Int = 1,
    maxLines: Int = if (singleLine) 1 else 8,
    enabled: Boolean = true,
    keyboardType: KeyboardType = KeyboardType.Text,
    imeAction: ImeAction = ImeAction.Default,
    onImeAction: (() -> Unit)? = null,
    visualTransformation: VisualTransformation = VisualTransformation.None,
    trailingIcon: @Composable (() -> Unit)? = null,
    autoCorrectEnabled: Boolean = false,
) {
    val colors = LocalMuseColors.current
    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        modifier = modifier.fillMaxWidth(),
        enabled = enabled,
        label = { Text(label) },
        placeholder = placeholder?.let { { Text(it, color = colors.textSecondary.copy(alpha = 0.65f)) } },
        singleLine = singleLine,
        minLines = if (singleLine) 1 else minLines,
        maxLines = maxLines,
        textStyle = MaterialTheme.typography.bodyLarge,
        visualTransformation = visualTransformation,
        keyboardOptions = KeyboardOptions(
            keyboardType = keyboardType,
            imeAction = imeAction,
            autoCorrectEnabled = autoCorrectEnabled,
        ),
        keyboardActions = KeyboardActions(onDone = { onImeAction?.invoke() }),
        trailingIcon = trailingIcon,
        shape = RoundedCornerShape(13.dp),
        colors = OutlinedTextFieldDefaults.colors(
            focusedBorderColor = colors.accent,
            unfocusedBorderColor = colors.border,
            disabledBorderColor = colors.border.copy(alpha = 0.6f),
            focusedLabelColor = colors.accent,
            unfocusedLabelColor = colors.textSecondary,
            focusedContainerColor = colors.card,
            unfocusedContainerColor = colors.card,
            disabledContainerColor = colors.secondarySurface,
            cursorColor = colors.accent,
            focusedTextColor = colors.textPrimary,
            unfocusedTextColor = colors.textPrimary,
        ),
    )
}

@Composable
fun MusePasswordField(
    value: String,
    onValueChange: (String) -> Unit,
    label: String,
    modifier: Modifier = Modifier,
    placeholder: String? = null,
    enabled: Boolean = true,
    imeAction: ImeAction = ImeAction.Done,
    onImeAction: (() -> Unit)? = null,
) {
    val colors = LocalMuseColors.current
    var visible by remember { mutableStateOf(false) }
    MuseTextField(
        value = value,
        onValueChange = onValueChange,
        label = label,
        modifier = modifier,
        placeholder = placeholder,
        enabled = enabled,
        keyboardType = KeyboardType.Password,
        imeAction = imeAction,
        onImeAction = onImeAction,
        visualTransformation = if (visible) VisualTransformation.None else PasswordVisualTransformation(),
        autoCorrectEnabled = false,
        trailingIcon = {
            IconButton(onClick = { visible = !visible }, enabled = enabled) {
                Icon(
                    imageVector = if (visible) Icons.Outlined.VisibilityOff else Icons.Outlined.Visibility,
                    contentDescription = if (visible) "隐藏内容" else "显示内容",
                    tint = colors.textSecondary,
                )
            }
        },
    )
}

@Composable
fun NoticeBox(
    text: String,
    modifier: Modifier = Modifier,
    danger: Boolean = true,
) {
    val colors = LocalMuseColors.current
    val bg = if (danger) colors.dangerSoft else colors.accentSoft
    val border = if (danger) colors.danger.copy(alpha = 0.28f) else colors.accentBorder
    val fg = if (danger) colors.danger else colors.accent
    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(12.dp),
        color = bg,
        border = BorderStroke(1.dp, border),
    ) {
        Text(
            text = text,
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
            color = fg,
            style = MaterialTheme.typography.bodySmall,
        )
    }
}

@Composable
fun SectionLabel(text: String, modifier: Modifier = Modifier) {
    Text(
        text = text,
        modifier = modifier,
        style = MaterialTheme.typography.labelMedium,
        color = LocalMuseColors.current.textSecondary,
        fontWeight = FontWeight.SemiBold,
        letterSpacing = 0.5.sp,
    )
}

@Composable
fun MuseDivider(modifier: Modifier = Modifier) {
    HorizontalDivider(modifier = modifier, thickness = 1.dp, color = LocalMuseColors.current.border)
}

@Composable
fun SoftAction(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    danger: Boolean = false,
) {
    val colors = LocalMuseColors.current
    val fg = if (danger) colors.danger else colors.accent
    val bg = if (danger) colors.dangerSoft else colors.accentSoft
    Surface(
        onClick = onClick,
        modifier = modifier,
        enabled = enabled,
        shape = RoundedCornerShape(12.dp),
        color = bg,
        contentColor = fg,
        border = BorderStroke(1.dp, if (danger) colors.danger.copy(alpha = 0.25f) else colors.accentBorder),
    ) {
        Text(
            text = text,
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
            style = MaterialTheme.typography.labelLarge,
            color = fg,
        )
    }
}

@Composable
fun InfoRow(
    label: String,
    modifier: Modifier = Modifier,
    content: @Composable () -> Unit,
) {
    Column(modifier = modifier.fillMaxWidth()) {
        SectionLabel(label)
        Spacer(Modifier.height(5.dp))
        content()
    }
}

@Composable
fun ClickableCopyText(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    monospace: Boolean = false,
) {
    val colors = LocalMuseColors.current
    Text(
        text = text,
        modifier = modifier
            .clip(RoundedCornerShape(6.dp))
            .clickable(onClick = onClick)
            .padding(vertical = 2.dp),
        style = if (monospace) MonoNumeric.copy(fontSize = 14.sp) else MaterialTheme.typography.bodyLarge,
        color = colors.textPrimary,
    )
}

@Composable
fun ChipRowBorder(modifier: Modifier = Modifier, content: @Composable () -> Unit) {
    val colors = LocalMuseColors.current
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(50))
            .background(Color.Transparent)
            .border(1.dp, colors.border, CircleShape),
    ) {
        content()
    }
}
