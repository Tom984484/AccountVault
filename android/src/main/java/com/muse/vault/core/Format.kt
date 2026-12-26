package com.muse.vault.core

import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

fun formatDateTime(epochMs: Long): String {
    if (epochMs <= 0L) return "—"
    return SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.getDefault()).format(Date(epochMs))
}

fun formatDate(epochMs: Long): String {
    if (epochMs <= 0L) return "—"
    return SimpleDateFormat("yyyy-MM-dd", Locale.getDefault()).format(Date(epochMs))
}

fun fileDateStamp(): String =
    SimpleDateFormat("yyyy-MM-dd", Locale.US).format(Date())
