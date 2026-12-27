package com.muse.vault.core

import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** 把毫秒时间戳格式化为本地时区的 `yyyy-MM-dd HH:mm`；小于等于 0 时返回「—」。 */
fun formatDateTime(epochMs: Long): String {
    if (epochMs <= 0L) return "—"
    return SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.getDefault()).format(Date(epochMs))
}

/** 把毫秒时间戳格式化为本地时区的 `yyyy-MM-dd`；小于等于 0 时返回「—」。 */
fun formatDate(epochMs: Long): String {
    if (epochMs <= 0L) return "—"
    return SimpleDateFormat("yyyy-MM-dd", Locale.getDefault()).format(Date(epochMs))
}

/** 生成 `yyyy-MM-dd` 形式的日期字符串，用作导出文件名中的日期部分。 */
fun fileDateStamp(): String =
    SimpleDateFormat("yyyy-MM-dd", Locale.US).format(Date())
