package com.muse.vault.core

import android.content.Context
import android.net.Uri
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** 把已通过 [ExportWriteAuthorizer] 一次性授权的内容写入系统返回的 SAF URI（IO 线程，截断写 "wt"）。 */
class ExportSink(context: Context) {
    private val appContext = context.applicationContext

    suspend fun writeText(uri: Uri, text: String): Boolean = withContext(Dispatchers.IO) {
        runCatching {
            appContext.contentResolver.openOutputStream(uri, "wt")?.use { out ->
                out.write(text.toByteArray(Charsets.UTF_8))
                out.flush()
                true
            } ?: false
        }.getOrDefault(false)
    }
}
