package com.muse.vault.core.offline

/**
 * 离线副本清除结果（L-7）：每一步都实际尝试并校验，不吞异常、不把未确认的清除宣称为“已清除”。
 * 任一步失败时 [complete] 为 false；调用方必须提示重试/告警（401 吊销路径仍须尽力执行全部步骤）。
 */
data class OfflineCleanupResult(
    val snapshotDeleted: Boolean,
    val tempFilesCleared: Boolean,
    val hardwareAliasDeleted: Boolean,
    val packageKeyDeleted: Boolean,
    val secureStoreCleared: Boolean,
    /** 仅吊销/退出路径填写：SecureStore 中 Access/Refresh 凭证已确认清空；纯离线包删除不要求清登录凭证。 */
    val credentialsCleared: Boolean = true,
) {
    val complete: Boolean
        get() = snapshotDeleted && tempFilesCleared && hardwareAliasDeleted && packageKeyDeleted && secureStoreCleared && credentialsCleared

    /** 面向用户/日志的失败项说明（不含任何密钥或明文）。 */
    fun failureSummary(): String {
        val failures = ArrayList<String>()
        if (!snapshotDeleted) failures.add("离线快照文件")
        if (!tempFilesCleared) failures.add("离线快照临时文件")
        if (!hardwareAliasDeleted) failures.add("硬件封装 VaultKey 的 Keystore 别名")
        if (!packageKeyDeleted) failures.add("离线包密钥别名")
        if (!secureStoreCleared) failures.add("SecureStore 中的离线封装记录")
        if (!credentialsCleared) failures.add("SecureStore 中的登录凭证")
        return if (failures.isEmpty()) "" else failures.joinToString("、")
    }
}
