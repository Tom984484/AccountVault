package com.muse.vault.ui.components

import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.rememberUpdatedState
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner

/**
 * 所在页面进入后台（Lifecycle.Event.ON_STOP，含切到其他应用与锁屏）时调用 [onStop]。
 * 用于清空仅保存在界面 remember 中的明文、密码与敏感文件内容。
 * 观察者随组合离开自动移除；回调通过 rememberUpdatedState 始终指向最新一次组合的状态引用。
 */
@Composable
internal fun OnAppStopped(onStop: () -> Unit) {
    val lifecycleOwner = LocalLifecycleOwner.current
    val currentOnStop = rememberUpdatedState(onStop)
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_STOP) currentOnStop.value()
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }
}

/**
 * 一次系统文件选择器往返期间暂存待写入内容的小槽位。
 * 打开系统“另存为”会让本 Activity 进入 ON_STOP 并按敏感状态清理规则清空界面 remember 状态；
 * 用户明确发起的那一次写入所需的载荷暂存在此，供结果回调 [take] 取出后立即清空；
 * 取消选择或页面销毁时调用 [clear] 丢弃。只在主线程访问。
 *
 * 安全约束（NEW-L5）：
 * - TTL 默认 5 分钟，超时后 [take] 直接丢弃并返回 null（调用方据此拒绝写盘并提示重新发起导出）；
 * - [take] 必须传入 allow：SAF 返回时若应用已锁定（v3 切后台即锁 / legacy 生物识别锁未解除）则拒绝写盘；
 * - 无论接受、拒绝、过期还是取消，载荷都会被清空，不会在槽位中继续滞留。
 */
internal class OneShotPayload<T>(
    private val ttlMs: Long = DEFAULT_TTL_MS,
    private val clock: () -> Long = { System.nanoTime() / 1_000_000L },
) {
    private var payload: T? = null
    private var createdAtMs: Long = 0L

    fun put(value: T) {
        payload = value
        createdAtMs = clock()
    }

    fun isExpired(): Boolean = payload != null && clock() - createdAtMs > ttlMs

    fun take(allow: Boolean = true): T? {
        val value = payload
        val expired = isExpired()
        payload = null
        createdAtMs = 0L
        if (!allow || expired) return null
        return value
    }

    fun clear() {
        payload = null
        createdAtMs = 0L
    }

    companion object {
        /** 暂存明文/待写内容的最长存活时间：5 分钟。 */
        const val DEFAULT_TTL_MS: Long = 5 * 60 * 1000L
    }
}
