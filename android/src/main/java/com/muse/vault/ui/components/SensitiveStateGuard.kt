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
 */
internal class OneShotPayload<T> {
    private var payload: T? = null

    fun put(value: T) {
        payload = value
    }

    fun take(): T? {
        val value = payload
        payload = null
        return value
    }

    fun clear() {
        payload = null
    }
}
