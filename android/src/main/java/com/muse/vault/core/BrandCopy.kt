package com.muse.vault.core

/**
 * 品牌文案单一事实来源（纯 Kotlin，可 JVM 单测）。
 * 界面中的品牌必须由 [BrandTitle] 渲染为严格左对齐的两行：主标题「账号保险箱」、副标题「AccountVault」；
 * 不使用全角括号拼接，也不允许因窄屏换行出现第三行（两行均 maxLines=1 + Ellipsis）。
 */
object BrandCopy {
    const val TITLE = "账号保险箱"
    const val SUBTITLE = "AccountVault"

    /** 两行品牌文案，顺序固定：主标题、副标题。 */
    fun lines(): List<String> = listOf(TITLE, SUBTITLE)

    /** 供必要语义/内容描述使用的完整品牌文本（无全角括号）。 */
    const val ACCESSIBILITY = "账号保险箱 AccountVault"

}
