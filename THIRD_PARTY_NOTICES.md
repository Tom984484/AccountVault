# 第三方组件许可与归属声明

本项目原创代码（包括 AccountVault 的 Worker、网页端、Android 业务代码以及自写的 `QrCodeDecoder.kt` 等）以根目录 [LICENSE](LICENSE) 中的 **MIT License** 授权。

第三方组件不适用上述原创代码的 MIT 授权，仍分别遵循其原许可证。本文件汇总项目直接使用或随运行产物分发的主要第三方组件；许可证全文与上游声明的副本位于 [licenses](licenses/)。

## 随服务或客户端分发的组件

| 组件 | 项目中的使用方式 | 许可证 | 版权方 / 上游 |
|---|---|---|---|
| **ZXing Core 3.5.3** | Android 经 Maven 依赖 `com.google.zxing:core:3.5.3` 使用；[QrCodeDecoder.kt](android/src/main/java/com/muse/vault/core/QrCodeDecoder.kt) 通过 `MultiFormatReader`、`HybridBinarizer`、`PlanarYUVLuminanceSource` 等公开 API 解码；未复制或修改 ZXing 源文件 | **Apache-2.0** | The ZXing Authors · <https://github.com/zxing/zxing> |
| **qrcode-generator** | 以未修改的第三方源码形式保存在 [.dev/src/qrcode.js](.dev/src/qrcode.js)，经 `.dev/build.mjs` 内嵌进 `backend/worker.js`；网页端用于离线生成二维码 SVG | **MIT** | Copyright (c) 2009 Kazuhiko Arase · <https://github.com/kazuhikoarase/qrcode-generator> |
| **AndroidX / Jetpack** | Android 运行时依赖：Jetpack Compose（含 Material 3、Material Icons Extended）、Core KTX、Activity、Fragment、Lifecycle、Navigation、Security Crypto、Biometric、CameraX 等 | **Apache-2.0** | The Android Open Source Project 及各 AndroidX 作者 · <https://github.com/androidx/androidx> |
| **Kotlin / kotlinx** | Android 运行时及构建：Kotlin 标准库、kotlinx.coroutines、kotlinx.serialization JSON 等 | **Apache-2.0** | JetBrains s.r.o. 及相应贡献者 · <https://github.com/JetBrains/kotlin> · <https://github.com/Kotlin/kotlinx.coroutines> · <https://github.com/Kotlin/kotlinx.serialization> |
| **OkHttp / Okio** | Android 网络传输与缓冲（OkHttp 4.12.0，Okio 为传递依赖） | **Apache-2.0** | Square, Inc. · <https://github.com/square/okhttp> · <https://github.com/square/okio> |
| **Retrofit** | Android HTTP 接口与 Kotlinx Serialization 转换器（2.11.0 及对应 converter） | **Apache-2.0** | Square, Inc. · <https://github.com/square/retrofit> |
| **Google Tink** | 经 AndroidX Security Crypto 的加密存储实现间接使用（传递依赖） | **Apache-2.0** | Google LLC · <https://github.com/google/tink> |

上述 Apache-2.0 组件均按其各自许可证使用，不改变本项目原创代码的 MIT 授权。ZXing 的版权、专利、商标及其他归属声明来自其上游文件；随附的 `licenses/ZXing-LICENSE.txt` 与 `licenses/ZXing-NOTICE.txt` 取自 ZXing 标签 `zxing-3.5.3`，按原文保留。`core-3.5.3.jar` 内未自带许可证文本，因此由本仓库随附。

## 仅用于开发、构建或测试的工具

Gradle、Android Gradle Plugin、Kotlin Gradle 插件、Android SDK Build Tools、JUnit 4.13.2 等仅用于构建或测试，不作为本项目运行时组件分发；开发者使用或再分发这些工具时，应另行遵守其各自许可证（例如 Gradle 与 Android Gradle Plugin 为 Apache-2.0，JUnit 4 为 EPL-1.0）。

## 随附许可证与声明

- [licenses/Apache-2.0.txt](licenses/Apache-2.0.txt)：Apache License, Version 2.0 标准全文（取自 <https://www.apache.org/licenses/LICENSE-2.0.txt>）。
- [licenses/ZXing-LICENSE.txt](licenses/ZXing-LICENSE.txt)：ZXing `zxing-3.5.3` 上游 `LICENSE` 原文；包含 Apache-2.0 全文及其末尾随附的第三方声明。
- [licenses/ZXing-NOTICE.txt](licenses/ZXing-NOTICE.txt)：ZXing `zxing-3.5.3` 上游 `NOTICE` 原文。
- [licenses/qrcode-generator-MIT.txt](licenses/qrcode-generator-MIT.txt)：qrcode-generator 上游 MIT 许可证及版权声明，同时保留在 `.dev/src/qrcode.js` 文件头。

如更新依赖版本、引入新的第三方代码或修改第三方源码，应同步更新本文件及对应许可证副本，并保留上游要求的版权、修改说明和归属声明。
