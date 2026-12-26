package com.muse.vault.core

import android.content.Context
import com.google.mlkit.vision.barcode.common.Barcode
import com.google.mlkit.vision.codescanner.GmsBarcodeScannerOptions
import com.google.mlkit.vision.codescanner.GmsBarcodeScanning

/**
 * Google Code Scanner：由 Play 服务提供系统扫码界面，不声明 CAMERA 权限、不自行处理相机预览。
 * 无 Play 服务或组件不可用时，登录页仍完整支持手动输入服务器地址与管理员密码。
 */
object QrScanner {
    fun scan(
        context: Context,
        onResult: (String) -> Unit,
        onError: (String) -> Unit,
    ) {
        try {
            val options = GmsBarcodeScannerOptions.Builder()
                .setBarcodeFormats(Barcode.FORMAT_QR_CODE)
                .enableAutoZoom()
                .build()
            val scanner = GmsBarcodeScanning.getClient(context, options)
            scanner.startScan()
                .addOnSuccessListener { barcode ->
                    val raw = barcode.rawValue.orEmpty()
                    if (raw.isBlank()) {
                        onError("二维码内容为空，请重新扫描")
                    } else {
                        onResult(raw)
                    }
                }
                .addOnCanceledListener {
                    // 用户主动取消，不提示错误
                }
                .addOnFailureListener {
                    onError("扫码组件不可用，请手动输入服务器地址和密码")
                }
        } catch (e: Exception) {
            onError("当前设备暂不支持系统扫码，请手动输入服务器地址和密码")
        }
    }
}
