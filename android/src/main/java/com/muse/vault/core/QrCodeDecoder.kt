package com.muse.vault.core

import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.ReaderException
import com.google.zxing.common.HybridBinarizer

/**
 * 纯 ZXing 的 QR 解码器：不依赖 Google Play 服务，国产安卓 / 无 GMS 设备也能使用。
 * CameraX 在后台分析线程提供 YUV 帧，这里只读取 Y 平面并旋转到显示方向后做 QR 解码。
 */
object QrCodeDecoder {
    private val hints: Map<DecodeHintType, Any> = mapOf(
        DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
        DecodeHintType.TRY_HARDER to true,
    )

    fun decode(image: ImageProxy): String? {
        if (image.planes.isEmpty()) return null
        val width = image.width
        val height = image.height
        if (width <= 0 || height <= 0) return null

        val plane = image.planes[0]
        val buffer = plane.buffer.duplicate()
        val rowStride = plane.rowStride
        val pixelStride = plane.pixelStride
        if (rowStride <= 0 || pixelStride <= 0) return null

        val luminance = ByteArray(width * height)
        for (y in 0 until height) {
            val rowStart = y * rowStride
            for (x in 0 until width) {
                val index = rowStart + x * pixelStride
                luminance[y * width + x] = if (index < buffer.limit()) buffer.get(index) else 0
            }
        }

        val rotation = ((image.imageInfo.rotationDegrees % 360) + 360) % 360
        val (rotated, outW, outH) = rotateLuminance(luminance, width, height, rotation)
        return try {
            val source = PlanarYUVLuminanceSource(rotated, outW, outH, 0, 0, outW, outH, false)
            val bitmap = BinaryBitmap(HybridBinarizer(source))
            MultiFormatReader().decode(bitmap, hints).text?.takeIf { it.isNotBlank() }
        } catch (_: ReaderException) {
            null
        } catch (_: Exception) {
            null
        }
    }

    private fun rotateLuminance(
        src: ByteArray,
        width: Int,
        height: Int,
        degrees: Int,
    ): Triple<ByteArray, Int, Int> {
        if (degrees == 0) return Triple(src, width, height)
        if (degrees != 90 && degrees != 180 && degrees != 270) return Triple(src, width, height)

        val outW = if (degrees == 180) width else height
        val outH = if (degrees == 180) height else width
        val out = ByteArray(outW * outH)
        for (sy in 0 until height) {
            for (sx in 0 until width) {
                val value = src[sy * width + sx]
                when (degrees) {
                    90 -> out[(sx) * outW + (height - 1 - sy)] = value
                    180 -> out[(height - 1 - sy) * outW + (width - 1 - sx)] = value
                    270 -> out[(width - 1 - sx) * outW + sy] = value
                }
            }
        }
        return Triple(out, outW, outH)
    }
}

/**
 * CameraX 分析器：只在拿到完整 QR 后回调，回调发生在分析线程；
 * 页面侧负责切回主线程并做一次性的 delivered 去重。
 */
class QrCodeAnalyzer(private val onDecoded: (String) -> Unit) : ImageAnalysis.Analyzer {
    override fun analyze(image: ImageProxy) {
        try {
            val text = QrCodeDecoder.decode(image)
            if (!text.isNullOrBlank()) onDecoded(text)
        } catch (_: Throwable) {
            // 单帧解码失败不影响下一帧
        } finally {
            image.close()
        }
    }
}
