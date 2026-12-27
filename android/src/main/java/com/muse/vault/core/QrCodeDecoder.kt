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
import java.nio.ByteBuffer

/**
 * 纯 ZXing 的 QR 解码器：不依赖 Google Play 服务，国产安卓 / 无 GMS 设备也能使用。
 * CameraX 在后台分析线程提供 YUV 帧，这里只读取 Y 平面并旋转到显示方向后做 QR 解码。
 *
 * 一个实例独占亮度缓冲、旋转缓冲与 [MultiFormatReader]，不是线程安全的：必须由同一个分析线程
 * 串行调用。[luminance] / [rotated] 仅在帧尺寸变化时重新分配；每帧都按当前旋转角重写目标缓冲，
 * 每帧 decode 结束（无论成功或异常）都 reset() 读取器，避免跨帧残留状态。
 */
class QrCodeDecoder {
    private val reader = MultiFormatReader().apply { setHints(HINTS) }
    private var luminance: ByteArray = ByteArray(0)
    private var rotated: ByteArray = ByteArray(0)

    fun decode(image: ImageProxy): String? {
        if (image.planes.isEmpty()) return null
        val width = image.width
        val height = image.height
        if (width <= 0 || height <= 0) return null
        val frameSize = width * height
        if (frameSize <= 0) return null

        val plane = image.planes[0]
        val buffer = plane.buffer.duplicate()
        val rowStride = plane.rowStride
        val pixelStride = plane.pixelStride
        if (rowStride <= 0 || pixelStride <= 0) return null

        if (luminance.size != frameSize) luminance = ByteArray(frameSize)
        copyLuminance(buffer, rowStride, pixelStride, width, height, luminance)

        val rotation = ((image.imageInfo.rotationDegrees % 360) + 360) % 360
        val source = when (rotation) {
            90, 180, 270 -> {
                if (rotated.size != frameSize) rotated = ByteArray(frameSize)
                val outW: Int
                val outH: Int
                if (rotation == 180) {
                    outW = width
                    outH = height
                } else {
                    outW = height
                    outH = width
                }
                rotateLuminance(luminance, rotated, width, height, rotation)
                PlanarYUVLuminanceSource(rotated, outW, outH, 0, 0, outW, outH, false)
            }
            else -> PlanarYUVLuminanceSource(luminance, width, height, 0, 0, width, height, false)
        }

        return try {
            reader.decodeWithState(BinaryBitmap(HybridBinarizer(source))).text?.takeIf { it.isNotBlank() }
        } catch (_: ReaderException) {
            null
        } catch (_: RuntimeException) {
            null
        } finally {
            reader.reset()
        }
    }

    /** 把 Y 平面按行复制为紧密排列的 width * height 亮度；越界或行尾填充按 0 处理。 */
    private fun copyLuminance(
        buffer: ByteBuffer,
        rowStride: Int,
        pixelStride: Int,
        width: Int,
        height: Int,
        out: ByteArray,
    ) {
        val limit = buffer.limit()
        if (pixelStride == 1) {
            for (y in 0 until height) {
                val rowStart = y * rowStride
                val outOffset = y * width
                if (rowStart >= 0 && rowStart + width <= limit) {
                    buffer.position(rowStart)
                    buffer.get(out, outOffset, width)
                } else {
                    for (x in 0 until width) {
                        val index = rowStart + x
                        out[outOffset + x] = if (index in 0 until limit) buffer.get(index) else 0
                    }
                }
            }
        } else {
            for (y in 0 until height) {
                val rowStart = y * rowStride
                val outOffset = y * width
                for (x in 0 until width) {
                    val index = rowStart + x * pixelStride
                    out[outOffset + x] = if (index in 0 until limit) buffer.get(index) else 0
                }
            }
        }
    }

    /**
     * 顺时针旋转 src 到 out。0° 直接使用原缓冲；90°/270° 输出尺寸为 height × width，180° 尺寸不变。
     * out 的每个位置都会被覆盖，因此可跨帧复用而不残留上一帧像素。
     */
    private fun rotateLuminance(
        src: ByteArray,
        out: ByteArray,
        width: Int,
        height: Int,
        degrees: Int,
    ) {
        when (degrees) {
            90 -> {
                val outW = height
                for (sy in 0 until height) {
                    val srcRow = sy * width
                    val outCol = height - 1 - sy
                    for (sx in 0 until width) {
                        out[sx * outW + outCol] = src[srcRow + sx]
                    }
                }
            }
            180 -> {
                for (sy in 0 until height) {
                    val srcRow = sy * width
                    val outRow = (height - 1 - sy) * width
                    for (sx in 0 until width) {
                        out[outRow + (width - 1 - sx)] = src[srcRow + sx]
                    }
                }
            }
            270 -> {
                val outW = height
                for (sy in 0 until height) {
                    val srcRow = sy * width
                    for (sx in 0 until width) {
                        out[(width - 1 - sx) * outW + sy] = src[srcRow + sx]
                    }
                }
            }
        }
    }

    private companion object {
        val HINTS: Map<DecodeHintType, Any> = mapOf(
            DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
            DecodeHintType.TRY_HARDER to true,
        )
    }
}

/**
 * CameraX 分析器：只在拿到完整 QR 后回调，回调发生在分析线程；
 * 页面侧负责切回主线程并做一次性的 delivered 去重。
 * 每个分析器独占一个 [QrCodeDecoder]；CameraX 在绑定的单线程执行器上串行调用 analyze()。
 */
class QrCodeAnalyzer(private val onDecoded: (String) -> Unit) : ImageAnalysis.Analyzer {
    private val decoder = QrCodeDecoder()

    override fun analyze(image: ImageProxy) {
        try {
            val text = decoder.decode(image)
            if (!text.isNullOrBlank()) onDecoded(text)
        } catch (_: Throwable) {
            // 单帧解码失败不影响下一帧
        } finally {
            image.close()
        }
    }
}
