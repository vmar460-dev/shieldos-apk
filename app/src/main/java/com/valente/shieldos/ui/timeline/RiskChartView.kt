package com.valente.shieldos.ui.timeline

import android.content.Context
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.Path
import android.util.AttributeSet
import android.view.View
import com.valente.shieldos.db.RiskSnapshotEntity

/** Risk-score line chart drawn directly on Canvas (no chart library). */
class RiskChartView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
    defStyleAttr: Int = 0
) : View(context, attrs, defStyleAttr) {

    private var snapshots: List<RiskSnapshotEntity> = emptyList()
    private val density = resources.displayMetrics.density

    private fun bandPaint(color: Int) = Paint().apply {
        this.color = color
        alpha = 51 // 0.2
        style = Paint.Style.FILL
    }

    private val greenPaint = bandPaint(0xFF34C759.toInt())
    private val yellowPaint = bandPaint(0xFFFFCC00.toInt())
    private val redPaint = bandPaint(0xFFFF3B30.toInt())

    private val axisPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = 0xFF8E8E93.toInt()
        strokeWidth = 1f * density
    }
    private val linePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = GOLD
        style = Paint.Style.STROKE
        strokeWidth = 2.5f * density
        strokeJoin = Paint.Join.ROUND
        strokeCap = Paint.Cap.ROUND
    }
    private val dotPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = GOLD
        style = Paint.Style.FILL
    }
    private val textPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = 0xFF8E8E93.toInt()
        textSize = 11f * density
    }
    private val path = Path()

    fun setData(data: List<RiskSnapshotEntity>) {
        snapshots = data.sortedBy { it.timestamp }
        invalidate()
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val left = 36f * density
        val right = width - 12f * density
        val top = 12f * density
        val bottom = height - 16f * density
        val chartW = right - left
        val chartH = bottom - top
        if (chartW <= 0 || chartH <= 0) return

        fun yFor(score: Float) = bottom - (score.coerceIn(0f, 100f) / 100f) * chartH

        // Risk bands
        canvas.drawRect(left, yFor(30f), right, bottom, greenPaint)
        canvas.drawRect(left, yFor(60f), right, yFor(30f), yellowPaint)
        canvas.drawRect(left, top, right, yFor(60f), redPaint)

        // Axes
        canvas.drawLine(left, top, left, bottom, axisPaint)
        canvas.drawLine(left, bottom, right, bottom, axisPaint)

        // Y labels
        textPaint.textAlign = Paint.Align.RIGHT
        for (v in Y_LABELS) {
            canvas.drawText(v.toString(), left - 6f * density, yFor(v.toFloat()) + 4f * density, textPaint)
        }

        if (snapshots.isEmpty()) {
            textPaint.textAlign = Paint.Align.CENTER
            canvas.drawText("No scans recorded yet", left + chartW / 2f, top + chartH / 2f, textPaint)
            return
        }

        val minT = snapshots.first().timestamp
        val span = (snapshots.last().timestamp - minT).coerceAtLeast(1L)
        fun xFor(index: Int): Float =
            if (snapshots.size == 1) left + chartW / 2f
            else left + ((snapshots[index].timestamp - minT).toFloat() / span) * chartW

        path.reset()
        snapshots.forEachIndexed { i, s ->
            val x = xFor(i)
            val y = yFor(s.riskScore.toFloat())
            if (i == 0) path.moveTo(x, y) else path.lineTo(x, y)
        }
        canvas.drawPath(path, linePaint)

        val radius = (if (snapshots.size > 60) 2f else 4f) * density
        snapshots.forEachIndexed { i, s ->
            canvas.drawCircle(xFor(i), yFor(s.riskScore.toFloat()), radius, dotPaint)
        }
    }

    private companion object {
        const val GOLD = 0xFFC9A84C.toInt()
        val Y_LABELS = intArrayOf(0, 30, 60, 100)
    }
}
