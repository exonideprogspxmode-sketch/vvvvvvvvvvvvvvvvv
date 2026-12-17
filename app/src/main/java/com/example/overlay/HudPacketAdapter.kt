package com.example.overlay

import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.recyclerview.widget.DiffUtil
import androidx.recyclerview.widget.ListAdapter
import androidx.recyclerview.widget.RecyclerView
import com.example.R
import com.example.core.MagicCategory
import com.example.core.SyntaxHighlighter
import com.example.databinding.ItemHudPacketRowBinding
import com.example.model.CapturedPacket

/**
 * DiffUtil-backed adapter for the independent floating Packet Viewer window.
 * Uses stable IDs and semantic dark-terminal protocol colors (TCP=Emerald, UDP=Amber, TLS/HTTP=Cyan).
 */
class HudPacketAdapter(
    private val onRowTap: (CapturedPacket) -> Unit,
    private val onOpenPayloadTap: (CapturedPacket) -> Unit,
    private val onStarTap: (CapturedPacket) -> Unit
) : ListAdapter<CapturedPacket, HudPacketAdapter.PacketViewHolder>(DIFF_CALLBACK) {

    init {
        setHasStableIds(true)
    }

    override fun getItemId(position: Int): Long = getItem(position).id

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): PacketViewHolder {
        val binding = ItemHudPacketRowBinding.inflate(
            LayoutInflater.from(parent.context),
            parent,
            false
        )
        return PacketViewHolder(binding)
    }

    override fun onBindViewHolder(holder: PacketViewHolder, position: Int) {
        holder.bind(getItem(position))
    }

    inner class PacketViewHolder(
        private val b: ItemHudPacketRowBinding
    ) : RecyclerView.ViewHolder(b.root) {

        private var currentPacket: CapturedPacket? = null
        private var lastProtoBgRes: Int = 0
        private var lastRowBgRes: Int = 0
        private var lastMagicCatBgRes: Int = 0

        init {
            b.rowRoot.setOnClickListener { currentPacket?.let(onRowTap) }
            b.btnOpenPayload.setOnClickListener { currentPacket?.let(onOpenPayloadTap) }
            b.btnStar.setOnClickListener { currentPacket?.let(onStarTap) }
        }

        fun bind(pkt: CapturedPacket) {
            currentPacket = pkt
            val cat = pkt.magicCategory
            val protoUpper = pkt.protocol.uppercase()

            OverlayWindowHelper.setTextIfChanged(b.tvProto, protoUpper)
            OverlayWindowHelper.setTextColorIfChanged(
                b.tvProto,
                SyntaxHighlighter.protocolColorInt(pkt.protocol, pkt.sourcePort, pkt.destPort)
            )
            val protoBgRes = SyntaxHighlighter.protocolBadgeDrawable(pkt.protocol)
            if (protoBgRes != lastProtoBgRes) {
                lastProtoBgRes = protoBgRes
                b.tvProto.setBackgroundResource(protoBgRes)
            }

            val hasMagic = pkt.magicKeyHex != null ||
                pkt.cmdId != null ||
                !pkt.magicName.isNullOrBlank() ||
                !pkt.cmdName.isNullOrBlank() ||
                cat != null
            if (hasMagic) {
                val catLabel = cat?.label ?: "MAGIC"
                val catColor = SyntaxHighlighter.magicCategoryColorInt(cat)
                val catBgRes = SyntaxHighlighter.magicCategoryBadgeDrawable(cat)
                val humanName = pkt.magicName?.takeIf { it.isNotBlank() }
                    ?: pkt.cmdName?.takeIf { it.isNotBlank() }
                    ?: pkt.magicKeyHex
                    ?: "Magic"
                val hexLabel = pkt.magicKeyHex ?: pkt.cmdId?.let { "CMD $it" } ?: ""

                OverlayWindowHelper.setTextIfChanged(b.tvMagicCategory, catLabel)
                OverlayWindowHelper.setTextColorIfChanged(b.tvMagicCategory, catColor)
                if (catBgRes != lastMagicCatBgRes) {
                    lastMagicCatBgRes = catBgRes
                    b.tvMagicCategory.setBackgroundResource(catBgRes)
                }
                OverlayWindowHelper.setTextIfChanged(b.tvMagicName, humanName)
                OverlayWindowHelper.setTextColorIfChanged(b.tvMagicName, catColor)
                if (hexLabel.isNotEmpty() && !hexLabel.equals(humanName, ignoreCase = true)) {
                    OverlayWindowHelper.setTextIfChanged(b.tvMagicHex, hexLabel)
                    if (b.tvMagicHex.visibility != View.VISIBLE) b.tvMagicHex.visibility = View.VISIBLE
                } else if (b.tvMagicHex.visibility != View.GONE) {
                    b.tvMagicHex.visibility = View.GONE
                }
                if (b.magicBadgeRow.visibility != View.VISIBLE) b.magicBadgeRow.visibility = View.VISIBLE
            } else if (b.magicBadgeRow.visibility != View.GONE) {
                b.magicBadgeRow.visibility = View.GONE
            }

            OverlayWindowHelper.setTextIfChanged(b.tvEndpoint, "${pkt.direction.arrow} ${pkt.remoteHost}:${pkt.remotePort}")

            val meta = buildString {
                if (pkt.isReassembled) append("REASM • ")
                append("#${pkt.id} • ${pkt.lengthBytes}B")
                if (pkt.tcpFlagsLabel.isNotEmpty()) append(" [${pkt.tcpFlagsLabel}]")
                pkt.matchedUid?.let { append(" • u$it") }
                val dns = pkt.dnsSummary?.takeIf { it.isNotBlank() }
                if (dns != null) {
                    append(" • $dns")
                } else if (pkt.timestampText.isNotBlank()) {
                    append(" • ${pkt.timestampText}")
                }
            }
            OverlayWindowHelper.setTextIfChanged(b.tvMeta, meta)

            val rowBgRes = when (cat) {
                MagicCategory.COMBAT, MagicCategory.ANTI_CHEAT -> R.drawable.bg_hud_banner_error
                MagicCategory.INVITE -> R.drawable.bg_hud_banner_warning
                else -> R.drawable.bg_hud_card
            }
            if (rowBgRes != lastRowBgRes) {
                lastRowBgRes = rowBgRes
                b.rowRoot.setBackgroundResource(rowBgRes)
            }

            OverlayWindowHelper.setTextIfChanged(b.btnStar, if (pkt.isStarred) "★" else "☆")
            OverlayWindowHelper.setTextColorIfChanged(b.btnStar, if (pkt.isStarred) COLOR_GOLD else COLOR_MUTED)
            b.btnStar.contentDescription = if (pkt.isStarred) "Unstar packet ${pkt.id}" else "Star packet ${pkt.id}"
        }
    }

    companion object {
        private val COLOR_GOLD get() = OverlayWindowHelper.COLOR_GOLD
        private val COLOR_MUTED get() = OverlayWindowHelper.COLOR_TEXT_MUTED

        private val DIFF_CALLBACK = object : DiffUtil.ItemCallback<CapturedPacket>() {
            override fun areItemsTheSame(oldItem: CapturedPacket, newItem: CapturedPacket): Boolean =
                oldItem.id == newItem.id

            override fun areContentsTheSame(oldItem: CapturedPacket, newItem: CapturedPacket): Boolean =
                oldItem.id == newItem.id &&
                    oldItem.isStarred == newItem.isStarred &&
                    oldItem.protocol == newItem.protocol &&
                    oldItem.direction == newItem.direction &&
                    oldItem.lengthBytes == newItem.lengthBytes &&
                    oldItem.sourceIp == newItem.sourceIp &&
                    oldItem.sourcePort == newItem.sourcePort &&
                    oldItem.destIp == newItem.destIp &&
                    oldItem.destPort == newItem.destPort &&
                    oldItem.sniOrDomain == newItem.sniOrDomain &&
                    oldItem.magicKeyHex == newItem.magicKeyHex &&
                    oldItem.magicName == newItem.magicName &&
                    oldItem.magicCategory == newItem.magicCategory &&
                    oldItem.cmdId == newItem.cmdId &&
                    oldItem.cmdName == newItem.cmdName &&
                    oldItem.isReassembled == newItem.isReassembled &&
                    oldItem.tcpFlagsLabel == newItem.tcpFlagsLabel &&
                    oldItem.dnsSummary == newItem.dnsSummary
        }
    }
}
