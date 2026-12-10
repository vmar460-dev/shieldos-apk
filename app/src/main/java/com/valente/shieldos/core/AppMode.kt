package com.valente.shieldos.core

enum class AppMode {
    STANDARD,
    GRAPHENE_OS;

    val displayName: String
        get() = when (this) {
            STANDARD -> "Standard Android"
            GRAPHENE_OS -> "GrapheneOS / Privacy"
        }

    val description: String
        get() = when (this) {
            STANDARD -> "Full features including Play Protect integration and optional remote signature updates."
            GRAPHENE_OS -> "Minimal permissions, local-only signatures, no Google APIs, maximum privacy."
        }
}
