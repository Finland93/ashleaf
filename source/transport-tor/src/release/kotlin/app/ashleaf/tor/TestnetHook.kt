package app.ashleaf.tor

import android.content.Context

/** A33/D7: the release build never uses the test network. No file to read, no extra arguments. */
internal object TestnetHook {
    @Suppress("UNUSED_PARAMETER")
    fun torArgs(ctx: Context): List<String> = emptyList()

    @Suppress("UNUSED_PARAMETER")
    fun bridges(ctx: Context): List<String>? = null
}
