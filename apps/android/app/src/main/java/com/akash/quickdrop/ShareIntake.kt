package com.akash.quickdrop

/** Keep ShareCompat parsing at the Android boundary and selection policy independent of UI. */
internal fun <T> sharedFiles(streams: List<T?>, scheme: (T) -> String?): List<T> =
    streams.filterNotNull().filter { scheme(it) == "content" }.distinct()

