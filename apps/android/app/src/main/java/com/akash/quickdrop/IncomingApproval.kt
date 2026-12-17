package com.akash.quickdrop

import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit

/** The service owns notification/UI lifetime; this function owns the bounded decision wait. */
internal fun awaitApproval(decision: CompletableFuture<Boolean>, timeoutMillis: Long = 55_000): Boolean =
    runCatching { decision.get(timeoutMillis, TimeUnit.MILLISECONDS) }.getOrDefault(false)

