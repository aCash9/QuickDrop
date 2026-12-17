plugins {
    id("com.android.application") version "9.4.1"
    id("org.jetbrains.kotlin.plugin.compose") version "2.2.10"
}

android {
    namespace = "com.akash.quickdrop"
    compileSdk = 37

    defaultConfig {
        applicationId = "com.akash.quickdrop"
        minSdk = 26
        targetSdk = 36
        versionCode = 2
        versionName = "1.0.0"
    }

    buildFeatures {
        compose = true
    }
}

dependencies {
    constraints {
        implementation("androidx.fragment:fragment:1.8.9") {
            because("Activity Result APIs require Fragment 1.3 or newer on the scanner dependency path")
        }
    }
    implementation("com.google.android.gms:play-services-code-scanner:16.1.0")
    implementation("androidx.activity:activity-compose:1.13.0")
    implementation("androidx.compose.material3:material3:1.4.0")
}

// Runs the pure production policies on the host JVM without a test-library dependency.
val baselineRegression = tasks.register<JavaExec>("baselineRegression") {
    group = "verification"
    description = "Runs Android pairing, approval, share selection and download regression cases."
    dependsOn("compileDebugKotlin", "compileDebugUnitTestKotlin")
    classpath = files(tasks.named("compileDebugKotlin"), tasks.named("compileDebugUnitTestKotlin")) +
        configurations.getByName("debugUnitTestRuntimeClasspath")
    mainClass.set("com.akash.quickdrop.BaselineRegression")
}

tasks.named("check") { dependsOn(baselineRegression) }

val trustRegression = tasks.register<JavaExec>("trustRegression") {
    group = "verification"
    description = "Runs host checks for Android v2 trust primitives."
    dependsOn("compileDebugKotlin", "compileDebugUnitTestKotlin")
    classpath = files(tasks.named("compileDebugKotlin"), tasks.named("compileDebugUnitTestKotlin")) +
        configurations.getByName("debugUnitTestRuntimeClasspath")
    mainClass.set("com.akash.quickdrop.TrustRegression")
}

tasks.named("check") { dependsOn(trustRegression) }

val consentRegression = tasks.register<JavaExec>("consentRegression") {
    group = "verification"
    description = "Runs v2 manifest, consent and publication regression cases without installing an app."
    dependsOn("compileDebugKotlin", "compileDebugUnitTestKotlin")
    classpath = files(tasks.named("compileDebugKotlin"), tasks.named("compileDebugUnitTestKotlin")) +
        configurations.getByName("debugUnitTestRuntimeClasspath")
    mainClass.set("com.akash.quickdrop.ConsentRegression")
}
tasks.named("check") { dependsOn(consentRegression) }

val outgoingRegression = tasks.register<JavaExec>("outgoingRegression") {
    group = "verification"
    description = "Runs durable outgoing transfer, receipt recovery, cancellation and source-access regressions."
    dependsOn("compileDebugKotlin", "compileDebugUnitTestKotlin")
    classpath = files(tasks.named("compileDebugKotlin"), tasks.named("compileDebugUnitTestKotlin")) +
        configurations.getByName("debugUnitTestRuntimeClasspath")
    mainClass.set("com.akash.quickdrop.OutgoingRegression")
}
tasks.named("check") { dependsOn(outgoingRegression) }
