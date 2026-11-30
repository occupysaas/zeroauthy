plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.compose)
}
fun config(name: String, fallback: String) = "\"" + providers.gradleProperty(name).getOrElse(fallback).replace("\\", "\\\\").replace("\"", "\\\"") + "\""
android {
    namespace = "com.zeroauthy.tv"
    compileSdk = 35
    buildToolsVersion = "35.0.1"
    defaultConfig {
        applicationId = "com.zeroauthy.tv"
        minSdk = 23
        targetSdk = 35
        versionCode = 1
        versionName = "1.0"
        buildConfigField("String", "ISSUER", config("issuer", "https://auth.example.com"))
        buildConfigField("String", "CLIENT_ID", config("clientId", "living-room-tv"))
        buildConfigField("String", "AUDIENCE", config("audience", ""))
    }
    buildFeatures { compose = true; buildConfig = true }
    compileOptions { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
    kotlinOptions { jvmTarget = "17" }
}
dependencies {
    implementation(libs.compose.ui)
    implementation(libs.compose.foundation)
    implementation(libs.tv.material)
    implementation(libs.activity.compose)
    implementation(libs.zxing)
    testImplementation(libs.junit)
}
