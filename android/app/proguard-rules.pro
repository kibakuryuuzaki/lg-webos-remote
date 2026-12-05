-keepattributes JavascriptInterface
-keepclassmembers class com.paulolima.lgtvremote.MainActivity$LgNativeBridge {
    @android.webkit.JavascriptInterface <methods>;
}
-keep class com.paulolima.lgtvremote.MainActivity { *; }
-dontwarn okhttp3.**
-dontwarn okio.**
