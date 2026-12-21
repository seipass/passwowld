# Keep UniFFI / JNA bindings
-keep class com.sun.jna.** { *; }
-keepclassmembers class * extends com.sun.jna.** { public *; }
-dontwarn java.awt.**
-dontwarn javax.swing.**
-keep class uniffi.passwowld_bindings_uniffi.** { *; }

# Keep kotlinx.serialization DTOs
-keepattributes *Annotation*, InnerClasses
-dontnote kotlinx.serialization.AnnotationsKt
-keepclassmembers class kotlinx.serialization.json.** {
    *** Companion;
}
-keepclasseswithmembers class kotlinx.serialization.json.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keep,includedescriptorclasses class dev.passwowld.core.**$$serializer { *; }
-keepclassmembers class dev.passwowld.core.** {
    *** Companion;
}
-keepclasseswithmembers class dev.passwowld.core.** {
    kotlinx.serialization.KSerializer serializer(...);
}
